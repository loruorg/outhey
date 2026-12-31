//! Signing outbound messages with `mail-auth`.
//!
//! # Which headers to sign, and why it is not "all of them"
//!
//! RFC 6376 §5.4 requires `From`. Everything else is a trade: a signed header
//! that a forwarder rewrites breaks the signature, and an unsigned header can
//! be added or replaced in transit without invalidating it.
//!
//! [`DEFAULT_SIGNED_HEADERS`] is the working set — the identity headers, the
//! threading headers, the MIME structure, and both `List-Unsubscribe` headers.
//! That last pair matters: an attacker who can rewrite `List-Unsubscribe` on a
//! message that still verifies can point the one-click endpoint at their own
//! host, and Gmail will show the message as authenticated while doing it.
//!
//! **`Received` is never signed.** Every hop adds one; signing it guarantees
//! the signature fails at the first relay.
//!
//! # Over-signing
//!
//! Listing a header twice in `h=` — once for the instance present, once for an
//! absent instance — tells a verifier that *no* further instance may be added
//! (RFC 6376 §5.4.2). It is the standard defence against the "add a second
//! `Subject:` header" display attack, and it costs nothing.

use mail_auth::common::crypto::{Algorithm, DkimKey, Ed25519Key, RsaKey, Sha256};
use mail_auth::common::headers::{HeaderWriter as _, Writable};
use mail_auth::dkim::{Canonicalization, DkimSigner};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer};

use crate::dkim::keygen::KeyAlgorithm;
use crate::error::{MailError, Result};

/// The headers signed by default.
///
/// Order matters only for the `h=` tag's readability; verifiers do not care.
pub const DEFAULT_SIGNED_HEADERS: &[&str] = &[
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "Reply-To",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
];

/// Headers listed a second time so no further instance may be added.
///
/// The display attack is real and cheap: a message with two `Subject` headers
/// renders one and signs the other. Over-signing the identity headers closes it.
pub const OVERSIGNED_HEADERS: &[&str] = &["From", "Subject", "To", "Cc", "Reply-To", "Date"];

/// A loaded signing key.
pub struct SigningKey {
    key: DkimKey,
    domain: String,
    selector: String,
    algorithm: KeyAlgorithm,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl SigningKey {
    /// Load an RSA key from PKCS#1 DER — the form [`crate::dkim::keygen`]
    /// produces.
    pub fn rsa_pkcs1(domain: &str, selector: &str, der: &[u8]) -> Result<Self> {
        let key =
            RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)))
                .map_err(|err| MailError::Dkim(format!("loading RSA PKCS#1 key: {err}")))?;
        Ok(Self::from_parts(
            domain,
            selector,
            key.into(),
            KeyAlgorithm::Rsa,
        ))
    }

    /// Load an RSA key from PKCS#8 DER — the form most external tooling emits.
    pub fn rsa_pkcs8(domain: &str, selector: &str, der: &[u8]) -> Result<Self> {
        let key =
            RsaKey::<Sha256>::from_key_der(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
                .map_err(|err| MailError::Dkim(format!("loading RSA PKCS#8 key: {err}")))?;
        Ok(Self::from_parts(
            domain,
            selector,
            key.into(),
            KeyAlgorithm::Rsa,
        ))
    }

    /// Load an Ed25519 key from PKCS#8 DER.
    pub fn ed25519(domain: &str, selector: &str, der: &[u8]) -> Result<Self> {
        let key = Ed25519Key::from_pkcs8_der(der)
            .map_err(|err| MailError::Dkim(format!("loading Ed25519 key: {err}")))?;
        Ok(Self::from_parts(
            domain,
            selector,
            key.into(),
            KeyAlgorithm::Ed25519,
        ))
    }

    fn from_parts(domain: &str, selector: &str, key: DkimKey, algorithm: KeyAlgorithm) -> Self {
        Self {
            key,
            domain: domain.to_ascii_lowercase(),
            selector: selector.to_ascii_lowercase(),
            algorithm,
        }
    }

    /// The `d=` domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The `s=` selector.
    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }
}

/// How to sign.
#[derive(Debug, Clone)]
pub struct SignerOptions {
    /// Headers to include in `h=`.
    pub headers: Vec<String>,
    /// Headers to over-sign.
    pub oversign: Vec<String>,
    /// How long the signature is valid, in seconds. `None` means no `x=` tag.
    ///
    /// A short expiry limits replay — someone re-sending our signed message
    /// verbatim to a different list — but a message delayed in a queue past the
    /// expiry fails to verify. Seven days is the usual compromise and is what
    /// [`Default`] uses.
    pub expiry_secs: Option<u64>,
    /// Whether to emit the `l=` body-length tag.
    ///
    /// Off, and it should stay off: `l=` lets anyone append arbitrary content
    /// to the body while the signature still verifies, which is a real and
    /// exploited attack, not a theoretical one.
    pub body_length: bool,
}

impl Default for SignerOptions {
    fn default() -> Self {
        Self {
            headers: DEFAULT_SIGNED_HEADERS
                .iter()
                .map(|header| (*header).to_owned())
                .collect(),
            oversign: OVERSIGNED_HEADERS
                .iter()
                .map(|header| (*header).to_owned())
                .collect(),
            expiry_secs: Some(7 * 24 * 3600),
            body_length: false,
        }
    }
}

/// Borrows a [`DkimKey`] for one signing operation.
///
/// `DkimSigner::from_key` takes its key **by value** and `DkimKey` is not
/// `Clone` — a private key that could be cloned is a private key that ends up
/// in two places. Rather than reloading the key from DER for every message,
/// this newtype forwards the two trait methods to a borrow, so a [`SigningKey`]
/// can be built once and used for the lifetime of the process.
struct KeyRef<'a>(&'a DkimKey);

impl mail_auth::common::crypto::SigningKey for KeyRef<'_> {
    type Hasher = Sha256;

    fn sign(&self, input: impl Writable) -> mail_auth::Result<Vec<u8>> {
        mail_auth::common::crypto::SigningKey::sign(self.0, input)
    }

    fn algorithm(&self) -> Algorithm {
        mail_auth::common::crypto::SigningKey::algorithm(self.0)
    }
}

/// Sign `message`, returning the `DKIM-Signature:` header line to prepend.
///
/// The returned string ends with CRLF and is prepended **verbatim** to the
/// message bytes. It is not inserted anywhere else: DKIM canonicalises the
/// headers it signs in the order given by `h=`, and the signature header's own
/// position is free, but prepending keeps the signed bytes byte-identical to
/// what was hashed.
///
/// Relaxed/relaxed canonicalisation, because simple/simple breaks on any
/// whitespace change and every mailing list makes one.
pub fn sign(key: &SigningKey, message: &[u8], options: &SignerOptions) -> Result<String> {
    let mut headers: Vec<String> = options.headers.clone();
    headers.extend(options.oversign.iter().cloned());

    let mut signer = DkimSigner::from_key(KeyRef(&key.key))
        .domain(key.domain.clone())
        .selector(key.selector.clone())
        .headers(headers)
        .header_canonicalization(Canonicalization::Relaxed)
        .body_canonicalization(Canonicalization::Relaxed)
        .body_length(options.body_length);
    if let Some(expiry) = options.expiry_secs {
        signer = signer.expiration(expiry);
    }

    let signature = signer
        .sign(message)
        .map_err(|err| MailError::Dkim(err.to_string()))?;
    Ok(signature.to_header())
}

/// Sign with every key and prepend all the signatures.
///
/// RFC 8463 §4: publish an RSA key and an Ed25519 key, sign with both. A
/// verifier that does not understand `k=ed25519` ignores that signature and
/// uses the RSA one; a verifier that does gets the stronger algorithm. Signing
/// with Ed25519 alone means older verifiers see *no* DKIM signature at all.
pub fn sign_with_all(
    keys: &[SigningKey],
    message: &[u8],
    options: &SignerOptions,
) -> Result<Vec<u8>> {
    if keys.is_empty() {
        return Err(MailError::Dkim("no signing key configured".into()));
    }
    let mut prefix = String::new();
    for key in keys {
        prefix.push_str(&sign(key, message, options)?);
    }
    let mut out = Vec::with_capacity(prefix.len().saturating_add(message.len()));
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim::keygen;

    const MESSAGE: &[u8] = b"From: Amy <amy@acme.com>\r\n\
To: Lead <lead@example.com>\r\n\
Subject: Quick question\r\n\
Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n\
Message-ID: <abc@acme.com>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain\r\n\
List-Unsubscribe: <https://track.acme.com/u/abc>\r\n\
List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
\r\n\
Hello there.\r\n";

    fn rsa_key() -> SigningKey {
        let generated = keygen::generate_rsa(2048).expect("generate");
        SigningKey::rsa_pkcs1("acme.com", "tp1", &generated.private_der).expect("load")
    }

    #[test]
    fn an_rsa_signature_names_the_domain_selector_and_algorithm() {
        let header = sign(&rsa_key(), MESSAGE, &SignerOptions::default()).expect("sign");
        assert!(header.starts_with("DKIM-Signature: "), "{header}");
        assert!(header.contains("a=rsa-sha256"), "{header}");
        assert!(header.contains("d=acme.com"), "{header}");
        assert!(header.contains("s=tp1"), "{header}");
        assert!(header.contains("c=relaxed/relaxed"), "{header}");
        assert!(header.ends_with("\r\n"), "the header must be prependable");
    }

    #[test]
    fn ed25519_keys_sign_too() {
        let generated = keygen::generate_ed25519().expect("generate");
        let key = SigningKey::ed25519("acme.com", "tp1ed", &generated.private_der).expect("load");
        let header = sign(&key, MESSAGE, &SignerOptions::default()).expect("sign");
        assert!(header.contains("a=ed25519-sha256"), "{header}");
    }

    #[test]
    fn the_unsubscribe_headers_are_covered() {
        let header = sign(&rsa_key(), MESSAGE, &SignerOptions::default()).expect("sign");
        let lower = header.to_ascii_lowercase();
        assert!(
            lower.contains("list-unsubscribe"),
            "an unsigned List-Unsubscribe can be repointed in transit: {header}"
        );
        assert!(lower.contains("list-unsubscribe-post"), "{header}");
    }

    #[test]
    fn received_is_never_signed() {
        let header = sign(&rsa_key(), MESSAGE, &SignerOptions::default()).expect("sign");
        assert!(
            !header.to_ascii_lowercase().contains("received"),
            "signing Received guarantees failure at the first relay: {header}"
        );
    }

    #[test]
    fn identity_headers_are_over_signed() {
        let header = sign(&rsa_key(), MESSAGE, &SignerOptions::default()).expect("sign");
        let h_tag = header
            .split("h=")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            h_tag.matches("from").count() >= 2,
            "From must appear twice so no second instance can be added: {h_tag}"
        );
    }

    #[test]
    fn the_body_length_tag_is_off_by_default() {
        let header = sign(&rsa_key(), MESSAGE, &SignerOptions::default()).expect("sign");
        assert!(
            !header.contains("; l="),
            "l= lets anyone append to a signed body: {header}"
        );
    }

    #[test]
    fn dual_signing_prepends_two_signatures() {
        let (rsa, ed) = keygen::generate_dual(2048).expect("generate");
        let keys = vec![
            SigningKey::rsa_pkcs1("acme.com", "tp1", &rsa.private_der).expect("rsa"),
            SigningKey::ed25519("acme.com", "tp1ed", &ed.private_der).expect("ed"),
        ];
        let signed = sign_with_all(&keys, MESSAGE, &SignerOptions::default()).expect("sign");
        let text = String::from_utf8_lossy(&signed);
        assert_eq!(text.matches("DKIM-Signature:").count(), 2, "{text}");
        assert!(text.contains("Hello there."), "the body must survive");
    }

    #[test]
    fn signing_with_no_key_is_an_error_not_an_unsigned_message() {
        assert!(sign_with_all(&[], MESSAGE, &SignerOptions::default()).is_err());
    }

    #[test]
    fn a_key_never_prints_itself() {
        let rendered = format!("{:?}", rsa_key());
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}
