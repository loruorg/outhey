//! DKIM key generation and the DNS record an operator has to publish.
//!
//! # The 255-octet problem
//!
//! A 2048-bit RSA public key is about 392 base64 characters. A DNS TXT record
//! is a sequence of **character-strings**, each at most 255 octets
//! (RFC 1035 §3.3.14). So the record cannot be one string, and the zone file
//! has to say:
//!
//! ```text
//! default._domainkey IN TXT ( "v=DKIM1; k=rsa; p=MIIBIjANBg…" "…AB" )
//! ```
//!
//! The two strings are concatenated **with no separator** by every resolver, so
//! the split point is arbitrary — but it must exist, and a UI that shows the
//! operator one 400-character line produces a record their DNS provider either
//! rejects or silently truncates. That truncation is the single most common
//! "DKIM is set up but not working" cause, which is why the segmentation lives
//! here rather than being left to the caller.
//!
//! Some providers (Cloudflare, Route 53's console) accept the unsplit form and
//! do the splitting themselves, so [`DkimRecord`] renders both.

use base64::Engine as _;
use mail_auth::dkim::generate::DkimKeyPair;
use zeroize::Zeroizing;

use crate::error::{MailError, Result};

/// Which signing algorithm a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// RSA. Universally verified; the safe default.
    Rsa,
    /// Ed25519, RFC 8463. Shorter records and faster signing, but a receiver
    /// that does not know `k=ed25519` treats the signature as *absent* rather
    /// than invalid — which is why RFC 8463 §4 says to publish both and sign
    /// with both, never Ed25519 alone.
    Ed25519,
}

impl KeyAlgorithm {
    /// The `k=` tag value.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Ed25519 => "ed25519",
        }
    }
}

/// A freshly generated key pair.
///
/// The private key is wrapped in [`Zeroizing`] so that dropping this value
/// wipes it, and `Debug` prints nothing for it. It is DER, ready to be sealed
/// by `tp-db`'s envelope encryption before it touches a disk.
pub struct GeneratedKey {
    /// The algorithm.
    pub algorithm: KeyAlgorithm,
    /// The RSA modulus size, for RSA keys.
    pub bits: Option<usize>,
    /// PKCS#1 DER for RSA, PKCS#8 DER for Ed25519.
    pub private_der: Zeroizing<Vec<u8>>,
    /// PKCS#1 DER for RSA, the raw 32-byte point for Ed25519.
    pub public_der: Vec<u8>,
}

impl std::fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("algorithm", &self.algorithm)
            .field("bits", &self.bits)
            .field("private_der", &"<redacted>")
            .field("public_der_len", &self.public_der.len())
            .finish()
    }
}

impl GeneratedKey {
    /// The `p=` tag value: the public key, base64.
    #[must_use]
    pub fn public_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.public_der)
    }

    /// The DNS record for this key.
    #[must_use]
    pub fn record(&self, selector: &str, domain: &str) -> DkimRecord {
        DkimRecord::new(selector, domain, self.algorithm, &self.public_base64())
    }
}

/// The minimum RSA modulus we will generate.
///
/// 1024-bit DKIM keys are still widely deployed and are treated as weak by
/// Gmail and Outlook; research-deliverability.md §4.2 marks anything below 1024
/// as an outright failure and 1024 itself as a warning. 2048 is the default and
/// the recommendation.
pub const MIN_RSA_BITS: usize = 1024;

/// The default RSA modulus.
pub const DEFAULT_RSA_BITS: usize = 2048;

/// The largest RSA key that reliably fits a TXT record without operators
/// hitting per-record size limits at their DNS provider.
pub const MAX_RSA_BITS: usize = 4096;

/// Generate an RSA key pair.
///
/// Blocking and slow — a 2048-bit key is tens to hundreds of milliseconds, a
/// 4096-bit key can be seconds — so callers on an async runtime must wrap this
/// in `spawn_blocking`. That is not a footnote: doing it inline stalls every
/// other task on the worker thread, and key generation happens on a
/// user-facing request.
pub fn generate_rsa(bits: usize) -> Result<GeneratedKey> {
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(MailError::Dkim(format!(
            "RSA key size {bits} is outside the supported range {MIN_RSA_BITS}–{MAX_RSA_BITS}"
        )));
    }
    let pair = DkimKeyPair::generate_rsa(bits).map_err(|err| MailError::Dkim(err.to_string()))?;
    let (private_der, public_der) = pair.into_inner();
    Ok(GeneratedKey {
        algorithm: KeyAlgorithm::Rsa,
        bits: Some(bits),
        private_der: Zeroizing::new(private_der),
        public_der,
    })
}

/// Generate an Ed25519 key pair (RFC 8463).
pub fn generate_ed25519() -> Result<GeneratedKey> {
    let pair = DkimKeyPair::generate_ed25519().map_err(|err| MailError::Dkim(err.to_string()))?;
    let (private_der, public_der) = pair.into_inner();
    Ok(GeneratedKey {
        algorithm: KeyAlgorithm::Ed25519,
        bits: None,
        private_der: Zeroizing::new(private_der),
        public_der,
    })
}

/// Generate the RFC 8463 §4 pair: one RSA key and one Ed25519 key, to be
/// published under two selectors and used to sign every message twice.
pub fn generate_dual(bits: usize) -> Result<(GeneratedKey, GeneratedKey)> {
    Ok((generate_rsa(bits)?, generate_ed25519()?))
}

/// The maximum length of one TXT character-string, RFC 1035 §3.3.14.
pub const TXT_STRING_MAX: usize = 255;

/// The DNS record an operator publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimRecord {
    /// `<selector>._domainkey.<domain>`.
    pub name: String,
    /// The complete record value, unsplit.
    pub value: String,
    /// The value split into ≤255-octet character-strings.
    pub segments: Vec<String>,
}

impl DkimRecord {
    /// Build a record for a public key.
    #[must_use]
    pub fn new(selector: &str, domain: &str, algorithm: KeyAlgorithm, public_base64: &str) -> Self {
        // `v=DKIM1` first, per RFC 6376 §3.6.1. `k=` is omitted for RSA by many
        // generators because RSA is the default, but stating it costs four
        // characters and removes a class of "why does this not verify" ticket.
        // `t=s` is deliberately absent: it forbids subdomain signing, and this
        // product signs for subdomains routinely.
        let value = format!("v=DKIM1; k={}; p={public_base64}", algorithm.tag());
        let segments = segment(&value);
        Self {
            name: format!("{selector}._domainkey.{domain}"),
            value,
            segments,
        }
    }

    /// The zone-file line, with the value split into quoted strings.
    ///
    /// This is the form to show an operator running BIND, `knotc`, or any DNS
    /// provider that does not split for them.
    #[must_use]
    pub fn zone_line(&self) -> String {
        let quoted: Vec<String> = self
            .segments
            .iter()
            .map(|segment| format!("\"{segment}\""))
            .collect();
        if quoted.len() == 1 {
            format!("{} IN TXT {}", self.name, quoted.join(" "))
        } else {
            format!("{} IN TXT ( {} )", self.name, quoted.join(" "))
        }
    }

    /// Does this record need splitting at all?
    #[must_use]
    pub fn needs_segmentation(&self) -> bool {
        self.segments.len() > 1
    }
}

/// Split a record value into ≤255-octet character-strings.
///
/// Splits on **octets**, not characters. A DKIM record is ASCII by
/// construction, but this function is also used for the DMARC and MTA-STS
/// records an operator publishes, and one non-ASCII character in a `rua=`
/// address would otherwise produce a chunk boundary inside a UTF-8 sequence.
#[must_use]
pub fn segment(value: &str) -> Vec<String> {
    if value.len() <= TXT_STRING_MAX {
        return vec![value.to_owned()];
    }
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let mut end = start.saturating_add(TXT_STRING_MAX).min(bytes.len());
        // Never split inside a UTF-8 sequence.
        while end > start && !value.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        if end == start {
            // A single character longer than 255 octets cannot exist in UTF-8;
            // if we somehow got here, take the byte window and let the lossy
            // conversion handle it rather than looping forever.
            end = start.saturating_add(TXT_STRING_MAX).min(bytes.len());
            out.push(
                String::from_utf8_lossy(bytes.get(start..end).unwrap_or_default()).into_owned(),
            );
        } else {
            out.push(value.get(start..end).unwrap_or_default().to_owned());
        }
        start = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_2048_bit_record_is_segmented() {
        let key = generate_rsa(2048).expect("2048-bit generation must work");
        let record = key.record("tp1", "acme.com");
        assert_eq!(record.name, "tp1._domainkey.acme.com");
        assert!(record.value.starts_with("v=DKIM1; k=rsa; p="));
        assert!(
            record.needs_segmentation(),
            "a 2048-bit key does not fit one 255-octet string; if this ever \
             passes, the segmentation the operator needs has silently stopped"
        );
        assert!(record.segments.iter().all(|s| s.len() <= TXT_STRING_MAX));
        assert_eq!(record.segments.concat(), record.value);
    }

    #[test]
    fn an_ed25519_record_fits_one_string() {
        let key = generate_ed25519().expect("ed25519 generation must work");
        let record = key.record("tp1ed", "acme.com");
        assert!(record.value.contains("k=ed25519"));
        assert!(!record.needs_segmentation());
        assert!(record.zone_line().contains(" IN TXT \""));
        assert!(
            !record.zone_line().contains('('),
            "no parentheses for one string"
        );
    }

    #[test]
    fn the_zone_line_parenthesises_a_split_record() {
        let record = DkimRecord::new("s", "acme.com", KeyAlgorithm::Rsa, &"A".repeat(400));
        let line = record.zone_line();
        assert!(
            line.starts_with("s._domainkey.acme.com IN TXT ( \""),
            "{line}"
        );
        assert!(line.ends_with("\" )"), "{line}");
        assert_eq!(line.matches('"').count(), 4, "two quoted strings: {line}");
    }

    #[test]
    fn segmentation_never_exceeds_255_octets() {
        for len in [0, 1, 254, 255, 256, 400, 1000, 2049] {
            let value = "x".repeat(len);
            let segments = segment(&value);
            assert!(
                segments.iter().all(|s| s.len() <= TXT_STRING_MAX),
                "len {len}"
            );
            assert_eq!(segments.concat(), value, "len {len} must round-trip");
        }
    }

    #[test]
    fn segmentation_does_not_split_a_utf8_sequence() {
        // 'é' is two octets; 128 of them straddle the 255-octet boundary.
        let value = "é".repeat(200);
        let segments = segment(&value);
        assert_eq!(segments.concat(), value);
        assert!(segments.iter().all(|s| s.len() <= TXT_STRING_MAX));
    }

    #[test]
    fn weak_and_absurd_key_sizes_are_refused() {
        assert!(generate_rsa(512).is_err());
        assert!(generate_rsa(8192).is_err());
    }

    #[test]
    fn a_generated_key_never_prints_its_private_half() {
        let key = generate_ed25519().expect("must generate");
        let rendered = format!("{key:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(&*key.private_der);
        assert!(!rendered.contains(&encoded));
    }
}
