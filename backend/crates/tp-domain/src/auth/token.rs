//! Credential formats: what a session token and an API key look like on the
//! wire, and how each is taken apart again.
//!
//! Only the **shape** lives here. Digesting a token is `tp-db`'s job, because
//! the pepper it needs is derived from the master key and the master key has no
//! business in a crate with no I/O. Keeping the shape pure is what makes
//! "does `tp_live_…` parse into a key id and a secret" a unit test.
//!
//! # Two credentials, two digest strategies, on purpose
//!
//! SPEC.md §7 / design-schema.md C-13 settles it:
//!
//! - A **session token** is stored as `HMAC-SHA256(session_pepper, token)`. The
//!   pepper is derived from `TP_ENCRYPTION_KEY`, which is not in the database,
//!   so a stolen dump does not yield working sessions.
//! - An **API key secret** is stored as a plain `SHA-256`. The secret is 256
//!   bits of CSPRNG output, so there is no dictionary to slow down, and this
//!   check runs on every API request rather than once per login.
//!
//! Both columns are `bytea … check (octet_length(...) = 32)`, so the schema
//! does not care which was used; the code has to, and this is where it is
//! written down.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::TryRngCore as _;
use uuid::Uuid;

use crate::ids::ApiKeyId;

/// The prefix on every session token. Greppable in a log or a leaked file.
pub const SESSION_TOKEN_PREFIX: &str = "tp_sess_";

/// Bytes of CSPRNG output behind a session token and an API-key secret.
pub const SECRET_BYTES: usize = 32;

/// How many characters of `public_id` are kept in `api_key.secret_prefix` for
/// display (design-api.md §2.2: `tp_live_01J9X0H7K3Q8…`).
pub const DISPLAY_PREFIX_LEN: usize = 12;

/// Crockford's base32 alphabet, exactly as `0010_access_api_key.sql` spells it
/// in the `public_id` check constraint. `I`, `L`, `O` and `U` are absent.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters in a Crockford-base32 UUID. 26 × 5 = 130 bits ≥ 128.
pub const PUBLIC_ID_LEN: usize = 26;

/// The OS CSPRNG could not produce bytes.
///
/// Returned rather than panicked. A self-hosted box with an exhausted entropy
/// source should refuse to mint a credential, not abort mid-request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the operating system could not supply random bytes")]
pub struct EntropyUnavailable;

/// `SECRET_BYTES` from the OS CSPRNG.
fn random_secret() -> Result<[u8; SECRET_BYTES], EntropyUnavailable> {
    let mut bytes = [0_u8; SECRET_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| EntropyUnavailable)?;
    Ok(bytes)
}

/// A freshly minted session token, in the form the cookie carries.
///
/// Never `Debug`-printed in full: a token in a log line is a session anyone
/// reading the log can assume.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(String);

impl SessionToken {
    /// Mint one.
    pub fn generate() -> Result<Self, EntropyUnavailable> {
        let bytes = random_secret()?;
        Ok(Self(format!(
            "{SESSION_TOKEN_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        )))
    }

    /// Accept a token presented by a client.
    ///
    /// Shape only: the length and the alphabet. Whether it names a live session
    /// is a database question. Rejecting the wrong shape here means a malformed
    /// cookie costs no query.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let body = value.strip_prefix(SESSION_TOKEN_PREFIX)?;
        let decoded = URL_SAFE_NO_PAD.decode(body).ok()?;
        (decoded.len() == SECRET_BYTES).then(|| Self(value.to_owned()))
    }

    /// The bytes to feed the HMAC. The whole token, prefix included, so a
    /// token cannot be re-labelled into a different credential class.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The value to put in the cookie. Call this exactly where it is needed.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

/// A single-use token that travels in a link: invitations, password resets,
/// email verification, MFA challenges.
///
/// Same entropy as a session token, no prefix — it appears in a URL and every
/// extra character is one more chance for a mail client to break the link.
/// Stored as `sha256(token)` in the `token_sha256` column of whichever table
/// issued it; these are one-shot and short-lived, so a pepper buys nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkToken(String);

impl LinkToken {
    /// Mint one.
    pub fn generate() -> Result<Self, EntropyUnavailable> {
        Ok(Self(URL_SAFE_NO_PAD.encode(random_secret()?)))
    }

    /// Accept one from a query string or a request body.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
        (decoded.len() == SECRET_BYTES).then(|| Self(value.to_owned()))
    }

    /// The bytes to digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The value to embed in a link.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LinkToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkToken(<redacted>)")
    }
}

/// Which key set a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEnvironment {
    /// The real thing.
    Live,
    /// A key an integration test may hold. Same code path, different label, so
    /// a leaked test key is distinguishable at a glance.
    Test,
}

impl KeyEnvironment {
    /// The segment written into the key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Test => "test",
        }
    }

    /// Parse the segment.
    #[must_use]
    pub const fn parse(value: &str) -> Option<Self> {
        match value.as_bytes() {
            b"live" => Some(Self::Live),
            b"test" => Some(Self::Test),
            _ => None,
        }
    }
}

impl fmt::Display for KeyEnvironment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A presented API key, taken apart.
///
/// `tp_<env>_<26-char Crockford base32 key id>_<43-char base64url secret>`
/// (design-api.md §2.2). The key id is what makes the lookup one indexed
/// equality rather than a scan over every live key.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKeyToken {
    environment: KeyEnvironment,
    public_id: String,
    key_id: ApiKeyId,
    secret: String,
    raw: String,
}

impl ApiKeyToken {
    /// Mint a key for a row that has already been given an id.
    ///
    /// The id is minted first — UUIDv7, in Rust, per SPEC.md §7.26 — so the
    /// row, the key text and the audit entry are all written in one
    /// transaction.
    pub fn generate(
        key_id: ApiKeyId,
        environment: KeyEnvironment,
    ) -> Result<Self, EntropyUnavailable> {
        let secret = URL_SAFE_NO_PAD.encode(random_secret()?);
        let public_id = encode_crockford(key_id.as_uuid());
        let raw = format!("tp_{environment}_{public_id}_{secret}");
        Ok(Self {
            environment,
            public_id,
            key_id,
            secret,
            raw,
        })
    }

    /// Take apart a key presented in an `Authorization: Bearer` header.
    ///
    /// Every failure is the same `None`: a caller that could distinguish "no
    /// such key id" from "wrong secret" would have an oracle.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        // `splitn(4, …)` and not `split`: the secret is base64url and cannot
        // contain '_', but being explicit costs nothing and documents the shape.
        let mut parts = value.splitn(4, '_');
        if parts.next()? != "tp" {
            return None;
        }
        let environment = KeyEnvironment::parse(parts.next()?)?;
        let public_id = parts.next()?;
        let secret = parts.next()?;

        let key_id = decode_crockford(public_id)?;
        let decoded = URL_SAFE_NO_PAD.decode(secret).ok()?;
        if decoded.len() != SECRET_BYTES {
            return None;
        }

        Some(Self {
            environment,
            public_id: public_id.to_owned(),
            key_id: ApiKeyId::from_uuid(key_id),
            secret: secret.to_owned(),
            raw: value.to_owned(),
        })
    }

    /// Which key set this belongs to.
    #[must_use]
    pub const fn environment(&self) -> KeyEnvironment {
        self.environment
    }

    /// The `api_key.public_id` column value — the indexed lookup key.
    #[must_use]
    pub fn public_id(&self) -> &str {
        &self.public_id
    }

    /// The row id this key names. **Unverified** until the secret matches.
    #[must_use]
    pub const fn key_id(&self) -> ApiKeyId {
        self.key_id
    }

    /// The `api_key.secret_prefix` column value: the first twelve characters of
    /// the public id, which is all the UI ever shows.
    #[must_use]
    pub fn display_prefix(&self) -> String {
        self.public_id.chars().take(DISPLAY_PREFIX_LEN).collect()
    }

    /// What the UI renders for an existing key: `tp_live_01J9X0H7K3Q8…`.
    #[must_use]
    pub fn masked(&self) -> String {
        format!(
            "tp_{}_{}…",
            self.environment.as_str(),
            self.display_prefix()
        )
    }

    /// The bytes to digest.
    ///
    /// The **whole key**, not just the secret segment: the digest then covers
    /// the environment and the key id too, so a secret cannot be replayed
    /// against a different row even if the two rows shared one.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.raw.as_bytes()
    }

    /// The full key. Returned to the client exactly once, at creation.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.raw
    }

    /// The secret segment on its own. Exposed for tests that assert the shape.
    #[must_use]
    pub fn secret_segment(&self) -> &str {
        &self.secret
    }
}

impl fmt::Debug for ApiKeyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The masked form is safe: it is what the list endpoint returns.
        write!(f, "ApiKeyToken({})", self.masked())
    }
}

/// Render a UUID as 26 Crockford base32 characters, most significant first.
///
/// The ULID text encoding. The schema's `public_id` check constraint is exactly
/// this alphabet and exactly this length.
#[must_use]
pub fn encode_crockford(uuid: Uuid) -> String {
    let value = uuid.as_u128();
    let mut out = [b'0'; PUBLIC_ID_LEN];
    for (index, slot) in out.iter_mut().enumerate() {
        // Most significant group first. The top group is only 2 bits wide
        // (130 - 128), so the leading character is always 0..=3.
        let shift = 5_u32
            .checked_mul(u32::try_from(PUBLIC_ID_LEN - 1 - index).unwrap_or(0))
            .unwrap_or(0);
        let digit = if shift >= 128 {
            0
        } else {
            usize::try_from((value >> shift) & 0x1f).unwrap_or(0)
        };
        *slot = *CROCKFORD.get(digit).unwrap_or(&b'0');
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The inverse. `None` for the wrong length, an alphabet violation, or a value
/// whose top two bits would overflow 128.
#[must_use]
pub fn decode_crockford(text: &str) -> Option<Uuid> {
    let bytes = text.as_bytes();
    if bytes.len() != PUBLIC_ID_LEN {
        return None;
    }
    let mut value: u128 = 0;
    for byte in bytes {
        let digit = CROCKFORD.iter().position(|c| c == byte)?;
        // 26 × 5 = 130 bits into a 128-bit value: the first shift must not
        // drop a set bit, or two distinct texts would decode to one uuid.
        if value.leading_zeros() < 5 {
            return None;
        }
        value = (value << 5) | u128::try_from(digit).ok()?;
    }
    Some(Uuid::from_u128(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_token_round_trips_and_carries_its_prefix() {
        let token = SessionToken::generate().expect("entropy");
        assert!(token.expose().starts_with(SESSION_TOKEN_PREFIX));
        // 32 bytes base64url-nopad is 43 characters.
        assert_eq!(token.expose().len(), SESSION_TOKEN_PREFIX.len() + 43);
        assert_eq!(SessionToken::parse(token.expose()), Some(token));
    }

    #[test]
    fn a_session_token_is_never_printed_by_debug() {
        let token = SessionToken::generate().expect("entropy");
        let printed = format!("{token:?}");
        assert_eq!(printed, "SessionToken(<redacted>)");
        assert!(!printed.contains(token.expose()));
    }

    #[test]
    fn a_malformed_session_token_costs_no_query() {
        assert!(SessionToken::parse("").is_none());
        assert!(SessionToken::parse("tp_sess_").is_none());
        assert!(SessionToken::parse("tp_sess_short").is_none());
        assert!(SessionToken::parse("tp_sess_!!!!").is_none());
        // Right entropy, wrong class.
        let body = URL_SAFE_NO_PAD.encode([7_u8; SECRET_BYTES]);
        assert!(SessionToken::parse(&body).is_none());
        assert!(SessionToken::parse(&format!("tp_key_{body}")).is_none());
    }

    #[test]
    fn two_session_tokens_are_never_the_same() {
        let a = SessionToken::generate().expect("entropy");
        let b = SessionToken::generate().expect("entropy");
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn a_link_token_round_trips_with_no_prefix() {
        let token = LinkToken::generate().expect("entropy");
        assert_eq!(token.expose().len(), 43);
        assert_eq!(LinkToken::parse(token.expose()), Some(token));
        assert!(LinkToken::parse("nope").is_none());
        assert_eq!(
            format!("{:?}", LinkToken::generate().expect("entropy")),
            "LinkToken(<redacted>)"
        );
    }

    #[test]
    fn crockford_encoding_matches_the_schemas_check_constraint() {
        // 0010_access_api_key.sql:
        //   check (public_id ~ '^[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{26}$')
        for _ in 0..256 {
            let id = Uuid::now_v7();
            let encoded = encode_crockford(id);
            assert_eq!(encoded.len(), PUBLIC_ID_LEN);
            assert!(
                encoded.bytes().all(|b| CROCKFORD.contains(&b)),
                "{encoded} uses a character outside Crockford base32"
            );
            assert_eq!(decode_crockford(&encoded), Some(id));
        }
    }

    #[test]
    fn crockford_handles_both_extremes() {
        let zero = Uuid::from_u128(0);
        assert_eq!(encode_crockford(zero), "0".repeat(26));
        assert_eq!(decode_crockford(&"0".repeat(26)), Some(zero));

        let max = Uuid::from_u128(u128::MAX);
        let encoded = encode_crockford(max);
        assert_eq!(decode_crockford(&encoded), Some(max));
        // 26 groups of 5 bits address 130, but the top group only overlaps the
        // value by 3 bits (128 - 125), so the leading digit tops out at 7.
        assert_eq!(encoded.as_bytes().first(), Some(&b'7'));
    }

    #[test]
    fn crockford_refuses_a_text_that_would_not_fit_in_a_uuid() {
        // 'Z' is 31: five set bits in the top group, which is two bits wide.
        // Accepting it would make two texts decode to one key id.
        assert!(decode_crockford(&format!("Z{}", "0".repeat(25))).is_none());
        assert!(decode_crockford(&format!("4{}", "0".repeat(25))).is_some());
    }

    #[test]
    fn crockford_refuses_the_excluded_letters_and_the_wrong_length() {
        assert!(decode_crockford(&format!("I{}", "0".repeat(25))).is_none());
        assert!(decode_crockford(&format!("L{}", "0".repeat(25))).is_none());
        assert!(decode_crockford(&format!("O{}", "0".repeat(25))).is_none());
        assert!(decode_crockford(&format!("U{}", "0".repeat(25))).is_none());
        assert!(decode_crockford(&"0".repeat(25)).is_none());
        assert!(decode_crockford(&"0".repeat(27)).is_none());
        // Lowercase is not the stored form; the schema's regex is uppercase.
        assert!(decode_crockford(&format!("{}a", "0".repeat(25))).is_none());
    }

    #[test]
    fn an_api_key_round_trips_and_names_its_row_in_one_lookup() {
        let id = ApiKeyId::new();
        let key = ApiKeyToken::generate(id, KeyEnvironment::Live).expect("entropy");

        assert!(key.expose().starts_with("tp_live_"));
        let parsed = ApiKeyToken::parse(key.expose()).expect("round trip");
        assert_eq!(parsed.key_id(), id);
        assert_eq!(parsed.public_id(), key.public_id());
        assert_eq!(parsed.secret_segment(), key.secret_segment());
        assert_eq!(parsed.environment(), KeyEnvironment::Live);
        assert_eq!(parsed.as_bytes(), key.as_bytes());
    }

    #[test]
    fn the_prefix_is_greppable_and_the_display_form_reveals_nothing_usable() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        assert_eq!(key.display_prefix().len(), DISPLAY_PREFIX_LEN);
        assert!(key.masked().starts_with("tp_live_"));
        assert!(
            !key.masked().contains(key.secret_segment()),
            "the masked form must never carry the secret"
        );
        assert!(!format!("{key:?}").contains(key.secret_segment()));
        assert!(key.public_id().starts_with(&key.display_prefix()));
    }

    #[test]
    fn a_test_key_is_distinguishable_at_a_glance() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Test).expect("entropy");
        assert!(key.expose().starts_with("tp_test_"));
        assert_eq!(
            ApiKeyToken::parse(key.expose()).map(|k| k.environment()),
            Some(KeyEnvironment::Test)
        );
    }

    #[test]
    fn every_malformed_key_fails_the_same_way() {
        let good = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let public_id = good.public_id().to_owned();
        let secret = good.secret_segment().to_owned();

        for bad in [
            String::new(),
            "tp_live".to_owned(),
            format!("tp_live_{public_id}"),
            format!("xx_live_{public_id}_{secret}"),
            format!("tp_prod_{public_id}_{secret}"),
            format!("tp_live_{}_{secret}", "0".repeat(25)),
            format!("tp_live_{public_id}_short"),
            format!("tp_live_{public_id}_{}", "!".repeat(43)),
            format!("Bearer tp_live_{public_id}_{secret}"),
        ] {
            assert!(ApiKeyToken::parse(&bad).is_none(), "{bad} parsed");
        }
    }

    #[test]
    fn the_digest_input_covers_the_whole_key_not_just_the_secret() {
        // Two rows could in principle be given the same secret segment. If the
        // digest were over the secret alone, one key would authenticate as the
        // other; over the whole key, the ids differ and it cannot.
        let a = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let forged = format!(
            "tp_live_{}_{}",
            encode_crockford(ApiKeyId::new().as_uuid()),
            a.secret_segment()
        );
        let forged = ApiKeyToken::parse(&forged).expect("well-formed");
        assert_ne!(a.as_bytes(), forged.as_bytes());
    }
}
