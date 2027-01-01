//! How a payment service signs a webhook: HMAC-SHA256 over `"{seconds}.{raw body}"`.

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac as _};

use super::BillingError;

/// The largest difference between the signed time and the clock, in seconds. An older body is a
/// replay and is refused before it reaches the database.
pub const TOLERANCE_SECONDS: i64 = 300;

fn mac(secret: &[u8], seconds: i64, raw_body: &[u8]) -> Option<Hmac<sha2::Sha256>> {
    // HMAC takes a key of any length, so this cannot fail.
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).ok()?;
    mac.update(seconds.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    Some(mac)
}

/// The signature of a body, as lowercase hex.
#[must_use]
pub fn sign(secret: &[u8], seconds: i64, raw_body: &[u8]) -> String {
    mac(secret, seconds, raw_body)
        .map(|mac| hex::encode(mac.finalize().into_bytes()))
        .unwrap_or_default()
}

/// Check one body against the signatures that came with it.
///
/// There are several while a secret changes, and one match is enough. The comparison takes the same
/// time for each wrong value.
pub fn verify(
    secret: &[u8],
    seconds: i64,
    raw_body: &[u8],
    candidates: &[&str],
    now: DateTime<Utc>,
) -> Result<(), BillingError> {
    if now.timestamp().saturating_sub(seconds).abs() > TOLERANCE_SECONDS {
        return Err(BillingError::SignatureInvalid("its time is too old"));
    }
    let matches = candidates.iter().any(|candidate| {
        hex::decode(candidate).is_ok_and(|bytes| {
            mac(secret, seconds, raw_body).is_some_and(|mac| mac.verify_slice(&bytes).is_ok())
        })
    });
    if matches {
        Ok(())
    } else {
        Err(BillingError::SignatureInvalid("it does not match the body"))
    }
}

/// Split a `Stripe-Signature` header, `t=…,v1=…[,v1=…]`.
pub fn read_header(header: &str) -> Result<(i64, Vec<&str>), BillingError> {
    let mut seconds = None;
    let mut candidates = Vec::new();
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", value)) => seconds = value.parse().ok(),
            Some(("v1", value)) => candidates.push(value),
            _ => {}
        }
    }
    let seconds = seconds.ok_or(BillingError::SignatureInvalid("it has no time"))?;
    Ok((seconds, candidates))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "a unit test that cannot panic cannot fail"
)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_covers_the_time_and_the_body() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).expect("an instant");
        let good = sign(b"secret", 1_800_000_000, b"{}");
        let check = |secret: &[u8], seconds, body: &[u8], candidates: &[&str]| {
            verify(secret, seconds, body, candidates, now).is_ok()
        };
        assert!(check(b"secret", 1_800_000_000, b"{}", &["00", &good]));
        assert!(!check(b"other", 1_800_000_000, b"{}", &[&good]));
        assert!(!check(b"secret", 1_800_000_001, b"{}", &[&good]));
        assert!(!check(b"secret", 1_800_000_000, b"{ }", &[&good]));
        assert!(!check(b"secret", 1_800_000_000, b"{}", &[]));
        let old = sign(b"secret", 1_799_999_699, b"{}");
        assert!(!check(b"secret", 1_799_999_699, b"{}", &[&old]), "a replay");
    }

    #[test]
    fn a_header_without_a_time_is_refused() {
        assert!(read_header("v1=abc").is_err());
        let (seconds, candidates) = read_header("t=17, v1=a,v0=b,v1=c").expect("well formed");
        assert_eq!((seconds, candidates), (17, vec!["a", "c"]));
    }
}
