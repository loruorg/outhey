//! TOTP (RFC 6238) and its enrolment artefacts.
//!
//! Pure: a counter, an HMAC and a truncation. No clock of its own — the caller
//! passes the instant, which is what makes the drift-window and replay tests
//! deterministic (design-backend.md §17.4).
//!
//! # Why this is hand-rolled
//!
//! `totp-rs` is named in design-backend.md §11.5 and in
//! `[workspace.dependencies]`, but it is **not in `Cargo.lock`**, and this
//! build must resolve offline (SPEC.md §8.3). RFC 6238 is a counter, an HMAC
//! and a dynamic truncation; the standard's own test vectors are in the tests
//! below for all three algorithms, which is a stronger guarantee than a
//! dependency nobody has read.
//!
//! # The three rules that make it safe
//!
//! design-ops-security.md §10.5: "30-second step, 6 digits, ±1 window for clock
//! drift. The last accepted step is stored per user and a replay of the same
//! code is rejected — without that, a code observed over the shoulder is valid
//! for 30 more seconds."
//!
//! 1. [`Totp::verify`] takes `last_accepted_step` and refuses anything at or
//!    below it. That is the `user_mfa_factor.last_accepted_step` column.
//! 2. The comparison is constant-time.
//! 3. Enrolment requires one correct code before the factor is confirmed, so a
//!    mis-scanned QR cannot lock anybody out. That is the handler's job; this
//!    module gives it [`Totp::verify`] to do it with.

use core::fmt;
use core::fmt::Write as _;

use hmac::{Hmac, KeyInit as _, Mac as _};
use rand::TryRngCore as _;
use subtle::ConstantTimeEq as _;

/// The RFC 4648 base32 alphabet, which is what authenticator apps read.
///
/// Note this is **not** the Crockford alphabet used for API-key public ids:
/// base32 for a TOTP secret is fixed by every authenticator app in existence.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Bytes in a generated TOTP seed. 160 bits, the RFC 4226 recommendation and
/// what every authenticator app expects.
pub const SECRET_BYTES: usize = 20;

/// The default step, in seconds. `user_mfa_factor.step_seconds` may differ per
/// factor; 30 is what every app defaults to.
pub const DEFAULT_STEP_SECONDS: u8 = 30;

/// How many steps either side of "now" are accepted, for clock drift.
///
/// One step each way is ±30 s. Two would be a 150-second window and would
/// double what a shoulder-surfer can do with a glimpsed code.
pub const DRIFT_STEPS: i64 = 1;

/// Which HMAC a factor uses.
///
/// The column allows all three (`user_mfa_factor.algorithm`), and the default
/// is `SHA1` because Google Authenticator ignores the `algorithm` parameter in
/// the `otpauth://` URI and always computes SHA-1. Offering SHA-256 to a user
/// whose app silently uses SHA-1 produces an enrolment that never verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// RFC 6238's default, and the only one with universal app support.
    #[default]
    Sha1,
    /// Accepted for factors enrolled with an app that honours the parameter.
    Sha256,
    /// As above.
    Sha512,
}

impl Algorithm {
    /// The column value and the `algorithm=` parameter.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    /// Parse the column value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// `HMAC-<alg>(secret, counter)`.
    ///
    /// Written out three times rather than through a generic helper: naming
    /// the bounds a generic would need (`digest::core_api::*`, `hmac::EagerHash`)
    /// means declaring `digest` as a dependency of a crate whose whole point is
    /// having almost none. Three arms is the cheaper price.
    ///
    /// `new_from_slice` cannot fail for HMAC, which accepts a key of any
    /// length. Its `Result` is discharged with an empty digest rather than an
    /// `expect` (the workspace denies `expect_used`), and an empty digest
    /// matches no code — so the impossible branch fails closed.
    fn mac(self, secret: &[u8], counter: u64) -> Vec<u8> {
        let message = counter.to_be_bytes();
        match self {
            Self::Sha1 => match Hmac::<sha1::Sha1>::new_from_slice(secret) {
                Ok(mut mac) => {
                    mac.update(&message);
                    mac.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            },
            Self::Sha256 => match Hmac::<sha2::Sha256>::new_from_slice(secret) {
                Ok(mut mac) => {
                    mac.update(&message);
                    mac.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            },
            Self::Sha512 => match Hmac::<sha2::Sha512>::new_from_slice(secret) {
                Ok(mut mac) => {
                    mac.update(&message);
                    mac.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            },
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A TOTP factor's parameters. The secret is held separately so this can be
/// `Debug`-printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totp {
    /// Which HMAC.
    pub algorithm: Algorithm,
    /// 6 or 8. The column constrains it to those two.
    pub digits: u8,
    /// Seconds per step, 15–120 per the column check.
    pub step_seconds: u8,
}

impl Default for Totp {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Sha1,
            digits: 6,
            step_seconds: DEFAULT_STEP_SECONDS,
        }
    }
}

/// Why a code was not accepted.
///
/// The handler renders all of these identically to the client — a caller that
/// could tell "wrong code" from "already used" would learn when it had guessed
/// right. They are distinct here so the audit log and the metrics can be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not the right number of digits, or not digits at all.
    Malformed,
    /// A correct code for a step already spent. The replay defence.
    Replayed,
    /// No step in the drift window produces this code.
    Wrong,
    /// The parameters on the row are outside what the schema allows.
    BadParameters,
}

impl Totp {
    /// Build from the stored columns, refusing values the schema would not
    /// have allowed in the first place.
    #[must_use]
    pub fn new(algorithm: Algorithm, digits: u8, step_seconds: u8) -> Option<Self> {
        if !matches!(digits, 6 | 8) || !(15..=120).contains(&step_seconds) {
            return None;
        }
        Some(Self {
            algorithm,
            digits,
            step_seconds,
        })
    }

    /// The RFC 6238 step number for a Unix timestamp.
    #[must_use]
    pub fn step_at(self, unix_seconds: i64) -> i64 {
        unix_seconds
            .checked_div(i64::from(self.step_seconds))
            .unwrap_or(0)
    }

    /// The code for one step.
    ///
    /// Zero-padded to [`Totp::digits`]. Returned as a `String` because a
    /// leading zero is part of the code and a number would eat it.
    #[must_use]
    pub fn code_at_step(self, secret: &[u8], step: i64) -> String {
        // A negative step is a pre-1970 clock; treat it as counter 0 rather
        // than wrapping into a huge counter.
        let counter = u64::try_from(step).unwrap_or(0);
        let mac = self.algorithm.mac(secret, counter);

        // RFC 4226 §5.4 dynamic truncation.
        let offset = mac.last().map_or(0, |byte| usize::from(byte & 0x0f));
        let slice = mac.get(offset..offset.saturating_add(4)).unwrap_or(&[]);
        let binary = slice
            .iter()
            .fold(0_u32, |acc, byte| acc.wrapping_shl(8) | u32::from(*byte))
            & 0x7fff_ffff;

        let modulus = 10_u32
            .checked_pow(u32::from(self.digits))
            .unwrap_or(1_000_000);
        let value = binary.checked_rem(modulus).unwrap_or(0);
        format!("{value:0width$}", width = usize::from(self.digits))
    }

    /// The code a client should be showing right now.
    #[must_use]
    pub fn code_at(self, secret: &[u8], unix_seconds: i64) -> String {
        self.code_at_step(secret, self.step_at(unix_seconds))
    }

    /// Verify a presented code.
    ///
    /// `last_accepted_step` is `user_mfa_factor.last_accepted_step`. On success
    /// the caller **must** write the returned step back to that column inside
    /// the same transaction, or the replay defence is decoration.
    ///
    /// Comparison is constant time. A timing-distinguishable digit comparison
    /// against a six-digit code is a real oracle when the attacker controls the
    /// request rate.
    pub fn verify(
        self,
        secret: &[u8],
        presented: &str,
        unix_seconds: i64,
        last_accepted_step: Option<i64>,
    ) -> Result<i64, Refusal> {
        if secret.is_empty() {
            return Err(Refusal::BadParameters);
        }
        let presented = presented.trim().replace([' ', '-'], "");
        if presented.chars().count() != usize::from(self.digits)
            || !presented.chars().all(|c| c.is_ascii_digit())
        {
            return Err(Refusal::Malformed);
        }

        let current = self.step_at(unix_seconds);
        let mut matched: Option<i64> = None;
        // Every candidate is evaluated: an early return on the first match
        // would leak, through timing, which side of the window was used.
        for offset in -DRIFT_STEPS..=DRIFT_STEPS {
            let Some(step) = current.checked_add(offset) else {
                continue;
            };
            let candidate = self.code_at_step(secret, step);
            if bool::from(candidate.as_bytes().ct_eq(presented.as_bytes())) {
                matched = Some(step);
            }
        }

        let Some(step) = matched else {
            return Err(Refusal::Wrong);
        };
        if last_accepted_step.is_some_and(|last| step <= last) {
            return Err(Refusal::Replayed);
        }
        Ok(step)
    }

    /// The `otpauth://` URI an authenticator app scans.
    ///
    /// The frontend renders the QR from this; we do not generate an image,
    /// which is why `totp-rs`'s QR feature was never wanted (design-backend.md
    /// §11.5). `issuer` and `account` are percent-encoded, because a workspace
    /// called `Acme / EU` would otherwise produce a URI that does not parse.
    #[must_use]
    pub fn otpauth_uri(self, secret: &[u8], issuer: &str, account: &str) -> String {
        let label = format!("{}:{}", escape(issuer), escape(account));
        format!(
            "otpauth://totp/{label}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
            encode_base32(secret),
            escape(issuer),
            self.algorithm.as_str(),
            self.digits,
            self.step_seconds,
        )
    }
}

/// Percent-encode everything an `otpauth://` label must not contain.
///
/// Deliberately conservative: unreserved characters pass, everything else is
/// escaped. A hand-written allow-list beats guessing which encoder a given
/// authenticator app implements.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A fresh 160-bit seed.
pub fn generate_secret() -> Result<[u8; SECRET_BYTES], super::token::EntropyUnavailable> {
    let mut bytes = [0_u8; SECRET_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| super::token::EntropyUnavailable)?;
    Ok(bytes)
}

/// RFC 4648 base32, unpadded — the form an authenticator app accepts typed in
/// by hand when the camera will not focus.
#[must_use]
pub fn encode_base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits = bits.saturating_add(8);
        while bits >= 5 {
            bits = bits.saturating_sub(5);
            let index = usize::from((buffer >> bits) & 0x1f);
            out.push(char::from(*BASE32.get(index).unwrap_or(&b'A')));
        }
    }
    if bits > 0 {
        let index = usize::from((buffer << (5 - bits)) & 0x1f);
        out.push(char::from(*BASE32.get(index).unwrap_or(&b'A')));
    }
    out
}

/// The inverse, tolerating lowercase, spaces and padding — because people type
/// these by hand.
#[must_use]
pub fn decode_base32(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u16 = 0;
    let mut bits: u8 = 0;
    for c in text.chars() {
        if c == '=' || c == ' ' || c == '-' {
            continue;
        }
        let upper = c.to_ascii_uppercase() as u8;
        let index = BASE32.iter().position(|b| *b == upper)?;
        buffer = (buffer << 5) | u16::try_from(index).ok()?;
        bits = bits.saturating_add(5);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B: the SHA-1 seed is the ASCII string "12345678901234567890".
    const SEED_SHA1: &[u8] = b"12345678901234567890";
    /// The SHA-256 seed is that string extended to 32 bytes.
    const SEED_SHA256: &[u8] = b"12345678901234567890123456789012";
    /// The SHA-512 seed is it extended to 64 bytes.
    const SEED_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn eight_digit(algorithm: Algorithm) -> Totp {
        Totp {
            algorithm,
            digits: 8,
            step_seconds: 30,
        }
    }

    #[test]
    fn rfc_6238_appendix_b_sha1_vectors() {
        let totp = eight_digit(Algorithm::Sha1);
        for (time, expected) in [
            (59_i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(totp.code_at(SEED_SHA1, time), expected, "t={time}");
        }
    }

    #[test]
    fn rfc_6238_appendix_b_sha256_vectors() {
        let totp = eight_digit(Algorithm::Sha256);
        for (time, expected) in [
            (59_i64, "46119246"),
            (1_111_111_109, "68084774"),
            (1_111_111_111, "67062674"),
            (1_234_567_890, "91819424"),
            (2_000_000_000, "90698825"),
            (20_000_000_000, "77737706"),
        ] {
            assert_eq!(totp.code_at(SEED_SHA256, time), expected, "t={time}");
        }
    }

    #[test]
    fn rfc_6238_appendix_b_sha512_vectors() {
        let totp = eight_digit(Algorithm::Sha512);
        for (time, expected) in [
            (59_i64, "90693936"),
            (1_111_111_109, "25091201"),
            (1_111_111_111, "99943326"),
            (1_234_567_890, "93441116"),
            (2_000_000_000, "38618901"),
            (20_000_000_000, "47863826"),
        ] {
            assert_eq!(totp.code_at(SEED_SHA512, time), expected, "t={time}");
        }
    }

    #[test]
    fn a_six_digit_code_keeps_its_leading_zeros() {
        let totp = Totp::default();
        // Search for a step whose code starts with a zero and assert the width
        // is preserved — a numeric return type would silently drop it.
        let found = (0..5_000)
            .map(|step| totp.code_at_step(SEED_SHA1, step))
            .find(|code| code.starts_with('0'))
            .expect("a leading zero occurs within 5000 steps");
        assert_eq!(found.len(), 6);
    }

    #[test]
    fn the_current_code_verifies() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let code = totp.code_at(SEED_SHA1, now);
        assert_eq!(
            totp.verify(SEED_SHA1, &code, now, None),
            Ok(totp.step_at(now))
        );
    }

    #[test]
    fn one_step_of_drift_is_accepted_in_both_directions() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let step = totp.step_at(now);

        let previous = totp.code_at_step(SEED_SHA1, step - 1);
        let next = totp.code_at_step(SEED_SHA1, step + 1);
        assert_eq!(totp.verify(SEED_SHA1, &previous, now, None), Ok(step - 1));
        assert_eq!(totp.verify(SEED_SHA1, &next, now, None), Ok(step + 1));
    }

    #[test]
    fn two_steps_of_drift_is_not() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let step = totp.step_at(now);
        let stale = totp.code_at_step(SEED_SHA1, step - 2);
        assert_eq!(
            totp.verify(SEED_SHA1, &stale, now, None),
            Err(Refusal::Wrong)
        );
    }

    #[test]
    fn a_code_cannot_be_used_twice() {
        // The whole point of user_mfa_factor.last_accepted_step: a code seen
        // over somebody's shoulder must not be valid for the rest of its window.
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let code = totp.code_at(SEED_SHA1, now);

        let step = totp
            .verify(SEED_SHA1, &code, now, None)
            .expect("first use is accepted");
        assert_eq!(
            totp.verify(SEED_SHA1, &code, now, Some(step)),
            Err(Refusal::Replayed)
        );
        // And the step before it is dead too, not merely the exact one.
        let previous = totp.code_at_step(SEED_SHA1, step - 1);
        assert_eq!(
            totp.verify(SEED_SHA1, &previous, now, Some(step)),
            Err(Refusal::Replayed)
        );
        // The next step still works: the account is not bricked.
        let next_code = totp.code_at_step(SEED_SHA1, step + 1);
        assert_eq!(
            totp.verify(SEED_SHA1, &next_code, now, Some(step)),
            Ok(step + 1)
        );
    }

    #[test]
    fn a_malformed_code_is_refused_before_any_hmac_runs() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        for bad in ["", "12345", "1234567", "abcdef", "12345a", "  "] {
            assert_eq!(
                totp.verify(SEED_SHA1, bad, now, None),
                Err(Refusal::Malformed),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn whitespace_and_grouping_a_user_typed_are_tolerated() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let code = totp.code_at(SEED_SHA1, now);
        let grouped = format!("{} {}", &code[..3], &code[3..]);
        let hyphenated = format!("{}-{}", &code[..3], &code[3..]);
        assert!(totp.verify(SEED_SHA1, &grouped, now, None).is_ok());
        assert!(totp.verify(SEED_SHA1, &hyphenated, now, None).is_ok());
        assert!(
            totp.verify(SEED_SHA1, &format!("  {code}  "), now, None)
                .is_ok()
        );
    }

    #[test]
    fn an_empty_secret_verifies_nothing() {
        let totp = Totp::default();
        assert_eq!(
            totp.verify(&[], "123456", 1_700_000_000, None),
            Err(Refusal::BadParameters)
        );
    }

    #[test]
    fn parameters_outside_the_column_checks_are_refused() {
        // user_mfa_factor: digits in (6, 8), step_seconds between 15 and 120.
        assert!(Totp::new(Algorithm::Sha1, 6, 30).is_some());
        assert!(Totp::new(Algorithm::Sha1, 8, 120).is_some());
        assert!(Totp::new(Algorithm::Sha1, 7, 30).is_none());
        assert!(Totp::new(Algorithm::Sha1, 6, 14).is_none());
        assert!(Totp::new(Algorithm::Sha1, 6, 121).is_none());
    }

    #[test]
    fn algorithms_round_trip_through_their_column_values() {
        for algorithm in [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512] {
            assert_eq!(Algorithm::parse(algorithm.as_str()), Some(algorithm));
        }
        assert_eq!(Algorithm::parse("md5"), None);
        assert_eq!(Algorithm::default(), Algorithm::Sha1);
    }

    #[test]
    fn base32_matches_rfc_4648_test_vectors() {
        assert_eq!(encode_base32(b""), "");
        assert_eq!(encode_base32(b"f"), "MY");
        assert_eq!(encode_base32(b"fo"), "MZXQ");
        assert_eq!(encode_base32(b"foo"), "MZXW6");
        assert_eq!(encode_base32(b"foob"), "MZXW6YQ");
        assert_eq!(encode_base32(b"fooba"), "MZXW6YTB");
        assert_eq!(encode_base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn base32_round_trips_and_tolerates_what_a_person_types() {
        let secret = generate_secret().expect("entropy");
        let encoded = encode_base32(&secret);
        assert_eq!(decode_base32(&encoded).as_deref(), Some(&secret[..]));
        assert_eq!(
            decode_base32(&encoded.to_lowercase()).as_deref(),
            Some(&secret[..])
        );
        let spaced = encoded
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(decode_base32(&spaced).as_deref(), Some(&secret[..]));
        assert_eq!(decode_base32("MZXW6==="), Some(b"foo".to_vec()));
        assert!(decode_base32("MZXW6!").is_none());
    }

    #[test]
    fn two_generated_secrets_differ_and_are_the_right_length() {
        let a = generate_secret().expect("entropy");
        let b = generate_secret().expect("entropy");
        assert_ne!(a, b);
        assert_eq!(a.len(), SECRET_BYTES);
        // 160 bits is 32 base32 characters with no padding.
        assert_eq!(encode_base32(&a).len(), 32);
    }

    #[test]
    fn the_otpauth_uri_is_what_an_authenticator_app_expects() {
        let totp = Totp::default();
        let uri = totp.otpauth_uri(SEED_SHA1, "outhey", "ana@example.com");
        assert!(uri.starts_with("otpauth://totp/outhey:ana%40example.com?"));
        assert!(uri.contains(&format!("secret={}", encode_base32(SEED_SHA1))));
        assert!(uri.contains("issuer=outhey"));
        assert!(uri.contains("algorithm=SHA1"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }

    #[test]
    fn a_branded_issuer_containing_a_slash_does_not_break_the_uri() {
        let uri = Totp::default().otpauth_uri(SEED_SHA1, "Acme / EU", "ana@example.com");
        assert!(!uri.contains("Acme / EU"));
        assert!(uri.contains("Acme%20%2F%20EU"));
        // Exactly one '?' — a raw '/' or '&' in the label would produce more.
        assert_eq!(uri.matches('?').count(), 1);
    }

    #[test]
    fn a_wrong_code_of_the_right_shape_is_simply_wrong() {
        let totp = Totp::default();
        let now = 1_700_000_000_i64;
        let real = totp.code_at(SEED_SHA1, now);
        // Perturb one digit.
        let mut wrong: Vec<char> = real.chars().collect();
        let first = wrong.first().copied().unwrap_or('0');
        let replacement = if first == '9' { '0' } else { '9' };
        if let Some(slot) = wrong.first_mut() {
            *slot = replacement;
        }
        let wrong: String = wrong.into_iter().collect();
        if wrong != real {
            assert_eq!(
                totp.verify(SEED_SHA1, &wrong, now, None),
                Err(Refusal::Wrong)
            );
        }
    }
}
