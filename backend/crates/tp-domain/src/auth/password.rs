//! Password policy. Pure rules, no hashing.
//!
//! The hash itself lives in `tp-db` (that is where `argon2` is declared, per
//! design-backend.md §4.4); what lives here is the decision about whether a
//! proposed password is acceptable at all, because that decision is pure and
//! wants exhaustive tests.
//!
//! # The rules, and why there are so few
//!
//! design-api.md §4.1.1: "12–256 chars. Checked against a bundled list of the
//! 100k most-common passwords and against the email local-part. **No
//! composition rules** (no 'must contain a symbol') — they reduce entropy in
//! practice."
//!
//! Composition rules push people toward `Password1!`. Length and a
//! known-compromised check are the two rules that measurably help, so they are
//! the two rules that ship.
//!
//! # The breach list
//!
//! [`COMMON`] is a small embedded set, not the 100k list. A full list is a
//! ~700 KiB asset that belongs in the build, and the check is written as
//! [`Policy::with_common_list`] so that supplying the real one is a data change
//! rather than a code change. The instance-level switch is
//! `TP_PASSWORD_BREACH_CHECK`, and it is offline in either case — no password
//! or password prefix ever leaves the process (K5).

use crate::error::{DomainError, FieldError, ValidationErrors};

/// The shortest password the product will accept, ever.
///
/// `TP_PASSWORD_MIN_LENGTH` may raise this and may not lower it: an operator
/// who wants an 8-character minimum is asking for a setting that makes their
/// own instance weaker than the product claims to be.
pub const ABSOLUTE_MIN_LENGTH: usize = 12;

/// The longest password accepted, in bytes.
///
/// Argon2 has no meaningful length limit, so this exists only to stop a
/// multi-megabyte body from being hashed. 256 matches design-api.md §4.1.1.
pub const MAX_LENGTH: usize = 256;

/// A small embedded set of passwords that are never acceptable.
///
/// Chosen from the head of the published breach corpora — the entries that
/// appear millions of times. Comparison is case-insensitive and ignores
/// surrounding whitespace, so `Password123` is caught by `password123`.
pub const COMMON: &[&str] = &[
    "123456789012",
    "password1234",
    "qwertyuiop12",
    "administrator",
    "passwordpassword",
    "letmein12345",
    "welcome12345",
    "iloveyou1234",
    "monkey123456",
    "dragon123456",
    "football1234",
    "baseball1234",
    "sunshine1234",
    "princess1234",
    "trustno1trustno1",
    "abcd1234abcd",
    "qwerty123456",
    "1q2w3e4r5t6y",
    "zaq12wsx3edc",
    "changeme1234",
    "correcthorsebatterystaple",
];

/// Why a password was refused.
///
/// Distinct variants rather than one message, because the UI phrases each one
/// differently and a client should be able to branch without parsing prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Shorter than the configured minimum.
    TooShort {
        /// The minimum in force.
        minimum: usize,
    },
    /// Longer than [`MAX_LENGTH`].
    TooLong {
        /// The maximum in force.
        maximum: usize,
    },
    /// On the known-compromised list.
    TooCommon,
    /// Contains, or is contained by, the local part of the account's address.
    ContainsIdentity,
    /// One character repeated, or a run of one repeated short string.
    TooRepetitive,
}

impl Rejection {
    /// The stable `snake_case` code carried in the `errors[]` entry.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooShort { .. } => "too_short",
            Self::TooLong { .. } => "too_long",
            Self::TooCommon => "too_common",
            Self::ContainsIdentity => "contains_identity",
            Self::TooRepetitive => "too_repetitive",
        }
    }

    /// The human-readable explanation. Never echoes the password.
    #[must_use]
    pub fn detail(self) -> String {
        match self {
            Self::TooShort { minimum } => {
                format!("must be at least {minimum} characters")
            }
            Self::TooLong { maximum } => format!("must be at most {maximum} characters"),
            Self::TooCommon => {
                "this password appears in published breach lists; choose another".to_owned()
            }
            Self::ContainsIdentity => "must not contain your email address or name".to_owned(),
            Self::TooRepetitive => {
                "a repeated character or word is not long enough to be a password".to_owned()
            }
        }
    }
}

/// The policy in force on this instance.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    minimum_length: usize,
    breach_check: bool,
    common: &'static [&'static str],
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            minimum_length: ABSOLUTE_MIN_LENGTH,
            breach_check: true,
            common: COMMON,
        }
    }
}

impl Policy {
    /// Build from `TP_PASSWORD_MIN_LENGTH` and `TP_PASSWORD_BREACH_CHECK`.
    ///
    /// A configured minimum below [`ABSOLUTE_MIN_LENGTH`] is raised to it
    /// rather than honoured. The setting exists to make the policy stricter.
    #[must_use]
    pub fn new(minimum_length: usize, breach_check: bool) -> Self {
        Self {
            minimum_length: minimum_length.max(ABSOLUTE_MIN_LENGTH),
            breach_check,
            common: COMMON,
        }
    }

    /// Replace the embedded breach list with a fuller one supplied by the
    /// build. Entries must already be lowercased.
    #[must_use]
    pub const fn with_common_list(mut self, common: &'static [&'static str]) -> Self {
        self.common = common;
        self
    }

    /// The minimum length in force.
    #[must_use]
    pub const fn minimum_length(&self) -> usize {
        self.minimum_length
    }

    /// Check a proposed password.
    ///
    /// `identity` is the account's email address and display name — anything
    /// an attacker already knows. Both are optional so the same function
    /// serves a reset flow that has not resolved a user yet.
    ///
    /// Returns **every** reason it failed, so the UI can show them at once.
    #[must_use]
    pub fn check(&self, password: &str, identity: &[&str]) -> Vec<Rejection> {
        let mut rejections = Vec::new();

        // Count characters, not bytes: a 12-character passphrase in a
        // non-Latin script is 12 characters and 24-plus bytes, and refusing it
        // for being "too short" would be wrong.
        let length = password.chars().count();
        if length < self.minimum_length {
            rejections.push(Rejection::TooShort {
                minimum: self.minimum_length,
            });
        }
        if password.len() > MAX_LENGTH {
            rejections.push(Rejection::TooLong {
                maximum: MAX_LENGTH,
            });
        }

        let folded = password.trim().to_lowercase();

        if self.breach_check && self.common.contains(&folded.as_str()) {
            rejections.push(Rejection::TooCommon);
        }

        if identity.iter().any(|value| overlaps(&folded, value)) {
            rejections.push(Rejection::ContainsIdentity);
        }

        if is_repetitive(&folded) {
            rejections.push(Rejection::TooRepetitive);
        }

        rejections
    }

    /// [`Policy::check`], as a [`DomainError`] pointing at a request field.
    ///
    /// `pointer` is the JSON Pointer of the field being set — `/password`,
    /// `/new_password`. Every rejection becomes one `errors[]` entry, which is
    /// what design-api.md §1.11 renders.
    pub fn validate(
        &self,
        password: &str,
        identity: &[&str],
        pointer: &str,
    ) -> Result<(), DomainError> {
        let rejections = self.check(password, identity);
        if rejections.is_empty() {
            return Ok(());
        }
        let mut errors = ValidationErrors::default();
        for rejection in rejections {
            errors.push(FieldError::new(
                pointer,
                rejection.code(),
                rejection.detail(),
            ));
        }
        Err(DomainError::Validation(errors))
    }
}

/// Does the password overlap something the attacker already knows?
///
/// Checks the whole value and, for an address, its local part: `ana@acme.com`
/// contributes both `ana@acme.com` and `ana`. Fragments shorter than four
/// characters are ignored — refusing every password containing "li" because
/// somebody is called Li is a rule that helps nobody.
fn overlaps(folded_password: &str, identity: &str) -> bool {
    let identity = identity.trim().to_lowercase();
    if identity.is_empty() {
        return false;
    }
    let mut fragments = vec![identity.clone()];
    if let Some((local, _domain)) = identity.split_once('@') {
        fragments.push(local.to_owned());
    }
    fragments
        .iter()
        .filter(|fragment| fragment.chars().count() >= 4)
        .any(|fragment| folded_password.contains(fragment.as_str()))
}

/// Is this a repeated character, or a short string repeated to length?
///
/// `aaaaaaaaaaaa` and `abcabcabcabc` both pass a length check and neither is a
/// password. Any repeat unit up to a third of the length is caught.
fn is_repetitive(folded: &str) -> bool {
    let chars: Vec<char> = folded.chars().collect();
    let length = chars.len();
    if length < 2 {
        return false;
    }
    // A unit of at most length/3 repeated to fill: three or more repeats. Two
    // halves (`horsebattery` twice) is a weak but real passphrase pattern and
    // is deliberately not caught.
    let max_unit = length.checked_div(3).unwrap_or(0);
    (1..=max_unit).any(|unit| {
        length.checked_rem(unit) == Some(0)
            && chars
                .iter()
                .enumerate()
                .all(|(index, c)| index.checked_rem(unit).and_then(|i| chars.get(i)) == Some(c))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::default()
    }

    #[test]
    fn a_reasonable_passphrase_is_accepted() {
        assert!(policy().check("bicycle harbour lantern", &[]).is_empty());
        assert!(policy().check("Tr0ub4dor&3xyzq", &[]).is_empty());
        // Twelve characters exactly, the documented floor.
        assert_eq!("qxfp7wnbrktm".chars().count(), 12);
        assert!(policy().check("qxfp7wnbrktm", &[]).is_empty());
    }

    #[test]
    fn there_are_no_composition_rules() {
        // Long, all-lowercase, no digit and no symbol: accepted, deliberately.
        // design-api.md §4.1.1 forbids composition rules because they reduce
        // entropy in practice.
        assert!(policy().check("meadowlark evening", &[]).is_empty());
    }

    #[test]
    fn eleven_characters_is_short_and_the_message_names_the_minimum() {
        let rejections = policy().check("qxfp7wnbrkt", &[]);
        assert_eq!(rejections, [Rejection::TooShort { minimum: 12 }]);
        assert_eq!(rejections[0].code(), "too_short");
        assert!(rejections[0].detail().contains("12"));
    }

    #[test]
    fn length_is_counted_in_characters_not_bytes() {
        // Twelve CJK characters is 36 bytes and a perfectly good password.
        let password = "一二三四五六七八九十百千";
        assert_eq!(password.chars().count(), 12);
        assert!(password.len() > 12);
        assert!(policy().check(password, &[]).is_empty());
    }

    #[test]
    fn an_absurdly_long_password_is_refused_before_it_reaches_the_hasher() {
        let password = "a".repeat(MAX_LENGTH + 1);
        let rejections = policy().check(&password, &[]);
        assert!(rejections.contains(&Rejection::TooLong {
            maximum: MAX_LENGTH
        }));
    }

    #[test]
    fn a_configured_minimum_may_raise_the_floor_but_never_lower_it() {
        assert_eq!(Policy::new(20, true).minimum_length(), 20);
        assert_eq!(Policy::new(8, true).minimum_length(), ABSOLUTE_MIN_LENGTH);
        assert_eq!(Policy::new(0, true).minimum_length(), ABSOLUTE_MIN_LENGTH);
        assert!(!Policy::new(20, true).check("qxfp7wnbrktm", &[]).is_empty());
    }

    #[test]
    fn a_breached_password_is_refused_case_insensitively() {
        assert!(
            policy()
                .check("password1234", &[])
                .contains(&Rejection::TooCommon)
        );
        assert!(
            policy()
                .check("PassWord1234", &[])
                .contains(&Rejection::TooCommon)
        );
        assert!(
            policy()
                .check("  letmein12345  ", &[])
                .contains(&Rejection::TooCommon)
        );
    }

    #[test]
    fn the_breach_check_can_be_switched_off_by_configuration() {
        let permissive = Policy::new(12, false);
        assert!(permissive.check("password1234", &[]).is_empty());
    }

    #[test]
    fn a_fuller_breach_list_can_be_supplied_without_a_code_change() {
        static EXTRA: &[&str] = &["hunter2hunter2"];
        let strict = Policy::default().with_common_list(EXTRA);
        assert!(
            strict
                .check("hunter2hunter2", &[])
                .contains(&Rejection::TooCommon)
        );
        // The embedded default is replaced, not merged — the caller supplies a
        // complete list.
        assert!(strict.check("password1234", &[]).is_empty());
    }

    #[test]
    fn a_password_containing_the_email_local_part_is_refused() {
        let identity = ["anarocha@example.com"];
        assert!(
            policy()
                .check("anarocha-secret-1", &identity)
                .contains(&Rejection::ContainsIdentity)
        );
        assert!(
            policy()
                .check("my anarocha@example.com pw", &identity)
                .contains(&Rejection::ContainsIdentity)
        );
        assert!(policy().check("meadowlark evening", &identity).is_empty());
    }

    #[test]
    fn a_short_identity_fragment_does_not_ban_half_the_dictionary() {
        // "li@example.com" has a two-character local part. Refusing every
        // password containing "li" would be a rule that helps nobody.
        assert!(
            policy()
                .check("blithe cavalier", &["li@example.com"])
                .is_empty()
        );
    }

    #[test]
    fn a_repeated_character_or_word_is_not_a_password() {
        assert!(
            policy()
                .check("aaaaaaaaaaaa", &[])
                .contains(&Rejection::TooRepetitive)
        );
        assert!(
            policy()
                .check("abcabcabcabc", &[])
                .contains(&Rejection::TooRepetitive)
        );
        assert!(
            policy()
                .check("ababababababab", &[])
                .contains(&Rejection::TooRepetitive)
        );
        // Two halves is not caught: `horsebatteryhorsebattery` is weak but a
        // three-repeat rule is the one with a defensible boundary.
        assert!(!is_repetitive("horsebatteryhorsebattery"));
        assert!(!is_repetitive("bicycle harbour lantern"));
    }

    #[test]
    fn every_reason_is_reported_at_once() {
        // Short, breached and identity-bearing all in one.
        let rejections = policy().check("letmein12345", &["letmein12345@example.com"]);
        assert!(rejections.contains(&Rejection::TooCommon));
        assert!(rejections.contains(&Rejection::ContainsIdentity));
    }

    #[test]
    fn validate_produces_one_field_error_per_reason_at_the_right_pointer() {
        let error = policy()
            .validate("short", &[], "/new_password")
            .expect_err("five characters is not a password");
        let fields = error.field_errors();
        assert!(!fields.is_empty());
        for field in fields {
            assert_eq!(field.pointer.as_deref(), Some("/new_password"));
            assert!(
                !field.detail.contains("short"),
                "must not echo the password"
            );
        }
        assert!(fields.iter().any(|f| f.code == "too_short"));
    }

    #[test]
    fn validate_is_ok_for_an_acceptable_password() {
        assert!(
            policy()
                .validate("bicycle harbour lantern", &["ana@example.com"], "/password")
                .is_ok()
        );
    }
}
