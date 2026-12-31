//! Address normalisation for comparison (lowercase, trim; never dot-folding).
//!
//! `EmailAddress` is the type every other module compares, suppresses and keys
//! on. Three decisions in it are load-bearing:
//!
//! 1. **The domain is lowercased; the local part is not.** RFC 5321 §2.4 is
//!    explicit that only the domain is case-insensitive and that the local part
//!    "MUST BE interpreted and assigned semantics only by the host specified in
//!    the domain part". In practice every mainstream provider folds case, but
//!    *we* do not get to decide that for someone else's mail server, and a
//!    suppression list that folds case would silently suppress a different
//!    mailbox. [`EmailAddress::comparison_key`] applies the pragmatic fold for
//!    dedupe; the stored value keeps what the operator supplied.
//!
//! 2. **No dot-folding, ever.** `bob.smith@gmail.com` and `bobsmith@gmail.com`
//!    are the same Gmail mailbox and *different* mailboxes almost everywhere
//!    else. Applying Gmail's rule generally would merge two real people. The
//!    module doc comment inherited from WP-01 says "never dot-folding" and that
//!    is exactly right.
//!
//! 3. **Plus-addressing is preserved.** `bob+outhey@x.com` unsubscribing must
//!    not unsubscribe `bob@x.com`, and vice versa: they are different consents.

use core::fmt;
use core::str::FromStr;

/// Maximum octets in the local part, RFC 5321 §4.5.3.1.1. `[RFC]`
pub const MAX_LOCAL_OCTETS: usize = 64;

/// Maximum octets in the domain, RFC 5321 §4.5.3.1.2. `[RFC]`
pub const MAX_DOMAIN_OCTETS: usize = 255;

/// Maximum octets in a complete forward path including the angle brackets,
/// RFC 5321 §4.5.3.1.3. `[RFC]` The addr-spec itself is therefore at most 254.
pub const MAX_PATH_OCTETS: usize = 256;

/// Role addresses that are suppressed by default.
///
/// research-deliverability.md §6.8 `[PRODUCT]`: *"Suppress `abuse@` /
/// `postmaster@` by default (mailing those is how you get reported)."*
pub const BLOCKED_ROLE_LOCALS: [&str; 9] = [
    "abuse",
    "postmaster",
    "noc",
    "security",
    "hostmaster",
    "webmaster",
    "spam",
    "privacy",
    "dpo",
];

/// Role addresses that are *flagged* but still mailable.
///
/// research-deliverability.md §6.8 `[PRODUCT]`: *"flag `info@`, `sales@`,
/// `support@`, `contact@`, `hello@` as role addresses with a warning but allow
/// sending, since B2B outreach legitimately targets them."*
pub const WARNED_ROLE_LOCALS: [&str; 9] = [
    "info",
    "sales",
    "support",
    "contact",
    "hello",
    "team",
    "office",
    "admin",
    "enquiries",
];

/// How a role address should be treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleClass {
    /// Not a role address.
    Personal,
    /// A role address that is legitimate B2B outreach. Warn, allow.
    Warned,
    /// A role address that must not be mailed. Suppress by default.
    Blocked,
}

/// Why an address did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressError {
    /// No `@`, or more than one outside a quoted local part.
    #[error("an address needs exactly one `@` outside quotes")]
    AtSign,
    /// The local part is empty, over-long, or has illegal syntax.
    #[error("invalid local part: {0}")]
    LocalPart(&'static str),
    /// The domain is empty, over-long, or has illegal syntax.
    #[error("invalid domain: {0}")]
    Domain(&'static str),
    /// The whole address exceeds the RFC 5321 path limit.
    #[error("address is {0} octets; RFC 5321 §4.5.3.1.3 allows 254")]
    TooLong(usize),
    /// A character that must never reach a header (CR, LF, NUL).
    #[error("address contains a control character")]
    ControlCharacter,
}

/// A syntactically valid RFC 5321 addr-spec, with the domain normalised.
///
/// Constructing one is the only way to get an address into the rest of the
/// domain layer, so "did anyone validate this?" has a compiler-checked answer.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(into = "String")]
pub struct EmailAddress {
    /// `local@domain`, with `domain` already lowercased and A-labelled.
    text: String,
    /// Byte index of the `@`, so `local` and `domain` are free to take.
    at: usize,
}

impl EmailAddress {
    /// Parse and normalise an address.
    ///
    /// Normalisation applied: surrounding whitespace and a single pair of angle
    /// brackets are stripped; the domain is lowercased and its trailing root
    /// dot removed. The local part is left byte-for-byte as supplied.
    pub fn parse(input: &str) -> Result<Self, AddressError> {
        let raw = input.trim();
        let raw = raw
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(raw)
            .trim();

        if raw.chars().any(char::is_control) {
            return Err(AddressError::ControlCharacter);
        }

        let at = split_at_sign(raw)?;
        let local = raw.get(..at).ok_or(AddressError::AtSign)?;
        let domain = raw.get(at + 1..).ok_or(AddressError::AtSign)?;

        validate_local(local)?;
        let domain = normalize_domain(domain)?;

        let text = format!("{local}@{domain}");
        if text.len() > MAX_PATH_OCTETS - 2 {
            return Err(AddressError::TooLong(text.len()));
        }

        Ok(Self { text, at })
    }

    /// The local part, exactly as supplied.
    #[must_use]
    pub fn local(&self) -> &str {
        self.text.get(..self.at).unwrap_or_default()
    }

    /// The domain, lowercased with no trailing dot.
    #[must_use]
    pub fn domain(&self) -> &str {
        self.text.get(self.at + 1..).unwrap_or_default()
    }

    /// The full `local@domain`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The key used for suppression, dedupe and reply matching.
    ///
    /// This *is* case-folded on the local part, and the fold is the pragmatic
    /// compromise: every provider a cold-email tool talks to folds case, and a
    /// suppression that missed `Bob@x.com` after `bob@x.com` unsubscribed would
    /// be a compliance failure (research-deliverability.md §9). The fold lives
    /// here, on an explicitly named method, rather than in the constructor, so
    /// the address we *display* and the address we *send to* stay verbatim.
    ///
    /// Dots are **not** removed and `+tags` are **not** stripped — see the
    /// module docs.
    #[must_use]
    pub fn comparison_key(&self) -> String {
        self.text.to_lowercase()
    }

    /// Whether this is a role address, and how it should be treated.
    #[must_use]
    pub fn role_class(&self) -> RoleClass {
        let local = self.local().to_ascii_lowercase();
        // A `+tag` does not stop `abuse+x@` from being the abuse mailbox.
        let base = local.split('+').next().unwrap_or(&local);
        if BLOCKED_ROLE_LOCALS.contains(&base) {
            RoleClass::Blocked
        } else if WARNED_ROLE_LOCALS.contains(&base) {
            RoleClass::Warned
        } else {
            RoleClass::Personal
        }
    }

    /// The `+tag` of a plus-addressed local part, if any.
    ///
    /// Used to recognise our own VERP return path, never to fold two addresses
    /// together.
    #[must_use]
    pub fn plus_tag(&self) -> Option<&str> {
        self.local().split_once('+').map(|(_, tag)| tag)
    }

    /// Whether the domain is a bare hostname with no dot — `root@localhost`.
    ///
    /// Legal in RFC 5321 but never a real outreach target, and a common sign of
    /// a mangled CSV import.
    #[must_use]
    pub fn domain_is_bare_hostname(&self) -> bool {
        !self.domain().contains('.') && !self.domain().starts_with('[')
    }

    /// Whether the domain is an address literal, `[192.0.2.1]` or
    /// `[IPv6:::1]` (RFC 5321 §4.1.3).
    #[must_use]
    pub fn domain_is_literal(&self) -> bool {
        self.domain().starts_with('[') && self.domain().ends_with(']')
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EmailAddress({})", self.text)
    }
}

impl FromStr for EmailAddress {
    type Err = AddressError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<EmailAddress> for String {
    fn from(value: EmailAddress) -> Self {
        value.text
    }
}

impl<'de> serde::Deserialize<'de> for EmailAddress {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Find the `@` that separates local from domain, honouring a quoted local part.
///
/// `"a@b"@example.com` is a legal address whose local part contains an `@`.
fn split_at_sign(raw: &str) -> Result<usize, AddressError> {
    if raw.starts_with('"') {
        let mut escaped = false;
        for (i, ch) in raw.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '"' => {
                    return match raw.get(i + 1..).and_then(|rest| rest.strip_prefix('@')) {
                        Some(_) => Ok(i + 1),
                        None => Err(AddressError::AtSign),
                    };
                }
                _ => {}
            }
        }
        return Err(AddressError::LocalPart("unterminated quoted string"));
    }

    match raw.rfind('@') {
        // Exactly one `@` in an unquoted address.
        Some(i) if raw.matches('@').count() == 1 && i > 0 => Ok(i),
        _ => Err(AddressError::AtSign),
    }
}

/// RFC 5322 §3.2.3 `atext` — the characters legal in an unquoted local part.
fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
        )
}

fn validate_local(local: &str) -> Result<(), AddressError> {
    if local.is_empty() {
        return Err(AddressError::LocalPart("empty"));
    }
    if local.len() > MAX_LOCAL_OCTETS {
        return Err(AddressError::LocalPart("over 64 octets"));
    }

    if local.starts_with('"') {
        if !local.ends_with('"') || local.len() < 2 {
            return Err(AddressError::LocalPart("unterminated quoted string"));
        }
        return Ok(());
    }

    if local.starts_with('.') || local.ends_with('.') {
        return Err(AddressError::LocalPart(
            "a dot-atom may not start or end with a dot",
        ));
    }
    if local.contains("..") {
        return Err(AddressError::LocalPart("consecutive dots"));
    }
    if !local.chars().all(|c| c == '.' || is_atext(c)) {
        return Err(AddressError::LocalPart(
            "contains a character outside RFC 5322 atext",
        ));
    }
    Ok(())
}

/// Lowercase the domain, drop a trailing root dot, and convert a U-label to its
/// A-label so that two spellings of the same IDN compare equal.
fn normalize_domain(domain: &str) -> Result<String, AddressError> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() {
        return Err(AddressError::Domain("empty"));
    }
    if domain.len() > MAX_DOMAIN_OCTETS {
        return Err(AddressError::Domain("over 255 octets"));
    }

    if domain.starts_with('[') {
        if !domain.ends_with(']') {
            return Err(AddressError::Domain("unterminated address literal"));
        }
        return Ok(domain.to_ascii_lowercase());
    }

    let lowered = domain.to_lowercase();
    let ascii = if lowered.is_ascii() {
        lowered
    } else {
        idna::domain_to_ascii(&lowered).map_err(|_| AddressError::Domain("invalid IDN"))?
    };

    if ascii.is_empty() {
        return Err(AddressError::Domain("empty after normalisation"));
    }
    for label in ascii.split('.') {
        if label.is_empty() {
            return Err(AddressError::Domain("empty label"));
        }
        if label.len() > 63 {
            return Err(AddressError::Domain("label over 63 octets"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AddressError::Domain("label starts or ends with a hyphen"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AddressError::Domain("label outside letter-digit-hyphen"));
        }
    }
    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_address_round_trips() {
        let a = EmailAddress::parse("bob@example.com").expect("parse");
        assert_eq!(a.local(), "bob");
        assert_eq!(a.domain(), "example.com");
        assert_eq!(a.as_str(), "bob@example.com");
    }

    #[test]
    fn angle_brackets_and_whitespace_are_stripped() {
        let a = EmailAddress::parse("  <bob@example.com>  ").expect("parse");
        assert_eq!(a.as_str(), "bob@example.com");
    }

    #[test]
    fn domain_is_lowercased_but_local_is_not() {
        let a = EmailAddress::parse("Bob.Smith@EXAMPLE.COM").expect("parse");
        assert_eq!(a.local(), "Bob.Smith");
        assert_eq!(a.domain(), "example.com");
        assert_eq!(a.comparison_key(), "bob.smith@example.com");
    }

    #[test]
    fn trailing_root_dot_is_removed() {
        let a = EmailAddress::parse("bob@example.com.").expect("parse");
        assert_eq!(a.domain(), "example.com");
    }

    #[test]
    fn idn_domain_becomes_its_a_label() {
        let a = EmailAddress::parse("bob@bücher.example").expect("parse");
        assert_eq!(a.domain(), "xn--bcher-kva.example");
        // Both spellings compare equal, which is the point.
        let b = EmailAddress::parse("bob@xn--bcher-kva.example").expect("parse");
        assert_eq!(a.comparison_key(), b.comparison_key());
    }

    #[test]
    fn dots_are_never_folded() {
        let dotted = EmailAddress::parse("bob.smith@gmail.com").expect("parse");
        let plain = EmailAddress::parse("bobsmith@gmail.com").expect("parse");
        assert_ne!(dotted.comparison_key(), plain.comparison_key());
    }

    #[test]
    fn plus_tags_are_never_stripped() {
        let tagged = EmailAddress::parse("bob+outhey@example.com").expect("parse");
        let plain = EmailAddress::parse("bob@example.com").expect("parse");
        assert_ne!(tagged.comparison_key(), plain.comparison_key());
        assert_eq!(tagged.plus_tag(), Some("outhey"));
        assert_eq!(plain.plus_tag(), None);
    }

    #[test]
    fn quoted_local_part_containing_an_at_sign() {
        let a = EmailAddress::parse("\"a@b\"@example.com").expect("parse");
        assert_eq!(a.local(), "\"a@b\"");
        assert_eq!(a.domain(), "example.com");
    }

    #[test]
    fn address_literal_domain() {
        let a = EmailAddress::parse("bob@[192.0.2.1]").expect("parse");
        assert!(a.domain_is_literal());
        assert!(!a.domain_is_bare_hostname());
    }

    #[test]
    fn bare_hostname_is_flagged_not_rejected() {
        let a = EmailAddress::parse("root@localhost").expect("parse");
        assert!(a.domain_is_bare_hostname());
    }

    #[test]
    fn rejects() {
        for bad in [
            "no-at-sign",
            "@example.com",
            "bob@",
            "a@b@example.com",
            ".bob@example.com",
            "bob.@example.com",
            "bo..b@example.com",
            "bob@-example.com",
            "bob@example-.com",
            "bob@exa mple.com",
            "bob@ex..ample.com",
            "b(o)b@example.com",
            "bob@example.com\r\nBcc: x@y.z",
        ] {
            assert!(
                EmailAddress::parse(bad).is_err(),
                "should have rejected {bad:?}"
            );
        }
    }

    #[test]
    fn control_characters_are_rejected_before_anything_else() {
        assert_eq!(
            EmailAddress::parse("bob@example.com\nX: 1"),
            Err(AddressError::ControlCharacter)
        );
    }

    #[test]
    fn length_limits_are_the_rfc_ones() {
        let long_local = format!("{}@example.com", "a".repeat(MAX_LOCAL_OCTETS + 1));
        assert!(matches!(
            EmailAddress::parse(&long_local),
            Err(AddressError::LocalPart(_))
        ));

        let ok_local = format!("{}@example.com", "a".repeat(MAX_LOCAL_OCTETS));
        assert!(EmailAddress::parse(&ok_local).is_ok());
    }

    #[test]
    fn whole_address_length_limit() {
        // 64-octet local + a domain long enough to blow the 254-octet path.
        let domain = (0..12)
            .map(|i| format!("label{i:0>14}"))
            .collect::<Vec<_>>()
            .join(".");
        let candidate = format!("{}@{domain}.com", "a".repeat(64));
        assert!(matches!(
            EmailAddress::parse(&candidate),
            Err(AddressError::TooLong(_))
        ));
    }

    #[test]
    fn role_classification_matches_the_product_policy() {
        let blocked = |s: &str| EmailAddress::parse(s).expect("parse").role_class();
        assert_eq!(blocked("abuse@example.com"), RoleClass::Blocked);
        assert_eq!(blocked("Postmaster@example.com"), RoleClass::Blocked);
        assert_eq!(blocked("abuse+tag@example.com"), RoleClass::Blocked);
        assert_eq!(blocked("sales@example.com"), RoleClass::Warned);
        assert_eq!(blocked("info@example.com"), RoleClass::Warned);
        assert_eq!(blocked("jane.doe@example.com"), RoleClass::Personal);
        // A personal address that merely starts with a role word is personal.
        assert_eq!(blocked("salesperson@example.com"), RoleClass::Personal);
    }

    #[test]
    fn serde_round_trip_rejects_a_bad_address() {
        let a = EmailAddress::parse("bob@example.com").expect("parse");
        let json = serde_json::to_string(&a).expect("serialize");
        assert_eq!(json, "\"bob@example.com\"");
        let back: EmailAddress = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(a, back);
        assert!(serde_json::from_str::<EmailAddress>("\"nope\"").is_err());
    }
}
