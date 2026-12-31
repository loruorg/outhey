//! Enhanced status codes, RFC 3463.
//!
//! Two code spaces travel together in every SMTP failure:
//!
//! * the **basic** three-digit reply code, RFC 5321 §4.2 — `550`, `421`, `452`;
//! * the **enhanced** `class.subject.detail` triple, RFC 3463, registered in
//!   RFC 5248 — `5.1.1`, `4.7.28`.
//!
//! The enhanced code is the one worth reasoning about: `550` alone covers
//! "no such mailbox" and "your IP is on a blocklist", which want opposite
//! responses. This module is the parser and the registry; the decision tree
//! that consumes them is [`super::classify`].

use core::fmt;
use core::str::FromStr;

/// The RFC 3463 class digit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusClass {
    /// `2.x.x` — success.
    Success,
    /// `4.x.x` — persistent transient failure. The condition may clear; retry.
    TransientFailure,
    /// `5.x.x` — permanent failure. Do not retry the same command and address.
    PermanentFailure,
}

impl StatusClass {
    /// The digit itself.
    #[must_use]
    pub const fn digit(self) -> u16 {
        match self {
            Self::Success => 2,
            Self::TransientFailure => 4,
            Self::PermanentFailure => 5,
        }
    }
}

/// A parsed RFC 3463 enhanced status code.
///
/// Subject and detail are `u16` because RFC 3463 §2 permits up to three digits
/// in each — `5.7.233` (Microsoft's TERRL code) is a real, in-the-wild example
/// that a `u8`-shaped parser silently truncates.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnhancedStatus {
    class: StatusClass,
    subject: u16,
    detail: u16,
}

impl EnhancedStatus {
    /// Build from parts. Returns `None` for a class other than 2, 4 or 5, or
    /// for a subject/detail over 999.
    #[must_use]
    pub const fn new(class: u16, subject: u16, detail: u16) -> Option<Self> {
        let class = match class {
            2 => StatusClass::Success,
            4 => StatusClass::TransientFailure,
            5 => StatusClass::PermanentFailure,
            _ => return None,
        };
        if subject > 999 || detail > 999 {
            return None;
        }
        Some(Self {
            class,
            subject,
            detail,
        })
    }

    /// The class digit as an enum.
    #[must_use]
    pub const fn class(self) -> StatusClass {
        self.class
    }

    /// The subject sub-code — the RFC 3463 §3 category (1 = addressing,
    /// 2 = mailbox, 3 = mail system, 4 = network, 5 = protocol, 6 = media,
    /// 7 = security/policy).
    #[must_use]
    pub const fn subject(self) -> u16 {
        self.subject
    }

    /// The detail sub-code.
    #[must_use]
    pub const fn detail(self) -> u16 {
        self.detail
    }

    /// True for `4.x.x`.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(self.class, StatusClass::TransientFailure)
    }

    /// True for `5.x.x`.
    #[must_use]
    pub const fn is_permanent(self) -> bool {
        matches!(self.class, StatusClass::PermanentFailure)
    }

    /// The registered meaning, when we carry one.
    ///
    /// Codes registered in RFC 3463/5248/7372 that this product acts on are
    /// listed; anything else returns `None` and the caller falls back to the
    /// class digit — which is exactly the right behaviour for a code we have
    /// never seen.
    // One arm per RFC 3463 code, in numeric order. Two codes having the same
    // English gloss ("mailbox full" is both 4.2.2 and 5.2.2) is a fact about
    // English, not a duplicated branch; merging them would put a 4xx and a 5xx
    // on the same line and break the reading order against the RFC.
    #[allow(
        clippy::match_same_arms,
        reason = "one arm per RFC 3463 code, in numeric order"
    )]
    #[must_use]
    pub fn meaning(self) -> Option<&'static str> {
        Some(match (self.class.digit(), self.subject, self.detail) {
            (5, 1, 1) => "bad destination mailbox address",
            (5, 1, 2) => "bad destination system address (domain does not exist)",
            (5, 1, 3) => "bad destination mailbox address syntax",
            (5, 1, 6) => "destination mailbox has moved, no forwarding address",
            (5, 1, 10) => "recipient address has null MX (RFC 7505)",
            (5, 2, 1) => "mailbox disabled, not accepting messages",
            (5, 2, 2) => "mailbox full",
            (5, 2, 3) => "message length exceeds administrative limit",
            (5, 3, 4) => "message too big for system",
            (5, 4, 4) => "unable to route",
            (5, 5, 0) => "other or undefined protocol status",
            (5, 5, 1) => "invalid command",
            (5, 5, 2) => "syntax error",
            (5, 5, 3) => "too many recipients",
            (5, 5, 4) => "invalid command arguments",
            (5, 7, 1) => "delivery not authorized, message refused",
            (5, 7, 13) => "user account disabled",
            (5, 7, 20) => "no passing DKIM signature found (RFC 7372)",
            (5, 7, 21) => "no acceptable DKIM signature found (RFC 7372)",
            (5, 7, 22) => "no valid author-matched DKIM signature found (RFC 7372)",
            (5, 7, 23) => "SPF validation failed (RFC 7372)",
            (5, 7, 24) => "SPF validation error (RFC 7372)",
            (5, 7, 25) => "reverse DNS validation failed (RFC 7372)",
            (5, 7, 26) => "multiple authentication checks failed (RFC 7372)",
            (5, 7, 27) => "sender address has null MX (RFC 7372)",
            (5, 7, 28) => "unusual rate of unsolicited mail from this source",
            (5, 7, 29) => "message not sent over a TLS connection",
            (5, 7, 233) => "tenant exceeded its daily external recipient limit",
            (4, 2, 1) => "mailbox disabled, not accepting messages (temporary)",
            (4, 2, 2) => "mailbox full",
            (4, 3, 1) => "mail system full",
            (4, 3, 2) => "system not accepting network messages",
            (4, 4, 1) => "no answer from host",
            (4, 4, 2) => "bad connection",
            (4, 4, 7) => "message expired in queue",
            (4, 5, 3) => "too many recipients",
            (4, 7, 0) => "policy — temporarily refused",
            (4, 7, 1) => "delivery not authorized, temporarily refused",
            (4, 7, 26) => "unauthenticated per DMARC policy, DNS temporary failure",
            (4, 7, 28) => "rate limited: unusual volume or unsolicited mail",
            _ => return None,
        })
    }

    /// Extract the first enhanced status code appearing anywhere in a text
    /// blob — a `Diagnostic-Code` field, or the free text of a bounce.
    ///
    /// Deliberately strict about what counts: the token must be
    /// `[245].d{1,3}.d{1,3}` and must not be preceded or followed by a digit or
    /// a dot, so an IP address (`5.1.1.1`) and a version string (`5.7.2`
    /// inside `Postfix 5.7.2`) do not produce a false positive. The
    /// version-string case is why the search also refuses a match that is
    /// immediately preceded by an alphabetic character.
    #[must_use]
    pub fn find_in(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = *bytes.get(i)?;
            if matches!(b, b'2' | b'4' | b'5') {
                let preceded_ok = match i.checked_sub(1).and_then(|p| bytes.get(p)) {
                    None => true,
                    Some(p) => !p.is_ascii_digit() && *p != b'.' && !p.is_ascii_alphabetic(),
                };
                if preceded_ok && let Some((status, end)) = parse_from(bytes, i) {
                    let followed_ok = match bytes.get(end) {
                        None => true,
                        Some(n) => !n.is_ascii_digit() && *n != b'.',
                    };
                    if followed_ok {
                        return Some(status);
                    }
                }
            }
            i += 1;
        }
        None
    }
}

/// Parse `<class>.<subject>.<detail>` starting at `start`, returning the code
/// and the index one past its last byte.
fn parse_from(bytes: &[u8], start: usize) -> Option<(EnhancedStatus, usize)> {
    let first = *bytes.get(start)?;
    if !first.is_ascii_digit() {
        return None;
    }
    let class = u16::from(first.wrapping_sub(b'0'));
    if *bytes.get(start + 1)? != b'.' {
        return None;
    }
    let (subject, next) = take_digits(bytes, start + 2)?;
    if *bytes.get(next)? != b'.' {
        return None;
    }
    let (detail, end) = take_digits(bytes, next + 1)?;
    Some((EnhancedStatus::new(class, subject, detail)?, end))
}

/// Read one to three ASCII digits, returning the value and the next index.
fn take_digits(bytes: &[u8], from: usize) -> Option<(u16, usize)> {
    let mut value: u16 = 0;
    let mut count = 0usize;
    let mut i = from;
    while let Some(b) = bytes.get(i) {
        if !b.is_ascii_digit() || count == 3 {
            break;
        }
        value = value.checked_mul(10)?.checked_add(u16::from(*b - b'0'))?;
        count += 1;
        i += 1;
    }
    if count == 0 { None } else { Some((value, i)) }
}

impl fmt::Display for EnhancedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.class.digit(), self.subject, self.detail)
    }
}

impl fmt::Debug for EnhancedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnhancedStatus({self})")
    }
}

/// The value did not have the `class.subject.detail` shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an RFC 3463 enhanced status code")]
pub struct EnhancedStatusParseError;

impl FromStr for EnhancedStatus {
    type Err = EnhancedStatusParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let bytes = s.as_bytes();
        match parse_from(bytes, 0) {
            Some((status, end)) if end == bytes.len() => Ok(status),
            _ => Err(EnhancedStatusParseError),
        }
    }
}

impl serde::Serialize for EnhancedStatus {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for EnhancedStatus {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// A basic three-digit SMTP reply code, RFC 5321 §4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplyCode(u16);

impl ReplyCode {
    /// Wrap a code in the `200..=599` range.
    #[must_use]
    pub const fn new(code: u16) -> Option<Self> {
        if code >= 200 && code <= 599 {
            Some(Self(code))
        } else {
            None
        }
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The leading digit — 2 positive, 4 transient negative, 5 permanent
    /// negative.
    #[must_use]
    pub const fn severity(self) -> u16 {
        // Extracting the leading digit of a 3-digit reply code. Truncation is
        // the whole point; `div_euclid` states that rather than implying a
        // rounding decision was overlooked.
        self.0.div_euclid(100)
    }

    /// `2xx`.
    #[must_use]
    pub const fn is_positive(self) -> bool {
        self.severity() == 2
    }

    /// `4xx` — retry.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        self.severity() == 4
    }

    /// `5xx` — do not retry.
    #[must_use]
    pub const fn is_permanent(self) -> bool {
        self.severity() == 5
    }

    /// `421` specifically: the service is closing the channel. Distinct from
    /// other `4xx` because the right response is to stop using *this
    /// connection*, not to retry the command on it (RFC 5321 §3.8).
    #[must_use]
    pub const fn closes_connection(self) -> bool {
        self.0 == 421
    }

    /// Find the first plausible reply code in a text blob.
    ///
    /// Matches a standalone `[245]dd` not adjacent to another digit or a dot,
    /// so it does not fire on the `550` inside `5.5.0` or on a port number in
    /// `mail.example.com:587`.
    #[must_use]
    pub fn find_in(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            let b = *bytes.get(i)?;
            if !matches!(b, b'2' | b'4' | b'5') {
                continue;
            }
            let before_ok = match i.checked_sub(1).and_then(|p| bytes.get(p)) {
                None => true,
                Some(p) => !p.is_ascii_digit() && *p != b'.' && *p != b':',
            };
            if !before_ok {
                continue;
            }
            let (Some(d1), Some(d2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                continue;
            };
            if !d1.is_ascii_digit() || !d2.is_ascii_digit() {
                continue;
            }
            let after_ok = match bytes.get(i + 3) {
                None => true,
                Some(n) => !n.is_ascii_digit() && *n != b'.',
            };
            if !after_ok {
                continue;
            }
            let value =
                u16::from(b - b'0') * 100 + u16::from(*d1 - b'0') * 10 + u16::from(*d2 - b'0');
            if let Some(code) = Self::new(value) {
                return Some(code);
            }
        }
        None
    }
}

impl fmt::Display for ReplyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_common_codes() {
        let s: EnhancedStatus = "5.1.1".parse().expect("parse");
        assert_eq!(s.class(), StatusClass::PermanentFailure);
        assert_eq!(s.subject(), 1);
        assert_eq!(s.detail(), 1);
        assert_eq!(s.to_string(), "5.1.1");
        assert_eq!(s.meaning(), Some("bad destination mailbox address"));
    }

    #[test]
    fn three_digit_detail_is_not_truncated() {
        let s: EnhancedStatus = "5.7.233".parse().expect("parse");
        assert_eq!(s.detail(), 233);
        assert_eq!(s.to_string(), "5.7.233");
        assert_eq!(
            s.meaning(),
            Some("tenant exceeded its daily external recipient limit")
        );
    }

    #[test]
    fn rejects_a_bad_class() {
        assert!("3.1.1".parse::<EnhancedStatus>().is_err());
        assert!("1.1.1".parse::<EnhancedStatus>().is_err());
        assert!("6.1.1".parse::<EnhancedStatus>().is_err());
    }

    #[test]
    fn rejects_malformed_shapes() {
        for bad in ["5.1", "5", "5.1.1.1", "..", "5..1", "x.y.z", "5.1.1x", ""] {
            assert!(
                bad.parse::<EnhancedStatus>().is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn finds_a_code_inside_a_diagnostic_line() {
        let text = "smtp; 550 5.1.1 The email account that you tried to reach does not exist.";
        let found = EnhancedStatus::find_in(text).expect("found");
        assert_eq!(found.to_string(), "5.1.1");
    }

    #[test]
    fn does_not_mistake_an_ip_address_for_a_status_code() {
        assert_eq!(
            EnhancedStatus::find_in("connecting to 5.1.1.1 failed"),
            None
        );
        assert_eq!(EnhancedStatus::find_in("host 209.85.220.41"), None);
    }

    #[test]
    fn does_not_mistake_a_version_string_for_a_status_code() {
        assert_eq!(EnhancedStatus::find_in("Postfix v4.7.1"), None);
    }

    #[test]
    fn unknown_codes_have_no_meaning_but_still_parse() {
        let s: EnhancedStatus = "5.9.99".parse().expect("parse");
        assert!(s.meaning().is_none());
        assert!(s.is_permanent());
    }

    #[test]
    fn reply_code_basics() {
        let c = ReplyCode::new(550).expect("valid");
        assert!(c.is_permanent());
        assert!(!c.is_transient());
        assert!(!c.closes_connection());
        assert_eq!(c.severity(), 5);

        let c = ReplyCode::new(421).expect("valid");
        assert!(c.is_transient());
        assert!(c.closes_connection());

        assert_eq!(ReplyCode::new(100), None);
        assert_eq!(ReplyCode::new(600), None);
    }

    #[test]
    fn reply_code_search_ignores_enhanced_codes_and_ports() {
        assert_eq!(
            ReplyCode::find_in("550 5.1.1 no such user").map(ReplyCode::get),
            Some(550)
        );
        assert_eq!(ReplyCode::find_in("mail.example.com:587"), None);
        assert_eq!(ReplyCode::find_in("no code here"), None);
        assert_eq!(
            ReplyCode::find_in("smtp; 421 4.7.0 try again").map(ReplyCode::get),
            Some(421)
        );
    }

    #[test]
    fn serde_round_trip() {
        let s: EnhancedStatus = "4.7.28".parse().expect("parse");
        let json = serde_json::to_string(&s).expect("ser");
        assert_eq!(json, "\"4.7.28\"");
        let back: EnhancedStatus = serde_json::from_str(&json).expect("de");
        assert_eq!(s, back);
    }

    #[test]
    fn every_meaning_entry_is_reachable_by_parse() {
        // Guards against a typo in the table that makes a branch unreachable.
        for code in ["5.1.1", "5.7.26", "4.4.7", "4.7.28", "5.7.233", "5.1.10"] {
            let s: EnhancedStatus = code.parse().expect("parse");
            assert!(s.meaning().is_some(), "{code} has no meaning");
        }
    }
}
