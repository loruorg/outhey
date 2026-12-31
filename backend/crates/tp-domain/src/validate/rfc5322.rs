//! RFC 5322 address and header syntax.
//!
//! Two jobs:
//!
//! 1. **Parse** an address list well enough to pull out the addresses and
//!    display names from a header we received.
//! 2. **Validate** a message we are about to send against the defensive checks
//!    in research-deliverability.md §2.6 — the list of things Gmail rejects
//!    with `550 5.7.1` `[VENDOR]`.
//!
//! What is deliberately *not* here: a full RFC 5322 grammar with comments,
//! group syntax and obsolete productions. We validate mail we generate and
//! parse mail we receive with a tolerant reader; a conforming parser for the
//! obsolete syntax buys nothing and is a large attack surface.

use crate::validate::email_addr::EmailAddress;

/// Maximum octets in one line of a message, RFC 5322 §2.1.1. `[RFC]`
///
/// The limit is 998 *excluding* the CRLF, 1000 including it.
pub const MAX_LINE_OCTETS: usize = 998;

/// Recommended maximum, RFC 5322 §2.1.1. Longer lines are legal but should be
/// folded. `[RFC]`
pub const RECOMMENDED_LINE_OCTETS: usize = 78;

/// Headers that RFC 5322 §3.6 permits **at most once** in a message.
///
/// Duplicating any of these is one of the conditions Gmail rejects with
/// `550 5.7.1` (research-deliverability.md §2.6) `[VENDOR]`, and a duplicated
/// `From:` is also the header-injection payload that DKIM oversigning defends
/// against (§1.3.3).
pub const SINGLETON_HEADERS: [&str; 11] = [
    "date",
    "from",
    "sender",
    "reply-to",
    "to",
    "cc",
    "bcc",
    "message-id",
    "in-reply-to",
    "references",
    "subject",
];

/// One conformance problem found in a message we were about to send.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Violation {
    /// Stable machine code, suitable for an `errors[].code` slot.
    pub code: &'static str,
    /// Human explanation, safe to show an operator. Contains header names and
    /// counts, never recipient data.
    pub detail: String,
    /// Whether this blocks the send.
    pub blocking: bool,
}

impl Violation {
    fn blocking(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            blocking: true,
        }
    }

    fn warning(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            blocking: false,
        }
    }
}

/// The headers of a message about to be sent, as name/value pairs in order.
///
/// Borrowed rather than owned so the caller can validate a message it is about
/// to hand to the MIME builder without copying it.
#[derive(Debug, Clone, Copy)]
pub struct HeaderView<'a> {
    /// `(name, value)` in the order they will be emitted. Names are compared
    /// case-insensitively (RFC 5322 §1.2.2).
    pub headers: &'a [(String, String)],
}

/// Run every RFC 5322 defensive check from research-deliverability.md §2.6.
///
/// Called before **every enqueue**, not only at template-save time: a
/// personalization variable can introduce a newline after the template was
/// saved, and that is the whole point of the check.
///
/// Returns every violation found, blocking and non-blocking, so the caller can
/// show all of them at once instead of one per round trip.
// One pass over the header list with one arm per rule, in the order the rules
// are documented above. Extracting the arms into helpers would move the rules
// away from the loop that decides which of them apply to a given header, which
// is the part a reviewer needs to see whole.
#[allow(
    clippy::too_many_lines,
    reason = "one arm per documented header rule, kept together deliberately"
)]
#[must_use]
pub fn validate_headers(view: HeaderView<'_>) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut counts: Vec<(String, usize)> = Vec::new();

    for (name, value) in view.headers {
        let lower = name.to_ascii_lowercase();

        match counts.iter_mut().find(|(seen, _)| *seen == lower) {
            Some((_, n)) => *n += 1,
            None => counts.push((lower.clone(), 1)),
        }

        // A header name is a `field-name`: printable US-ASCII except colon
        // (RFC 5322 §3.6.8).
        if name.is_empty() || !name.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
            out.push(Violation::blocking(
                "header_name_invalid",
                format!("`{name}` is not a valid header field name"),
            ));
        }

        if let Err(injection) = super::header_injection::check_header_value(name, value) {
            out.push(Violation::blocking(
                injection.kind.code(),
                injection.to_string(),
            ));
        }

        // Line length is measured on the *emitted* field, name + ": " + value.
        let emitted = name.len() + 2 + value.len();
        if emitted > MAX_LINE_OCTETS {
            out.push(Violation::blocking(
                "line_too_long",
                format!(
                    "header `{name}` is {emitted} octets on one line; \
                     RFC 5322 §2.1.1 allows {MAX_LINE_OCTETS} and it must be folded"
                ),
            ));
        }

        // Raw non-ASCII in a header needs RFC 2047 encoding, or SMTPUTF8
        // (RFC 6531) on a path that advertises it. Gmail rejects
        // "unicode character in a disallowed header" `[VENDOR]`.
        if !value.is_ascii() {
            out.push(Violation::blocking(
                "header_raw_unicode",
                format!(
                    "header `{name}` contains raw non-ASCII; encode it per RFC 2047 \
                     or send over an SMTPUTF8 path"
                ),
            ));
        }
    }

    for (name, count) in &counts {
        if *count > 1 && SINGLETON_HEADERS.contains(&name.as_str()) {
            out.push(Violation::blocking(
                "duplicate_singleton_header",
                format!("`{name}` appears {count} times; RFC 5322 §3.6 permits at most one"),
            ));
        }
    }

    let has = |wanted: &str| counts.iter().any(|(n, _)| n == wanted);

    if !has("from") {
        out.push(Violation::blocking(
            "missing_from",
            "`From:` is required by RFC 5322 §3.6.2 and Gmail rejects messages without it",
        ));
    }
    if !has("date") {
        out.push(Violation::blocking(
            "missing_date",
            "`Date:` is required by RFC 5322 §3.6.1",
        ));
    }
    if !has("message-id") {
        out.push(Violation::blocking(
            "missing_message_id",
            "`Message-ID:` must be generated by us — reply matching depends on it \
             (research-deliverability.md §7.2)",
        ));
    }
    if !has("mime-version") {
        out.push(Violation::warning(
            "missing_mime_version",
            "`MIME-Version: 1.0` should be present on any message with a non-trivial body",
        ));
    }

    // `From:` must hold exactly one valid address with a compliant domain.
    if let Some((_, from)) = view
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("from"))
    {
        match parse_address_list(from) {
            Ok(list) if list.len() == 1 => {
                if let Some(first) = list.first()
                    && let Err(problem) = check_sending_domain(first.address.domain())
                {
                    out.push(Violation::blocking("from_domain_invalid", problem));
                }
            }
            Ok(list) => out.push(Violation::blocking(
                "from_not_single",
                format!(
                    "`From:` holds {} addresses; RFC 5322 §3.6.2 with no `Sender:` requires exactly one",
                    list.len()
                ),
            )),
            Err(e) => out.push(Violation::blocking(
                "from_unparseable",
                format!("`From:` did not parse: {e}"),
            )),
        }
    }

    if let Some((_, mid)) = view
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("message-id"))
        && !is_valid_message_id(mid)
    {
        out.push(Violation::blocking(
            "message_id_invalid",
            "`Message-ID:` must be `<id-left@id-right>` per RFC 5322 §3.6.4",
        ));
    }

    out
}

/// Whether a body is safe to transmit as-is on a 7-bit path.
///
/// Returns violations for bare LF (which breaks DKIM body hashing because the
/// canonicalised bytes differ from what a receiver reconstructs), for lines
/// over [`MAX_LINE_OCTETS`], and for 8-bit octets on a path that has not
/// advertised `8BITMIME`.
#[must_use]
pub fn validate_body(body: &str, path_supports_8bitmime: bool) -> Vec<Violation> {
    let mut out = Vec::new();

    let bytes = body.as_bytes();
    let mut bare_lf = false;
    let mut bare_cr = false;
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'\n' => {
                if i == 0 || bytes.get(i.wrapping_sub(1)) != Some(&b'\r') {
                    bare_lf = true;
                }
            }
            b'\r' if bytes.get(i + 1) != Some(&b'\n') => {
                bare_cr = true;
            }
            _ => {}
        }
    }
    if bare_lf {
        out.push(Violation::blocking(
            "bare_lf",
            "body contains a bare LF; RFC 5321 requires CRLF and a bare LF breaks DKIM body hashing",
        ));
    }
    if bare_cr {
        out.push(Violation::blocking(
            "bare_cr",
            "body contains a bare CR not followed by LF",
        ));
    }

    for (n, line) in body.split("\r\n").enumerate() {
        if line.len() > MAX_LINE_OCTETS {
            out.push(Violation::blocking(
                "line_too_long",
                format!(
                    "body line {} is {} octets; RFC 5322 §2.1.1 allows {MAX_LINE_OCTETS}. \
                     Use quoted-printable or base64.",
                    n + 1,
                    line.len()
                ),
            ));
            break;
        }
    }

    if !path_supports_8bitmime && !body.is_ascii() {
        out.push(Violation::blocking(
            "eight_bit_on_seven_bit_path",
            "body contains 8-bit octets and the path has not advertised 8BITMIME; \
             use Content-Transfer-Encoding: quoted-printable",
        ));
    }

    out
}

/// A parsed `mailbox` production: an optional display name and an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    /// The `display-name`, already unquoted and unescaped. `None` when the
    /// header carried a bare `addr-spec`.
    pub display_name: Option<String>,
    /// The `addr-spec`.
    pub address: EmailAddress,
}

impl Mailbox {
    /// Render as `Display Name <local@domain>`, or bare when there is no name.
    ///
    /// The display name is passed through
    /// [`sanitize_display_name`](super::header_injection::sanitize_display_name)
    /// first, so this can never emit a header-splitting or address-forging
    /// value however hostile the stored name is.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        let Some(raw) = self.display_name.as_deref() else {
            return self.address.to_string();
        };
        let name = super::header_injection::sanitize_display_name(raw);
        if name.is_empty() {
            return self.address.to_string();
        }
        if super::header_injection::display_name_needs_quoting(&name) {
            format!("\"{}\" <{}>", name, self.address)
        } else {
            format!("{} <{}>", name, self.address)
        }
    }
}

/// Why an address list did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddressListError {
    /// The header held no address at all.
    #[error("no address found")]
    Empty,
    /// An angle-addr was opened and never closed.
    #[error("unbalanced `<`")]
    UnbalancedAngle,
    /// A quoted display name was opened and never closed.
    #[error("unterminated quoted string")]
    UnterminatedQuote,
    /// One member of the list is not a valid address.
    #[error("`{0}` is not a valid address")]
    InvalidMember(String),
}

/// Parse an RFC 5322 address list: `To:`, `Cc:`, `From:`, `Reply-To:`.
///
/// Handles the productions that occur in real mail:
/// `addr-spec`, `angle-addr`, `display-name <addr-spec>` with the display name
/// either an atom run or a quoted-string, comments in parentheses, and comma
/// separation — including commas inside a quoted display name, which is the
/// case a naive `split(',')` gets wrong (`"Smith, Bob" <bob@x>`).
///
/// Group syntax (`Group: a@x, b@y;`) is flattened to its members.
pub fn parse_address_list(header: &str) -> Result<Vec<Mailbox>, AddressListError> {
    let mut out = Vec::new();
    for part in split_address_list(header)? {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_mailbox(trimmed)?);
    }
    if out.is_empty() {
        return Err(AddressListError::Empty);
    }
    Ok(out)
}

/// Split on commas that are outside quotes, angle brackets and comments.
fn split_address_list(header: &str) -> Result<Vec<String>, AddressListError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    let mut angle_depth = 0usize;
    let mut comment_depth = 0usize;

    for ch in header.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quote || comment_depth > 0 => {
                current.push(ch);
                escaped = true;
            }
            '"' if comment_depth == 0 => {
                in_quote = !in_quote;
                current.push(ch);
            }
            '(' if !in_quote => {
                comment_depth += 1;
            }
            ')' if !in_quote && comment_depth > 0 => {
                comment_depth -= 1;
            }
            _ if comment_depth > 0 => {}
            '<' if !in_quote => {
                angle_depth += 1;
                current.push(ch);
            }
            '>' if !in_quote => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(ch);
            }
            // A group label. `Group: a@x, b@y;` — drop the label and keep going.
            ':' if !in_quote && angle_depth == 0 => {
                current.clear();
            }
            ';' if !in_quote && angle_depth == 0 => {
                if !current.trim().is_empty() {
                    parts.push(core::mem::take(&mut current));
                }
                current.clear();
            }
            ',' if !in_quote && angle_depth == 0 => {
                parts.push(core::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }

    if in_quote {
        return Err(AddressListError::UnterminatedQuote);
    }
    if angle_depth > 0 {
        return Err(AddressListError::UnbalancedAngle);
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    Ok(parts)
}

/// Parse a single `mailbox`: `addr-spec` or `[display-name] <addr-spec>`.
pub fn parse_mailbox(input: &str) -> Result<Mailbox, AddressListError> {
    let input = input.trim();

    let Some(open) = input.rfind('<') else {
        let address = EmailAddress::parse(input)
            .map_err(|_| AddressListError::InvalidMember(input.to_owned()))?;
        return Ok(Mailbox {
            display_name: None,
            address,
        });
    };

    let Some(close) = input.rfind('>') else {
        return Err(AddressListError::UnbalancedAngle);
    };
    if close < open {
        return Err(AddressListError::UnbalancedAngle);
    }

    let addr_text = input
        .get(open + 1..close)
        .ok_or_else(|| AddressListError::InvalidMember(input.to_owned()))?;
    let address = EmailAddress::parse(addr_text.trim())
        .map_err(|_| AddressListError::InvalidMember(addr_text.to_owned()))?;

    let name_text = input.get(..open).unwrap_or("").trim();
    let display_name = if name_text.is_empty() {
        None
    } else {
        Some(unquote_display_name(name_text))
    };

    Ok(Mailbox {
        display_name,
        address,
    })
}

/// Strip the surrounding quotes of a `quoted-string` display name and undo
/// `quoted-pair` escaping (RFC 5322 §3.2.4).
fn unquote_display_name(raw: &str) -> String {
    let raw = raw.trim();
    if !(raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2) {
        return raw.to_owned();
    }
    let inner = raw.get(1..raw.len() - 1).unwrap_or("");
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Whether a `Message-ID:` value has the `<id-left@id-right>` shape RFC 5322
/// §3.6.4 requires. Gmail rejects messages whose `Message-ID` is missing or
/// malformed `[VENDOR]`.
#[must_use]
pub fn is_valid_message_id(value: &str) -> bool {
    let v = value.trim();
    let Some(inner) = v.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return false;
    };
    let Some((left, right)) = inner.rsplit_once('@') else {
        return false;
    };
    !left.is_empty()
        && !right.is_empty()
        && !inner.contains(['<', '>', ' ', '\t'])
        && inner.is_ascii()
        && right.contains('.')
}

/// Parse the `<...>` message identifiers out of an `In-Reply-To:` or
/// `References:` header, in the order they appear.
///
/// Tolerant on purpose: real headers contain stray whitespace, missing commas,
/// and occasionally a bare identifier with no angle brackets. Everything
/// between a `<` and the next `>` is one identifier; anything else is skipped.
/// The returned identifiers **include** their angle brackets, because that is
/// the form stored on a send row and compared against.
#[must_use]
pub fn parse_message_ids(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for ch in header.chars() {
        match ch {
            '<' => current = Some(String::from('<')),
            '>' => {
                if let Some(mut id) = current.take() {
                    id.push('>');
                    if is_valid_message_id(&id) && !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
            c => {
                if let Some(buf) = current.as_mut()
                    && !c.is_whitespace()
                {
                    buf.push(c);
                }
            }
        }
    }
    out
}

/// Reject a `From:` domain that is not a compliant domain name.
///
/// research-deliverability.md §2.6: *"`From:` domain is a compliant domain
/// name. No underscores, no trailing dot, valid label syntax."* `[VENDOR]`
fn check_sending_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("the `From:` domain is empty".to_owned());
    }
    if domain.ends_with('.') {
        return Err(format!("`{domain}` ends with a dot"));
    }
    if domain.starts_with('[') {
        return Err(format!(
            "`{domain}` is an address literal; Gmail rejects a `From:` that is not a domain name"
        ));
    }
    if !domain.contains('.') {
        return Err(format!("`{domain}` has no dot, so it is not a FQDN"));
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err(format!("`{domain}` has an empty label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "label `{label}` exceeds 63 octets (RFC 1035 §2.3.4)"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("label `{label}` starts or ends with a hyphen"));
        }
        if label.contains('_') {
            return Err(format!(
                "label `{label}` contains an underscore, which is not valid in a hostname \
                 and is rejected in a `From:` domain"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("label `{label}` has a character outside LDH"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    fn minimal() -> Vec<(String, String)> {
        headers(&[
            ("Date", "Tue, 05 Aug 2026 09:14:02 -0700"),
            ("From", "Bob <bob@example.com>"),
            ("To", "jane@example.net"),
            ("Subject", "Quick question"),
            ("Message-ID", "<01J.abc@example.com>"),
            ("MIME-Version", "1.0"),
        ])
    }

    fn codes(v: &[Violation]) -> Vec<&'static str> {
        v.iter().map(|x| x.code).collect()
    }

    #[test]
    fn a_minimal_conforming_message_has_no_violations() {
        let h = minimal();
        let found = validate_headers(HeaderView { headers: &h });
        assert!(found.is_empty(), "unexpected: {found:?}");
    }

    #[test]
    fn duplicate_from_is_blocking() {
        let mut h = minimal();
        h.push(("From".to_owned(), "eve@evil.example".to_owned()));
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"duplicate_singleton_header"));
        assert!(found.iter().any(|v| v.blocking));
    }

    #[test]
    fn duplicate_non_singleton_header_is_fine() {
        let mut h = minimal();
        h.push(("Received".to_owned(), "from a by b".to_owned()));
        h.push(("Received".to_owned(), "from c by d".to_owned()));
        let found = validate_headers(HeaderView { headers: &h });
        assert!(found.is_empty(), "unexpected: {found:?}");
    }

    #[test]
    fn missing_message_id_is_blocking() {
        let h: Vec<_> = minimal()
            .into_iter()
            .filter(|(n, _)| n != "Message-ID")
            .collect();
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"missing_message_id"));
    }

    #[test]
    fn crlf_in_a_rendered_subject_is_caught_at_enqueue() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "Subject" {
                pair.1 = "Hi Bob\r\nBcc: everyone@example.com".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"header_line_break"));
    }

    #[test]
    fn underscore_in_the_from_domain_is_rejected() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "From" {
                pair.1 = "Bob <bob@bad_domain.com>".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        // `EmailAddress` already refuses a domain outside letter-digit-hyphen,
        // so this surfaces as an unparseable `From:` rather than reaching
        // `check_sending_domain`. Either way it is blocking, which is the
        // behaviour that matters.
        assert!(codes(&found).contains(&"from_unparseable"));
        assert!(found.iter().all(|v| v.blocking));
    }

    #[test]
    fn from_domain_without_a_dot_is_rejected() {
        // `bob@localhost` is a legal addr-spec, so it gets past the address
        // parser and has to be caught by the sending-domain rule.
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "From" {
                pair.1 = "Bob <bob@localhost>".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"from_domain_invalid"));
    }

    #[test]
    fn from_address_literal_is_rejected() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "From" {
                pair.1 = "Bob <bob@[192.0.2.1]>".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"from_domain_invalid"));
    }

    #[test]
    fn two_addresses_in_from_is_rejected() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "From" {
                pair.1 = "a@example.com, b@example.com".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"from_not_single"));
    }

    #[test]
    fn raw_unicode_in_a_header_is_rejected() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "Subject" {
                pair.1 = "Grüße".to_owned();
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"header_raw_unicode"));
    }

    #[test]
    fn over_long_header_line_is_rejected() {
        let mut h = minimal();
        for pair in &mut h {
            if pair.0 == "Subject" {
                pair.1 = "x".repeat(MAX_LINE_OCTETS + 1);
            }
        }
        let found = validate_headers(HeaderView { headers: &h });
        assert!(codes(&found).contains(&"line_too_long"));
    }

    #[test]
    fn comma_inside_a_quoted_display_name_does_not_split_the_list() {
        let list = parse_address_list("\"Smith, Bob\" <bob@example.com>, jane@example.net")
            .expect("parse");
        assert_eq!(list.len(), 2);
        assert_eq!(
            list.first().and_then(|m| m.display_name.as_deref()),
            Some("Smith, Bob")
        );
        assert_eq!(
            list.get(1).map(|m| m.address.to_string()),
            Some("jane@example.net".to_owned())
        );
    }

    #[test]
    fn bare_addr_spec_parses() {
        let list = parse_address_list("bob@example.com").expect("parse");
        assert_eq!(list.len(), 1);
        assert!(list.first().and_then(|m| m.display_name.as_ref()).is_none());
    }

    #[test]
    fn comments_are_dropped() {
        let list = parse_address_list("(the boss) Bob <bob@example.com>").expect("parse");
        assert_eq!(
            list.first().and_then(|m| m.display_name.as_deref()),
            Some("Bob")
        );
    }

    #[test]
    fn group_syntax_is_flattened() {
        let list = parse_address_list("Team: a@example.com, b@example.com;").expect("parse");
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn escaped_quote_inside_a_display_name() {
        let m = parse_mailbox("\"Bob \\\"Bobby\\\" Smith\" <bob@example.com>").expect("parse");
        assert_eq!(m.display_name.as_deref(), Some("Bob \"Bobby\" Smith"));
    }

    #[test]
    fn unterminated_quote_is_an_error() {
        assert_eq!(
            parse_address_list("\"Bob <bob@example.com>"),
            Err(AddressListError::UnterminatedQuote)
        );
    }

    #[test]
    fn rendering_a_hostile_display_name_cannot_forge_the_address() {
        let m = Mailbox {
            display_name: Some("Bob\" <attacker@evil.example>, \"".to_owned()),
            address: EmailAddress::parse("bob@example.com").expect("addr"),
        };
        let rendered = m.to_header_value();
        // The hostile text survives as inert *characters* in the display name —
        // what must not survive is any syntax that could produce a second
        // address: no `@`, no angle brackets, no comma, no quote inside.
        assert_eq!(rendered.matches('@').count(), 1);
        assert_eq!(rendered.matches('<').count(), 1);
        assert_eq!(rendered.matches('>').count(), 1);
        assert!(!rendered.contains("attacker@"));
        assert!(rendered.ends_with("<bob@example.com>"));
        // ...and it round-trips to exactly one address.
        let back = parse_address_list(&rendered).expect("reparse");
        assert_eq!(back.len(), 1);
        assert_eq!(
            back.first().map(|m| m.address.to_string()),
            Some("bob@example.com".to_owned())
        );
    }

    #[test]
    fn simple_display_name_is_not_quoted_needlessly() {
        let m = Mailbox {
            display_name: Some("Bob".to_owned()),
            address: EmailAddress::parse("bob@example.com").expect("addr"),
        };
        assert_eq!(m.to_header_value(), "Bob <bob@example.com>");
    }

    #[test]
    fn message_id_validation() {
        assert!(is_valid_message_id("<01J.abc@example.com>"));
        assert!(!is_valid_message_id("01J.abc@example.com"));
        assert!(!is_valid_message_id("<@example.com>"));
        assert!(!is_valid_message_id("<abc@>"));
        assert!(!is_valid_message_id("<a b@example.com>"));
        // A right side with no dot is legal RFC 5322 but is what a broken
        // generator emits, and Gmail is unhappy with it.
        assert!(!is_valid_message_id("<abc@localhost>"));
    }

    #[test]
    fn references_chain_parses_in_order_without_duplicates() {
        let ids = parse_message_ids("<a@x.com> <b@x.com>\r\n\t<a@x.com> <c@x.com>");
        assert_eq!(ids, vec!["<a@x.com>", "<b@x.com>", "<c@x.com>"]);
    }

    #[test]
    fn bare_lf_in_body_is_blocking_because_it_breaks_dkim() {
        let found = validate_body("line one\nline two", true);
        assert!(found.iter().any(|v| v.code == "bare_lf" && v.blocking));
        assert!(validate_body("line one\r\nline two", true).is_empty());
    }

    #[test]
    fn eight_bit_body_needs_an_8bitmime_path() {
        assert!(!validate_body("Grüße", false).is_empty());
        assert!(validate_body("Grüße", true).is_empty());
    }

    #[test]
    fn over_long_body_line_is_reported_once() {
        let body = format!("{}\r\nok", "x".repeat(MAX_LINE_OCTETS + 5));
        let found = validate_body(&body, true);
        assert_eq!(found.len(), 1);
        assert_eq!(found.first().map(|v| v.code), Some("line_too_long"));
    }

    #[test]
    fn recommended_line_length_constant_is_the_rfc_value() {
        assert_eq!(RECOMMENDED_LINE_OCTETS, 78);
        assert_eq!(MAX_LINE_OCTETS, 998);
    }
}
