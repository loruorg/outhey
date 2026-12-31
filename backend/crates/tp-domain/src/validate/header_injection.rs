//! CR/LF and header-splitting refusal at the boundary.
//!
//! research-deliverability.md §2.6: *"Header injection via a personalization
//! variable containing `\r\n` is a real vulnerability: strip CR and LF from
//! every rendered variable before it reaches a header slot, unconditionally."*
//!
//! This module is that unconditional strip, plus the detector that lets a
//! pre-send validation say *why* a template was rejected rather than silently
//! mangling the operator's copy.
//!
//! # Threat model
//!
//! A lead's `first_name` is attacker-controlled the moment a list is imported
//! from a CSV somebody else produced. If `{{first_name}}` renders into the
//! `Subject:` slot and the value is
//!
//! ```text
//! Bob\r\nBcc: everyone@example.com
//! ```
//!
//! then a naive `format!("Subject: {value}\r\n")` has just added a `Bcc` header
//! to the outbound message. The same trick against `From:` forges the sender;
//! against `Content-Type` it smuggles a second body part.
//!
//! Two rules, both enforced here:
//!
//! 1. **Nothing reaching a header slot may contain CR, LF or NUL.** These are
//!    field terminators; there is no legitimate use for them inside a value.
//! 2. **Leading folding whitespace is removed.** A value starting with space or
//!    tab reads as a continuation of the *previous* header (RFC 5322 §2.2.3).

use core::fmt;

/// Characters that terminate a header field and may never appear in a value.
///
/// `\r` and `\n` end a field (RFC 5322 §2.2). `\0` is not legal anywhere in a
/// message and several MTAs truncate at it, which turns a header into a
/// different, shorter header.
pub const FORBIDDEN_IN_HEADER: [char; 3] = ['\r', '\n', '\0'];

/// What was found in a value that was about to become part of a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum InjectionKind {
    /// A carriage return, line feed, or both — the classic header-injection
    /// primitive: it ends the current field and starts a new one.
    LineBreak,
    /// A NUL byte. Truncates the header in several MTAs.
    NulByte,
    /// A C0/C1 control character other than tab. Not a break, but not legal in
    /// a header either, and a reliable sign the value did not come from a
    /// person typing.
    ControlCharacter,
    /// The value starts with space or tab, so a receiver folds it into the
    /// preceding header field (RFC 5322 §2.2.3).
    LeadingFoldingWhitespace,
}

impl InjectionKind {
    /// A stable machine code for the RFC 9457 `errors[].code` slot.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::LineBreak => "header_line_break",
            Self::NulByte => "header_nul_byte",
            Self::ControlCharacter => "header_control_character",
            Self::LeadingFoldingWhitespace => "header_leading_fws",
        }
    }
}

impl fmt::Display for InjectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineBreak => "a line break (CR or LF)",
            Self::NulByte => "a NUL byte",
            Self::ControlCharacter => "a control character",
            Self::LeadingFoldingWhitespace => "leading folding whitespace",
        })
    }
}

/// A refusal to place a value into a header field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("value for header `{header}` contains {kind} at byte {offset}")]
pub struct HeaderInjection {
    /// The header the value was destined for, e.g. `"Subject"`.
    pub header: String,
    /// What was found.
    pub kind: InjectionKind,
    /// Byte offset of the first offending character, for a precise operator
    /// message. Never echo the value itself into a log: it is lead data.
    pub offset: usize,
}

/// Scan a value destined for `header` and report the first problem.
///
/// Returns `Ok(())` when the value is safe to place verbatim.
///
/// This is the *detecting* half. Use it where a human should be told (template
/// save, campaign pre-flight). Use [`sanitize_header_value`] where the message
/// must go out regardless — the two are deliberately separate so that
/// "we quietly removed part of your subject line" is never the silent default
/// at a point where a human could have been asked instead.
pub fn check_header_value(header: &str, value: &str) -> Result<(), HeaderInjection> {
    let fail = |kind, offset| HeaderInjection {
        header: header.to_owned(),
        kind,
        offset,
    };

    if value.starts_with(' ') || value.starts_with('\t') {
        return Err(fail(InjectionKind::LeadingFoldingWhitespace, 0));
    }

    for (offset, ch) in value.char_indices() {
        let kind = match ch {
            '\r' | '\n' => InjectionKind::LineBreak,
            '\0' => InjectionKind::NulByte,
            // Tab is legal *inside* a started field as folding whitespace, so
            // it is not an injection on its own.
            c if c.is_control() && c != '\t' => InjectionKind::ControlCharacter,
            _ => continue,
        };
        return Err(fail(kind, offset));
    }

    Ok(())
}

/// Make a value safe for a header slot, unconditionally.
///
/// * CR, LF and NUL are **removed** and replaced by a word boundary. Replacing
///   them with nothing would join two words the attacker separated; replacing
///   the pair `\r\n` with two spaces would leave a double space. Both are
///   avoided by collapsing to a single pending space.
/// * Other control characters are removed the same way.
/// * Whitespace runs collapse to one space and the ends are trimmed — exactly
///   what `relaxed` DKIM header canonicalisation (RFC 6376 §3.4.2) does, so the
///   bytes we sign and the bytes we send agree.
///
/// Total: every input produces an output, and the output always satisfies
/// [`check_header_value`].
#[must_use]
pub fn sanitize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;

    for ch in value.chars() {
        if ch == '\r' || ch == '\n' || ch == '\0' || ch.is_control() || ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }

    out
}

/// Sanitise a value that will become the *display name* of an address — the
/// `Bob Smith` in `Bob Smith <bob@example.com>`.
///
/// Beyond [`sanitize_header_value`] this removes the characters that would let
/// the value escape the display name and reach the address production:
/// `<`, `>`, `"`, `\`, `,`, `;`, `:` and `@`.
///
/// Removal rather than escaping is deliberate. Escaping is correct but depends
/// on every downstream builder honouring the escape; removal cannot be undone
/// by a later formatting bug.
#[must_use]
pub fn sanitize_display_name(value: &str) -> String {
    sanitize_header_value(value)
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '"' | '\\' | ',' | ';' | ':' | '@'))
        .collect::<String>()
        .trim()
        .to_owned()
}

/// RFC 5322 `specials` (§3.2.3) — the characters that force a display name to
/// be a quoted-string rather than a bare `phrase`.
const SPECIALS: [char; 12] = ['(', ')', '<', '>', '[', ']', ':', ';', '@', '\\', ',', '.'];

/// Whether an (already sanitised) display name must be emitted as a
/// quoted-string or an RFC 2047 encoded-word rather than a bare atom.
#[must_use]
pub fn display_name_needs_quoting(name: &str) -> bool {
    name.is_empty()
        || name.chars().any(|c| {
            SPECIALS.contains(&c) || c == '"' || c == ' ' || !c.is_ascii() || c.is_control()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_value_is_accepted_unchanged() {
        assert!(check_header_value("Subject", "Quick question about hiring").is_ok());
        assert_eq!(
            sanitize_header_value("Quick question about hiring"),
            "Quick question about hiring"
        );
    }

    #[test]
    fn crlf_bcc_injection_is_detected_and_removed() {
        let hostile = "Bob\r\nBcc: everyone@example.com";
        let err = check_header_value("Subject", hostile).expect_err("must reject");
        assert_eq!(err.kind, InjectionKind::LineBreak);
        assert_eq!(err.offset, 3);

        let safe = sanitize_header_value(hostile);
        assert!(!safe.contains('\r') && !safe.contains('\n'));
        assert_eq!(safe, "Bob Bcc: everyone@example.com");
        assert!(check_header_value("Subject", &safe).is_ok());
    }

    #[test]
    fn bare_lf_and_bare_cr_are_both_detected() {
        assert_eq!(
            check_header_value("Subject", "hi\nX-Evil: 1")
                .expect_err("lf")
                .kind,
            InjectionKind::LineBreak
        );
        assert_eq!(
            check_header_value("Subject", "hi\rX-Evil: 1")
                .expect_err("cr")
                .kind,
            InjectionKind::LineBreak
        );
    }

    #[test]
    fn nul_byte_is_detected() {
        assert_eq!(
            check_header_value("Subject", "hi\0there")
                .expect_err("nul")
                .kind,
            InjectionKind::NulByte
        );
    }

    #[test]
    fn leading_space_would_fold_into_the_previous_header() {
        let err = check_header_value("Subject", " continuation").expect_err("fws");
        assert_eq!(err.kind, InjectionKind::LeadingFoldingWhitespace);
        assert_eq!(err.offset, 0);
        assert_eq!(sanitize_header_value(" continuation"), "continuation");
    }

    #[test]
    fn tab_is_folding_whitespace_not_an_injection_mid_field() {
        assert!(check_header_value("Subject", "a\tb").is_ok());
        // ...but it still normalises to a single space before signing.
        assert_eq!(sanitize_header_value("a\tb"), "a b");
    }

    #[test]
    fn whitespace_runs_collapse_like_relaxed_canonicalisation() {
        assert_eq!(sanitize_header_value("a   \t  b"), "a b");
        assert_eq!(sanitize_header_value("  padded  "), "padded");
    }

    #[test]
    fn sanitize_is_idempotent_and_always_passes_the_check() {
        for input in [
            "Bob\r\nBcc: x@y.z",
            "\0\0\0",
            "   ",
            "",
            "normal",
            "\u{7f}del",
            "line1\nline2\r\nline3",
            "\u{2028}unicode line separator",
        ] {
            let once = sanitize_header_value(input);
            let twice = sanitize_header_value(&once);
            assert_eq!(once, twice, "not idempotent for {input:?}");
            assert!(
                check_header_value("Subject", &once).is_ok(),
                "sanitized output still rejected for {input:?}"
            );
        }
    }

    #[test]
    fn display_name_cannot_escape_into_the_address() {
        let safe = sanitize_display_name("Bob\" <attacker@evil.example>, \"");
        assert!(!safe.contains('"'));
        assert!(!safe.contains('<'));
        assert!(!safe.contains('@'));
        assert!(!safe.contains(','));
    }

    #[test]
    fn display_name_quoting_decision() {
        assert!(!display_name_needs_quoting("Bob"));
        assert!(display_name_needs_quoting("Bob Smith"));
        assert!(display_name_needs_quoting("Smith, Bob"));
        assert!(display_name_needs_quoting("Bob J. Smith"));
        assert!(display_name_needs_quoting("Renée"));
        assert!(display_name_needs_quoting(""));
    }

    #[test]
    fn forbidden_set_is_what_the_checker_rejects() {
        for c in FORBIDDEN_IN_HEADER {
            let value = format!("a{c}b");
            assert!(check_header_value("Subject", &value).is_err());
        }
    }
}
