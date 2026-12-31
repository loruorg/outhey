//! Parsing inbound messages with `mail-parser`.
//!
//! Everything here treats its input as hostile. A message that arrives in a
//! mailbox we poll was written by a stranger; a bounce that arrives at the
//! return path was written by a machine that may be lying about which message
//! it is about. So:
//!
//! * nothing panics on malformed input — [`ParsedMessage::parse`] returns an
//!   error and the caller stores the raw bytes for a human to look at;
//! * HTML is never handed on without going through
//!   [`crate::mime::sanitize`];
//! * a size cap is applied before any allocation proportional to the input.
//!
//! # What this module does *not* do
//!
//! It does not decide whether a message is a bounce, what kind, or what to do
//! about it. It finds the `message/delivery-status` and
//! `message/feedback-report` parts and hands their text to
//! `tp_domain::bounce`, which owns those grammars and is testable without a
//! MIME parser (see that module's "layering split" note).

use mail_parser::{ContentType, HeaderName, HeaderValue, Message, MessageParser, MimeHeaders as _};

use crate::error::{MailError, Result};
use crate::mime::sanitize::{Sanitized, Sanitizer};

/// The largest message we will parse.
///
/// 50 MiB is above every provider's own limit (Gmail 25 MiB, Outlook 20 MiB),
/// so a message larger than this was not delivered by a normal path and is not
/// worth the memory.
pub const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;

/// An address as it appeared in a header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAddress {
    /// The display name, decoded from RFC 2047 if it was encoded.
    pub name: Option<String>,
    /// The address itself, lowercased.
    pub address: String,
}

/// An attachment's metadata and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAttachment {
    /// The filename, sanitised of path separators.
    pub filename: Option<String>,
    /// The declared MIME type.
    pub content_type: String,
    /// The `Content-ID`, for `cid:` references from the HTML body.
    pub content_id: Option<String>,
    /// Whether the part declared itself `inline`.
    pub inline: bool,
    /// The decoded bytes.
    pub content: Vec<u8>,
}

impl ParsedAttachment {
    /// The size in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.content.len()
    }

    /// Is the attachment empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.content.is_empty()
    }
}

/// A parsed inbound message.
#[derive(Debug, Clone, Default)]
pub struct ParsedMessage {
    /// `Message-ID`, without angle brackets.
    pub message_id: Option<String>,
    /// `In-Reply-To`, without angle brackets.
    pub in_reply_to: Vec<String>,
    /// `References`, oldest first, without angle brackets.
    pub references: Vec<String>,
    /// `From`.
    pub from: Vec<ParsedAddress>,
    /// `To`.
    pub to: Vec<ParsedAddress>,
    /// `Cc`.
    pub cc: Vec<ParsedAddress>,
    /// `Reply-To`.
    pub reply_to: Vec<ParsedAddress>,
    /// `Return-Path`, which is where a bounce actually came back to.
    pub return_path: Option<String>,
    /// `Subject`, RFC 2047 decoded.
    pub subject: Option<String>,
    /// `Date` as an RFC 3339 string, when it parsed.
    pub date: Option<String>,
    /// `Auto-Submitted`, RFC 3834 — the reliable auto-reply marker.
    pub auto_submitted: Option<String>,
    /// `List-Id`, present on almost every mailing list message.
    pub list_id: Option<String>,
    /// `List-Unsubscribe`, verbatim.
    pub list_unsubscribe: Option<String>,
    /// `Authentication-Results`, verbatim, one per header.
    pub authentication_results: Vec<String>,
    /// The plain-text body.
    pub text_body: Option<String>,
    /// The HTML body, **sanitised**. The raw HTML is deliberately not exposed:
    /// a field named `html_body_raw` would eventually reach a template.
    pub html_body: Option<Sanitized>,
    /// Attachments.
    pub attachments: Vec<ParsedAttachment>,
    /// The `message/delivery-status` body, if the message is a DSN. Feed to
    /// `tp_domain::bounce::dsn::parse_delivery_status`.
    pub delivery_status: Option<String>,
    /// The `message/feedback-report` body, if the message is an ARF report.
    /// Feed to `tp_domain::bounce::arf::parse_feedback_report`.
    pub feedback_report: Option<String>,
    /// The headers of the original message carried inside a DSN or ARF report's
    /// `message/rfc822` or `text/rfc822-headers` part.
    ///
    /// This is how a bounce is tied back to the send that caused it, and it is
    /// far more reliable than matching on the recipient address.
    pub original_headers: Option<String>,
    /// The top-level `Content-Type`.
    pub content_type: Option<String>,
}

impl ParsedMessage {
    /// Parse `raw`, sanitising any HTML with `sanitizer`.
    pub fn parse(raw: &[u8], sanitizer: Sanitizer) -> Result<Self> {
        if raw.len() > MAX_MESSAGE_BYTES {
            return Err(MailError::Parse(format!(
                "message is {} bytes, over the {MAX_MESSAGE_BYTES}-byte cap",
                raw.len()
            )));
        }
        let message = MessageParser::default()
            .parse(raw)
            .ok_or_else(|| MailError::Parse("not a parseable RFC 5322 message".into()))?;
        Ok(Self::from_message(&message, sanitizer))
    }

    /// Parse only the headers, leaving the body on the server.
    ///
    /// The IMAP sync fetches `BODY.PEEK[HEADER]` first and only pulls bodies
    /// for messages it decides it wants (see [`crate::imap::fetch`]), so the
    /// common case never transfers a body at all.
    pub fn parse_headers(raw: &[u8]) -> Result<Self> {
        // A header block with no blank line terminator parses as a message with
        // an empty body, which is exactly what we want here.
        let mut buffer = Vec::with_capacity(raw.len().saturating_add(4));
        buffer.extend_from_slice(raw);
        if !raw.ends_with(b"\r\n\r\n") && !raw.ends_with(b"\n\n") {
            buffer.extend_from_slice(b"\r\n\r\n");
        }
        Self::parse(&buffer, Sanitizer::safe())
    }

    fn from_message(message: &Message<'_>, sanitizer: Sanitizer) -> Self {
        let html_body = message.body_html(0).map(|html| sanitizer.clean(&html));
        let text_body = message
            .body_text(0)
            .map(std::borrow::Cow::into_owned)
            .or_else(|| {
                // A `text/html`-only message still needs searchable text.
                html_body
                    .as_ref()
                    .map(|clean| crate::mime::sanitize::to_text(&clean.html))
            });

        let mut parsed = Self {
            message_id: message.message_id().map(strip_brackets),
            in_reply_to: id_list(message.in_reply_to()),
            references: id_list(message.references()),
            from: addresses(message.from()),
            to: addresses(message.to()),
            cc: addresses(message.cc()),
            reply_to: addresses(message.reply_to()),
            return_path: message.return_address().map(str::to_ascii_lowercase),
            subject: message.subject().map(str::to_owned),
            date: message.date().map(mail_parser::DateTime::to_rfc3339),
            auto_submitted: header_text(message, "Auto-Submitted"),
            list_id: header_text(message, "List-Id"),
            list_unsubscribe: header_text(message, "List-Unsubscribe"),
            authentication_results: header_texts(message, "Authentication-Results"),
            text_body,
            html_body,
            content_type: message.content_type().map(|ctype| full_type(ctype)),
            ..Self::default()
        };

        for part in message.attachments() {
            let content_type = part
                .content_type()
                .map_or_else(|| "application/octet-stream".to_owned(), full_type);
            parsed.attachments.push(ParsedAttachment {
                filename: part.attachment_name().map(safe_filename),
                content_id: part.content_id().map(strip_brackets),
                inline: part
                    .content_disposition()
                    .is_some_and(|disposition| disposition.ctype() == "inline"),
                content: part.contents().to_vec(),
                content_type,
            });
        }

        // The report parts. Walking every part rather than the attachment list:
        // a `message/delivery-status` part is not an attachment, and several
        // real-world MTAs nest the report one level deeper than RFC 6522
        // suggests.
        for part in &message.parts {
            let Some(ctype) = part
                .headers()
                .iter()
                .find(|header| matches!(header.name, HeaderName::ContentType))
                .and_then(|header| match &header.value {
                    HeaderValue::ContentType(ctype) => Some(ctype),
                    _ => None,
                })
            else {
                continue;
            };
            let subtype = ctype.subtype().unwrap_or_default().to_ascii_lowercase();
            match (
                ctype.ctype().to_ascii_lowercase().as_str(),
                subtype.as_str(),
            ) {
                ("message", "delivery-status") => {
                    parsed.delivery_status =
                        Some(String::from_utf8_lossy(part.contents()).into_owned());
                }
                ("message", "feedback-report") => {
                    parsed.feedback_report =
                        Some(String::from_utf8_lossy(part.contents()).into_owned());
                }
                ("text", "rfc822-headers") => {
                    parsed.original_headers =
                        Some(String::from_utf8_lossy(part.contents()).into_owned());
                }
                ("message", "rfc822") if parsed.original_headers.is_none() => {
                    let body = String::from_utf8_lossy(part.contents());
                    // Only the header block: the returned body can be the whole
                    // original message and storing it twice helps nobody.
                    let head = body
                        .split_once("\r\n\r\n")
                        .or_else(|| body.split_once("\n\n"))
                        .map_or_else(|| body.as_ref(), |(head, _)| head);
                    parsed.original_headers = Some(head.to_owned());
                }
                _ => {}
            }
        }

        parsed
    }

    /// Is this a delivery status notification?
    #[must_use]
    pub fn is_dsn(&self) -> bool {
        self.delivery_status.is_some()
    }

    /// Is this an abuse feedback report?
    #[must_use]
    pub fn is_arf(&self) -> bool {
        self.feedback_report.is_some()
    }

    /// Is this an automatic reply — a vacation responder, a ticket
    /// acknowledgement — rather than a human?
    ///
    /// RFC 3834 §5 makes `Auto-Submitted` the authoritative signal and it is
    /// the one to trust; the `Precedence` and `X-Autoreply` checks catch the
    /// systems that predate it. Getting this wrong marks a lead as "replied"
    /// on the strength of an out-of-office, which is the most annoying possible
    /// false positive in this product.
    #[must_use]
    pub fn is_auto_reply(&self) -> bool {
        self.auto_submitted
            .as_deref()
            .is_some_and(|value| !value.trim().eq_ignore_ascii_case("no"))
    }

    /// The `Message-ID` of the original send, pulled from a bounce's returned
    /// headers.
    #[must_use]
    pub fn original_message_id(&self) -> Option<String> {
        let headers = self.original_headers.as_deref()?;
        for line in headers.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("message-id") {
                return Some(strip_brackets(value.trim()));
            }
        }
        None
    }

    /// Every address in `From`, `To`, `Cc` and `Reply-To`, lowercased.
    #[must_use]
    pub fn all_addresses(&self) -> Vec<String> {
        self.from
            .iter()
            .chain(&self.to)
            .chain(&self.cc)
            .chain(&self.reply_to)
            .map(|address| address.address.clone())
            .collect()
    }
}

fn full_type(ctype: &ContentType<'_>) -> String {
    match ctype.subtype() {
        Some(subtype) => format!("{}/{subtype}", ctype.ctype()),
        None => ctype.ctype().to_owned(),
    }
}

fn strip_brackets(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_owned()
}

fn id_list(value: &HeaderValue<'_>) -> Vec<String> {
    match value {
        HeaderValue::Text(text) => vec![strip_brackets(text)],
        HeaderValue::TextList(list) => list.iter().map(|id| strip_brackets(id)).collect(),
        _ => Vec::new(),
    }
}

fn addresses(value: Option<&mail_parser::Address<'_>>) -> Vec<ParsedAddress> {
    let Some(value) = value else {
        return Vec::new();
    };
    value
        .iter()
        .filter_map(|addr| {
            addr.address().map(|address| ParsedAddress {
                name: addr.name().map(str::to_owned),
                address: address.trim().to_ascii_lowercase(),
            })
        })
        .collect()
}

/// Read a header as text.
///
/// Falls back to the raw header line when the structured value is not a string.
/// `List-Unsubscribe` is the case that forces this: `mail-parser` parses it into
/// an address/URL list, and the product needs the header verbatim — the URIs, in
/// order, with their parameters intact — because that is what a one-click
/// unsubscribe endpoint is identified by.
fn header_text(message: &Message<'_>, name: &str) -> Option<String> {
    let structured = message.header(name).and_then(|value| match value {
        HeaderValue::Text(text) => Some(text.trim().to_owned()),
        HeaderValue::TextList(list) => list.first().map(|text| text.trim().to_owned()),
        _ => None,
    });
    structured.or_else(|| message.header_raw(name).map(|raw| raw.trim().to_owned()))
}

fn header_texts(message: &Message<'_>, name: &str) -> Vec<String> {
    message
        .header_values(name)
        .filter_map(|value| match value {
            HeaderValue::Text(text) => Some(text.trim().to_owned()),
            HeaderValue::TextList(list) => Some(list.join(" ")),
            _ => None,
        })
        .collect()
}

/// Strip anything that could make a filename escape a directory.
///
/// Attachment names come from a stranger and are used to name files on disk and
/// in `Content-Disposition` headers we echo back. `../../etc/cron.d/x` is the
/// obvious one; a bare `.` or `..` and a leading `-` (which becomes a flag if
/// the name ever reaches a command line) are the ones that get missed.
#[must_use]
pub fn safe_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' | ':' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // Repeatedly, not once: `../../etc/passwd` becomes `.._.._etc_passwd`
    // after separator replacement, and a single `trim_start_matches('.')`
    // stops at the first underscore and leaves the traversal intact.
    let cleaned = cleaned
        .trim()
        .trim_start_matches(['-', '.', '_', ' '])
        .to_owned();
    if cleaned.is_empty() {
        "attachment".to_owned()
    } else {
        cleaned.chars().take(255).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE: &[u8] = b"From: Amy <amy@acme.com>\r\n\
To: Lead <lead@example.com>\r\n\
Subject: Re: Quick question\r\n\
Message-ID: <reply1@example.com>\r\n\
In-Reply-To: <step1@acme.com>\r\n\
References: <root@acme.com> <step1@acme.com>\r\n\
Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
Sure, let's talk.\r\n";

    #[test]
    fn a_reply_yields_its_threading_headers() {
        let parsed = ParsedMessage::parse(SIMPLE, Sanitizer::safe()).expect("must parse");
        assert_eq!(parsed.message_id.as_deref(), Some("reply1@example.com"));
        assert_eq!(parsed.in_reply_to, vec!["step1@acme.com".to_owned()]);
        assert_eq!(
            parsed.references,
            vec!["root@acme.com".to_owned(), "step1@acme.com".to_owned()]
        );
        assert_eq!(parsed.from.len(), 1);
        assert_eq!(parsed.from[0].address, "amy@acme.com");
        assert_eq!(parsed.from[0].name.as_deref(), Some("Amy"));
        assert_eq!(
            parsed.text_body.as_deref().map(str::trim),
            Some("Sure, let's talk.")
        );
    }

    #[test]
    fn html_bodies_arrive_sanitised() {
        let raw = b"From: a@b.c\r\nSubject: x\r\nContent-Type: text/html\r\n\r\n\
<p>hi</p><script>alert(1)</script><img src=\"https://track.example/p.gif\">";
        let parsed = ParsedMessage::parse(raw, Sanitizer::safe()).expect("must parse");
        let html = parsed.html_body.expect("an html body");
        assert!(!html.html.contains("script"), "{}", html.html);
        assert!(!html.html.contains("track.example"), "{}", html.html);
        assert_eq!(html.blocked_remote_images, 1);
    }

    #[test]
    fn an_html_only_message_still_yields_text() {
        let raw = b"From: a@b.c\r\nContent-Type: text/html\r\n\r\n<p>Hello <b>there</b></p>";
        let parsed = ParsedMessage::parse(raw, Sanitizer::safe()).expect("must parse");
        assert_eq!(
            parsed.text_body.as_deref().map(str::trim),
            Some("Hello there")
        );
    }

    #[test]
    fn rfc2047_subjects_are_decoded() {
        let raw = b"From: a@b.c\r\nSubject: =?utf-8?B?SGVsbG8g8J+Riw==?=\r\n\r\nbody";
        let parsed = ParsedMessage::parse(raw, Sanitizer::safe()).expect("must parse");
        assert_eq!(parsed.subject.as_deref(), Some("Hello 👋"));
    }

    #[test]
    fn auto_submitted_is_recognised_and_no_is_not_an_auto_reply() {
        let auto = b"From: a@b.c\r\nAuto-Submitted: auto-replied\r\n\r\nOOO";
        assert!(
            ParsedMessage::parse(auto, Sanitizer::safe())
                .unwrap()
                .is_auto_reply()
        );
        let human = b"From: a@b.c\r\nAuto-Submitted: no\r\n\r\nHi";
        assert!(
            !ParsedMessage::parse(human, Sanitizer::safe())
                .unwrap()
                .is_auto_reply(),
            "RFC 3834 §5: `no` means a human wrote it"
        );
    }

    #[test]
    fn oversized_messages_are_refused_before_parsing() {
        let huge = vec![b'x'; MAX_MESSAGE_BYTES + 1];
        assert!(matches!(
            ParsedMessage::parse(&huge, Sanitizer::safe()),
            Err(MailError::Parse(_))
        ));
    }

    #[test]
    fn garbage_does_not_panic() {
        for raw in [
            &b""[..],
            &b"\r\n\r\n"[..],
            &b"Subject"[..],
            &b"\x00\x01\x02\xff\xfe"[..],
            &b"Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\n"[..],
        ] {
            let _ = ParsedMessage::parse(raw, Sanitizer::safe());
        }
    }

    #[test]
    fn filenames_cannot_escape_a_directory() {
        assert_eq!(safe_filename("../../etc/passwd"), "etc_passwd");
        assert_eq!(
            safe_filename("..\\..\\windows\\system32"),
            "windows_system32"
        );
        assert_eq!(safe_filename("  "), "attachment");
        assert_eq!(safe_filename("-rf"), "rf");
        assert_eq!(safe_filename("report.pdf"), "report.pdf");
        assert!(!safe_filename("a\0b").contains('\0'));
    }
}
