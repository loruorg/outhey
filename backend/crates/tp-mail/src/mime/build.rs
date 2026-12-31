//! Building outbound messages with `mail-builder`.
//!
//! # Threading is the feature, not a detail
//!
//! A cold-email sequence is a *conversation*: step 2 must appear under step 1
//! in the recipient's client, or it reads as a second stranger writing about
//! the same thing. That is `Message-ID`, `In-Reply-To` and `References`,
//! RFC 5322 §3.6.4, and the rule that gets it wrong most often is the last one:
//!
//! > `References` = the parent's `References`, then the parent's `Message-ID`.
//!
//! Not "the parent's Message-ID alone", which loses the thread after step 3 in
//! Outlook, and not "every id we have ever sent", which grows without bound.
//!
//! # `List-Unsubscribe` is not optional
//!
//! Google and Yahoo's 2024 bulk-sender rules require one-click unsubscribe on
//! bulk mail. RFC 8058 makes that concrete: a `List-Unsubscribe` header with an
//! `https:` URI **and** `List-Unsubscribe-Post: List-Unsubscribe=One-Click`.
//! The `mailto:` form alone does not satisfy it, and the `Post` header without
//! an `https:` URI is meaningless — so [`OutboundMessage::unsubscribe`] takes
//! both together and refuses the half-configured shape.

use std::borrow::Cow;

use mail_builder::MessageBuilder;
use mail_builder::headers::address::Address as BuilderAddress;
use mail_builder::headers::message_id::MessageId as BuilderMessageId;
use mail_builder::headers::raw::Raw;
use mail_builder::headers::text::Text;
use tp_domain::validate::header_injection::check_header_value;

use crate::error::{MailError, Result};

/// A `Name <addr@example.com>` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    /// The display name, if any.
    pub name: Option<String>,
    /// The address.
    pub address: String,
}

impl Mailbox {
    /// A bare address.
    #[must_use]
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            name: None,
            address: address.into(),
        }
    }

    /// An address with a display name.
    #[must_use]
    pub fn named(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            address: address.into(),
        }
    }

    fn to_builder(&self) -> BuilderAddress<'static> {
        match &self.name {
            Some(name) => BuilderAddress::new_address(
                Some(Cow::Owned(name.clone())),
                Cow::Owned(self.address.clone()),
            ),
            None => BuilderAddress::new_address(
                None::<Cow<'static, str>>,
                Cow::Owned(self.address.clone()),
            ),
        }
    }
}

/// The RFC 8058 one-click unsubscribe pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneClickUnsubscribe {
    /// The `https:` endpoint that accepts the POST.
    pub https_url: String,
    /// An optional `mailto:` fallback for clients that predate RFC 8058.
    pub mailto: Option<String>,
}

/// An attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The filename shown to the recipient.
    pub filename: String,
    /// The MIME type.
    pub content_type: String,
    /// The bytes.
    pub content: Vec<u8>,
    /// When set, the part is `inline` with this Content-ID, for `cid:` images.
    pub content_id: Option<String>,
}

/// Everything needed to build one outbound message.
#[derive(Debug, Clone, Default)]
pub struct OutboundMessage {
    /// The `Message-ID`, **without** angle brackets. Minted before the send so
    /// the id exists before the row does.
    pub message_id: String,
    /// The envelope sender's `From`.
    pub from: Option<Mailbox>,
    /// `Sender`, when the `From` is not the authenticating mailbox.
    pub sender: Option<Mailbox>,
    /// `Reply-To`.
    pub reply_to: Vec<Mailbox>,
    /// `To`.
    pub to: Vec<Mailbox>,
    /// `Cc`.
    pub cc: Vec<Mailbox>,
    /// `Bcc` — written into the header block only when the caller asks; the
    /// envelope is what actually delivers.
    pub bcc: Vec<Mailbox>,
    /// The subject.
    pub subject: String,
    /// The plain-text alternative. Always send one: a `text/html`-only message
    /// is a strong spam signal.
    pub text_body: Option<String>,
    /// The HTML alternative.
    pub html_body: Option<String>,
    /// The `Message-ID` of the message being replied to, without brackets.
    pub in_reply_to: Option<String>,
    /// The parent's `References` chain, oldest first, without brackets.
    pub references: Vec<String>,
    /// The RFC 8058 unsubscribe pair.
    pub unsubscribe: Option<OneClickUnsubscribe>,
    /// The Unix timestamp for `Date`. `None` uses the current time.
    pub date: Option<i64>,
    /// Extra headers. Each name and value is checked for header injection.
    pub headers: Vec<(String, String)>,
    /// Attachments.
    pub attachments: Vec<Attachment>,
}

/// The longest `References` header we will emit, in ids.
///
/// RFC 5322 sets no limit, but a 30-step sequence produces a header several
/// kilobytes long that some servers truncate mid-id, breaking the thread it was
/// meant to preserve. RFC 5256 §5 blesses trimming the middle: keep the root,
/// which is what most clients thread on, and the most recent ancestors, which
/// is what the rest use.
pub const MAX_REFERENCES: usize = 20;

impl OutboundMessage {
    /// The `References` chain for a *reply to* this message: our references
    /// plus our own id.
    ///
    /// This is the function the sequence step-2 builder should call, rather
    /// than assembling the chain at the call site and getting it wrong.
    #[must_use]
    pub fn child_references(&self) -> Vec<String> {
        let mut chain = self.references.clone();
        chain.push(self.message_id.clone());
        trim_references(chain)
    }

    /// Build the RFC 5322 message.
    ///
    /// Every header value is checked for CR, LF and NUL first
    /// (`tp_domain::validate::header_injection`): a merge tag whose value came
    /// from an uploaded CSV is exactly the path by which `Subject: Hi\r\nBcc:
    /// everyone@` gets written, and rejecting it here is the last line of
    /// defence before the bytes leave the process.
    pub fn build(&self) -> Result<Vec<u8>> {
        self.validate()?;

        let mut builder = MessageBuilder::new()
            .message_id(BuilderMessageId::new(self.message_id.clone()))
            .subject(Text::new(self.subject.clone()));

        if let Some(from) = &self.from {
            builder = builder.from(from.to_builder());
        }
        if let Some(sender) = &self.sender {
            builder = builder.sender(sender.to_builder());
        }
        if !self.to.is_empty() {
            builder = builder.to(address_list(&self.to));
        }
        if !self.cc.is_empty() {
            builder = builder.cc(address_list(&self.cc));
        }
        if !self.bcc.is_empty() {
            builder = builder.bcc(address_list(&self.bcc));
        }
        if !self.reply_to.is_empty() {
            builder = builder.reply_to(address_list(&self.reply_to));
        }
        if let Some(parent) = &self.in_reply_to {
            builder = builder.in_reply_to(BuilderMessageId::new(parent.clone()));
        }
        if !self.references.is_empty() {
            builder = builder.references(BuilderMessageId::new_list(
                trim_references(self.references.clone()).into_iter(),
            ));
        }
        if let Some(date) = self.date {
            builder = builder.date(mail_builder::headers::date::Date::new(date));
        }

        if let Some(unsubscribe) = &self.unsubscribe {
            // RFC 8058 §2: the header is a comma-separated list of angle-bracketed
            // URIs, and the `https:` one must be present for one-click to mean
            // anything. `mailto:` goes second so a client that takes the first
            // entry takes the one-click endpoint.
            let mut uris = vec![format!("<{}>", unsubscribe.https_url)];
            if let Some(mailto) = &unsubscribe.mailto {
                uris.push(format!("<{mailto}>"));
            }
            builder = builder
                .header("List-Unsubscribe", Raw::new(uris.join(", ")))
                .header(
                    "List-Unsubscribe-Post",
                    Raw::new("List-Unsubscribe=One-Click"),
                );
        }

        for (name, value) in &self.headers {
            builder = builder.header(name.clone(), Raw::new(value.clone()));
        }

        if let Some(text) = &self.text_body {
            builder = builder.text_body(text.clone());
        }
        if let Some(html) = &self.html_body {
            builder = builder.html_body(html.clone());
        }

        for attachment in &self.attachments {
            builder = match &attachment.content_id {
                Some(cid) => builder.inline(
                    attachment.content_type.clone(),
                    cid.clone(),
                    attachment.content.clone(),
                ),
                None => builder.attachment(
                    attachment.content_type.clone(),
                    attachment.filename.clone(),
                    attachment.content.clone(),
                ),
            };
        }

        builder
            .write_to_vec()
            .map_err(|err| MailError::Build(err.to_string()))
    }

    /// Reject anything that would let a value become a header of its own.
    fn validate(&self) -> Result<()> {
        if self.message_id.is_empty() {
            return Err(MailError::Build(
                "a Message-ID must be minted before the message is built".into(),
            ));
        }
        if self.from.is_none() {
            return Err(MailError::Build("a message needs a From address".into()));
        }
        if self.text_body.is_none() && self.html_body.is_none() && self.attachments.is_empty() {
            return Err(MailError::Build("a message needs a body".into()));
        }
        if let Some(unsubscribe) = &self.unsubscribe
            && !unsubscribe.https_url.starts_with("https://")
        {
            return Err(MailError::Build(
                "RFC 8058 one-click unsubscribe requires an https: URI".into(),
            ));
        }

        check("Subject", &self.subject)?;
        check("Message-ID", &self.message_id)?;
        if let Some(parent) = &self.in_reply_to {
            check("In-Reply-To", parent)?;
        }
        for reference in &self.references {
            check("References", reference)?;
        }
        for mailbox in self
            .to
            .iter()
            .chain(&self.cc)
            .chain(&self.bcc)
            .chain(&self.reply_to)
            .chain(self.from.iter())
            .chain(self.sender.iter())
        {
            check("address", &mailbox.address)?;
            if let Some(name) = &mailbox.name {
                check("display name", name)?;
            }
        }
        for (name, value) in &self.headers {
            check("header name", name)?;
            check(name, value)?;
            if name.eq_ignore_ascii_case("bcc") || name.eq_ignore_ascii_case("message-id") {
                return Err(MailError::Build(format!(
                    "`{name}` must be set through its own field, not as a custom header"
                )));
            }
        }
        if let Some(unsubscribe) = &self.unsubscribe {
            check("List-Unsubscribe", &unsubscribe.https_url)?;
            if let Some(mailto) = &unsubscribe.mailto {
                check("List-Unsubscribe", mailto)?;
            }
        }
        Ok(())
    }
}

fn check(header: &str, value: &str) -> Result<()> {
    check_header_value(header, value).map_err(|injection| MailError::Build(injection.to_string()))
}

fn address_list(mailboxes: &[Mailbox]) -> BuilderAddress<'static> {
    BuilderAddress::new_list(mailboxes.iter().map(Mailbox::to_builder).collect())
}

/// Trim a `References` chain to [`MAX_REFERENCES`], keeping the root and the
/// most recent ancestors (RFC 5256 §5).
#[must_use]
pub fn trim_references(chain: Vec<String>) -> Vec<String> {
    if chain.len() <= MAX_REFERENCES {
        return chain;
    }
    let mut out = Vec::with_capacity(MAX_REFERENCES);
    if let Some(root) = chain.first() {
        out.push(root.clone());
    }
    let keep = MAX_REFERENCES.saturating_sub(1);
    let from = chain.len().saturating_sub(keep);
    out.extend(chain.get(from..).unwrap_or_default().iter().cloned());
    out
}

/// Mint a `Message-ID` local part.
///
/// The domain must be one we actually send from: a `Message-ID` whose right
/// hand side does not resolve is a documented spam signal, and using the
/// recipient's domain — which some libraries do by default — is worse.
#[must_use]
pub fn mint_message_id(domain: &str) -> String {
    format!("{}@{}", uuid::Uuid::new_v4().simple(), domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> OutboundMessage {
        OutboundMessage {
            message_id: "abc123@acme.com".into(),
            from: Some(Mailbox::named("Amy", "amy@acme.com")),
            to: vec![Mailbox::new("lead@example.com")],
            subject: "Quick question".into(),
            text_body: Some("Hello there.".into()),
            date: Some(1_700_000_000),
            ..OutboundMessage::default()
        }
    }

    fn rendered(message: &OutboundMessage) -> String {
        String::from_utf8(message.build().expect("must build")).expect("utf-8")
    }

    #[test]
    fn a_minimal_message_carries_its_identity() {
        let text = rendered(&base());
        assert!(text.contains("Message-ID: <abc123@acme.com>"), "{text}");
        assert!(text.contains("Subject: Quick question"), "{text}");
        assert!(text.contains("amy@acme.com"), "{text}");
        assert!(text.contains("Date: "), "{text}");
    }

    #[test]
    fn threading_headers_are_emitted_in_the_right_shape() {
        let message = OutboundMessage {
            in_reply_to: Some("step1@acme.com".into()),
            references: vec!["root@acme.com".into(), "step1@acme.com".into()],
            ..base()
        };
        let text = rendered(&message);
        assert!(text.contains("In-Reply-To: <step1@acme.com>"), "{text}");
        assert!(text.contains("<root@acme.com>"), "{text}");
        assert!(text.contains("<step1@acme.com>"), "{text}");
    }

    #[test]
    fn child_references_appends_our_own_id() {
        let message = OutboundMessage {
            references: vec!["root@acme.com".into()],
            ..base()
        };
        assert_eq!(
            message.child_references(),
            vec!["root@acme.com".to_owned(), "abc123@acme.com".to_owned()],
            "a reply's References is the parent's chain plus the parent's id"
        );
    }

    #[test]
    fn references_are_trimmed_keeping_the_root() {
        let chain: Vec<String> = (0..40).map(|i| format!("id{i}@acme.com")).collect();
        let trimmed = trim_references(chain);
        assert_eq!(trimmed.len(), MAX_REFERENCES);
        assert_eq!(trimmed.first().map(String::as_str), Some("id0@acme.com"));
        assert_eq!(trimmed.last().map(String::as_str), Some("id39@acme.com"));
    }

    #[test]
    fn one_click_unsubscribe_emits_both_headers() {
        let message = OutboundMessage {
            unsubscribe: Some(OneClickUnsubscribe {
                https_url: "https://track.acme.com/u/abc".into(),
                mailto: Some("mailto:unsub@acme.com?subject=abc".into()),
            }),
            ..base()
        };
        let text = rendered(&message);
        assert!(
            text.contains("List-Unsubscribe: <https://track.acme.com/u/abc>, <mailto:unsub@acme.com?subject=abc>"),
            "{text}"
        );
        assert!(
            text.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"),
            "RFC 8058 needs both headers or neither means anything: {text}"
        );
    }

    #[test]
    fn a_mailto_only_unsubscribe_is_refused() {
        let message = OutboundMessage {
            unsubscribe: Some(OneClickUnsubscribe {
                https_url: "mailto:unsub@acme.com".into(),
                mailto: None,
            }),
            ..base()
        };
        assert!(message.build().is_err());
    }

    #[test]
    fn header_injection_through_a_merge_tag_is_refused() {
        let message = OutboundMessage {
            subject: "Hi\r\nBcc: everyone@acme.com".into(),
            ..base()
        };
        let err = message
            .build()
            .expect_err("CRLF in a subject must not build");
        assert!(matches!(err, MailError::Build(_)));
    }

    #[test]
    fn header_injection_through_a_display_name_is_refused() {
        let message = OutboundMessage {
            from: Some(Mailbox::named("Amy\nBcc: x@y.z", "amy@acme.com")),
            ..base()
        };
        assert!(message.build().is_err());
    }

    #[test]
    fn bcc_cannot_be_smuggled_in_as_a_custom_header() {
        let message = OutboundMessage {
            headers: vec![("Bcc".into(), "everyone@acme.com".into())],
            ..base()
        };
        assert!(message.build().is_err());
    }

    #[test]
    fn a_message_without_a_body_is_refused() {
        let message = OutboundMessage {
            text_body: None,
            ..base()
        };
        assert!(message.build().is_err());
    }

    #[test]
    fn both_alternatives_produce_a_multipart() {
        let message = OutboundMessage {
            html_body: Some("<p>Hello there.</p>".into()),
            ..base()
        };
        let text = rendered(&message);
        assert!(text.contains("multipart/alternative"), "{text}");
        assert!(text.contains("text/plain"), "{text}");
        assert!(text.contains("text/html"), "{text}");
    }

    #[test]
    fn minted_ids_are_unique_and_domain_qualified() {
        let first = mint_message_id("acme.com");
        let second = mint_message_id("acme.com");
        assert_ne!(first, second);
        assert!(first.ends_with("@acme.com"));
        assert!(!first.contains('<'));
    }
}
