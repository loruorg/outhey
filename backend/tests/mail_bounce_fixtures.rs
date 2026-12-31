//! Real bounce, DSN and ARF messages, end to end.
//!
//! `tp-mail` does the MIME decomposition; `tp_domain::bounce` does the
//! judgement. These tests exercise the seam between them with messages shaped
//! like the ones providers actually send, because that seam is where the most
//! damaging bug in the product lives:
//!
//! > *"`Action: delayed` → **not** a bounce; it is a warning that delivery is
//! > still being attempted. Recording delayed DSNs as bounces is a common and
//! > damaging bug."* — research-deliverability.md §6.5
//!
//! A delayed DSN counted as a bounce suppresses a lead who was reachable all
//! along, and — through the protection rules — pauses the campaign that sent to
//! them.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_domain::bounce::arf::{FeedbackType, parse_feedback_report};
use tp_domain::bounce::dsn::{DsnAction, parse_delivery_status};
use tp_mail::mime::{ParsedMessage, Sanitizer};

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mail")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()))
}

fn parse(name: &str) -> ParsedMessage {
    ParsedMessage::parse(&fixture(name), Sanitizer::safe())
        .unwrap_or_else(|err| panic!("parsing {name}: {err}"))
}

#[test]
fn a_gmail_hard_bounce_suppresses_the_recipient() {
    let message = parse("bounce_hard_5_1_1.eml");
    assert!(message.is_dsn(), "the delivery-status part was not found");

    let dsn = parse_delivery_status(
        message
            .delivery_status
            .as_deref()
            .expect("a delivery-status body"),
    );
    assert_eq!(dsn.recipients.len(), 1);

    let recipient = &dsn.recipients[0];
    assert_eq!(recipient.action, DsnAction::Failed);
    assert_eq!(
        recipient.status.map(|status| status.to_string()).as_deref(),
        Some("5.1.1")
    );
    assert_eq!(
        recipient
            .final_recipient
            .as_ref()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("nobody@example.com")
    );

    let verdict = recipient.verdict().expect("a verdict for a failed action");
    assert!(
        verdict.classification.suppresses_recipient(),
        "5.1.1 must suppress the address: {verdict:?}"
    );
    assert!(
        !verdict.classification.suppresses_domain(),
        "5.1.1 is about the mailbox; example.com is fine"
    );
    assert!(!verdict.classification.is_retryable());
}

#[test]
fn a_bounce_is_tied_back_to_the_send_by_message_id() {
    let message = parse("bounce_hard_5_1_1.eml");
    assert_eq!(
        message.original_message_id().as_deref(),
        Some("step1-abc@acme.com"),
        "matching a bounce on the recipient address alone is unreliable; the \
         returned Message-ID is the join key"
    );
}

#[test]
fn a_delayed_dsn_is_not_a_bounce() {
    let message = parse("bounce_delayed_4_4_7.eml");
    let dsn = parse_delivery_status(
        message
            .delivery_status
            .as_deref()
            .expect("a delivery-status body"),
    );

    assert!(
        dsn.is_delay_only(),
        "research-deliverability.md §6.5: recording a delay as a bounce is the \
         single most damaging bug in this area"
    );
    assert_eq!(dsn.failures().count(), 0);
    assert_eq!(dsn.recipients[0].action, DsnAction::Delayed);
    assert!(
        !dsn.recipients[0].action.is_bounce(),
        "delivery is still being attempted"
    );
    assert_eq!(
        dsn.recipients[0].will_retry_until.as_deref(),
        Some("Sat, 18 Nov 2023 02:13:25 +0000")
    );
}

#[test]
fn a_delayed_dsn_still_identifies_the_original_send() {
    let message = parse("bounce_delayed_4_4_7.eml");
    assert_eq!(
        message.original_message_id().as_deref(),
        Some("step1-delayed@acme.com"),
        "text/rfc822-headers is the other shape a returned message takes"
    );
}

#[test]
fn an_over_quota_bounce_is_soft_and_retryable() {
    let message = parse("bounce_soft_mailbox_full.eml");
    let dsn = parse_delivery_status(
        message
            .delivery_status
            .as_deref()
            .expect("a delivery-status body"),
    );
    let recipient = &dsn.recipients[0];
    assert_eq!(recipient.action, DsnAction::Failed);

    let verdict = recipient.verdict().expect("a verdict");
    assert!(
        verdict.classification.is_retryable(),
        "a full mailbox empties: {verdict:?}"
    );
    assert!(
        !verdict.classification.suppresses_recipient(),
        "suppressing on 4.2.2 throws away a reachable lead"
    );
    assert_eq!(
        recipient
            .original_recipient
            .as_ref()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("full@example.net"),
        "Original-Recipient is what the sender addressed; it is the one to match on"
    );
}

#[test]
fn an_arf_complaint_suppresses_the_complainant() {
    let message = parse("complaint_arf.eml");
    assert!(message.is_arf(), "the feedback-report part was not found");

    let report = parse_feedback_report(
        message
            .feedback_report
            .as_deref()
            .expect("a feedback-report body"),
    )
    .expect("a parseable ARF report");

    assert_eq!(report.feedback_type, FeedbackType::Abuse);
    assert!(report.feedback_type.suppresses());
    assert_eq!(
        report
            .suppression_target()
            .map(tp_domain::validate::email_addr::EmailAddress::as_str),
        Some("annoyed@aol.example"),
        "the complainant is Original-Rcpt-To, not Original-Mail-From"
    );
    assert_eq!(report.reported_domain.as_deref(), Some("acme.com"));
    assert_eq!(report.source_ip.as_deref(), Some("203.0.113.10"));
    assert_eq!(report.incident_count(), 1);
}

#[test]
fn an_arf_report_identifies_the_message_complained_about() {
    let message = parse("complaint_arf.eml");
    assert_eq!(
        message.original_message_id().as_deref(),
        Some("step1-complained@acme.com")
    );
}

#[test]
fn a_human_reply_is_not_a_bounce_or_an_auto_reply() {
    let message = parse("reply_human.eml");
    assert!(!message.is_dsn());
    assert!(!message.is_arf());
    assert!(!message.is_auto_reply());

    assert_eq!(message.message_id.as_deref(), Some("reply-1@example.com"));
    assert_eq!(message.in_reply_to, vec!["step1-abc@acme.com".to_owned()]);
    assert_eq!(message.references, vec!["step1-abc@acme.com".to_owned()]);
    assert_eq!(
        message.subject.as_deref(),
        Some("Re: Quick question"),
        "the base64 subject must be decoded before it is matched or displayed"
    );
    assert!(
        message
            .text_body
            .as_deref()
            .is_some_and(|body| body.contains("Thursday works")),
        "{:?}",
        message.text_body
    );
}

#[test]
fn a_replys_tracking_pixel_never_reaches_the_ui() {
    let message = parse("reply_human.eml");
    let html = message.html_body.expect("an html alternative");
    assert!(
        !html.html.contains("track.example"),
        "a remote image in an inbound reply reveals the operator's IP and read \
         time to whoever sent it:\n{}",
        html.html
    );
    assert_eq!(html.blocked_remote_images, 1);
    assert!(html.html.contains("Thursday works"));
}

#[test]
fn an_out_of_office_is_recognised_and_does_not_mark_the_lead_as_replied() {
    let message = parse("autoreply_ooo.eml");
    assert!(
        message.is_auto_reply(),
        "RFC 3834 Auto-Submitted is the authoritative signal, and marking a \
         lead as replied on the strength of a vacation responder is the most \
         annoying false positive in this product"
    );
    assert_eq!(message.auto_submitted.as_deref(), Some("auto-replied"));
    assert_eq!(message.in_reply_to, vec!["step1-abc@acme.com".to_owned()]);
}

#[test]
fn every_fixture_survives_being_truncated_at_any_point() {
    // A partial IMAP fetch, a socket closed mid-transfer, a provider that
    // returns a message body it has itself truncated: all real, all hostile.
    for name in [
        "bounce_hard_5_1_1.eml",
        "bounce_delayed_4_4_7.eml",
        "complaint_arf.eml",
        "reply_human.eml",
    ] {
        let raw = fixture(name);
        for cut in [
            1_usize,
            20,
            100,
            300,
            raw.len().div_euclid(2),
            raw.len() - 1,
        ] {
            let truncated = raw.get(..cut.min(raw.len())).unwrap_or_default();
            // The only requirement is that it does not panic. A truncated
            // message that parses to nothing useful is fine; a truncated
            // message that takes down a worker is not.
            let _ = ParsedMessage::parse(truncated, Sanitizer::safe());
        }
    }
}

#[test]
fn a_message_with_a_hostile_attachment_name_is_defanged() {
    let raw = b"From: a@b.c\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"x\"\r\n\
\r\n\
--x\r\n\
Content-Type: text/plain\r\n\
\r\n\
see attached\r\n\
--x\r\n\
Content-Type: application/octet-stream; name=\"../../../etc/cron.d/pwn\"\r\n\
Content-Disposition: attachment; filename=\"../../../etc/cron.d/pwn\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
aGVsbG8=\r\n\
--x--\r\n";
    let message = ParsedMessage::parse(raw, Sanitizer::safe()).expect("parse");
    assert_eq!(message.attachments.len(), 1);
    let filename = message.attachments[0]
        .filename
        .as_deref()
        .expect("a filename");
    assert!(!filename.contains(".."), "{filename}");
    assert!(!filename.contains('/'), "{filename}");
    assert_eq!(message.attachments[0].content, b"hello");
}
