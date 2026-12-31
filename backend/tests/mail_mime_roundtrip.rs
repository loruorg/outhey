//! MIME round-trips: build a message, parse it back, and check that the parts
//! that carry meaning survived.
//!
//! The threading headers are the ones that matter most. A sequence whose step 2
//! does not thread under step 1 reads as a second stranger writing about the
//! same subject, and the recipient replies to neither.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_mail::dkim::{self, SignerOptions};
use tp_mail::mime::{
    Attachment, Mailbox, OneClickUnsubscribe, OutboundMessage, ParsedMessage, Sanitizer,
    mint_message_id,
};

fn roundtrip(message: &OutboundMessage) -> ParsedMessage {
    let raw = message.build().expect("build");
    ParsedMessage::parse(&raw, Sanitizer::safe()).expect("parse")
}

fn step_one() -> OutboundMessage {
    OutboundMessage {
        message_id: "step1-abc@acme.com".into(),
        from: Some(Mailbox::named("Amy Adams", "amy@acme.com")),
        to: vec![Mailbox::named("Lead Person", "lead@example.com")],
        subject: "Quick question about your onboarding".into(),
        text_body: Some("Hello there.\r\n".into()),
        html_body: Some("<p>Hello there.</p>".into()),
        date: Some(1_700_000_000),
        ..OutboundMessage::default()
    }
}

#[test]
fn identity_and_body_survive_a_round_trip() {
    let parsed = roundtrip(&step_one());
    assert_eq!(parsed.message_id.as_deref(), Some("step1-abc@acme.com"));
    assert_eq!(
        parsed.subject.as_deref(),
        Some("Quick question about your onboarding")
    );
    assert_eq!(parsed.from.len(), 1);
    assert_eq!(parsed.from[0].address, "amy@acme.com");
    assert_eq!(parsed.from[0].name.as_deref(), Some("Amy Adams"));
    assert_eq!(parsed.to[0].address, "lead@example.com");
    assert!(
        parsed
            .text_body
            .as_deref()
            .is_some_and(|body| body.contains("Hello there.")),
        "{:?}",
        parsed.text_body
    );
    assert!(
        parsed
            .html_body
            .as_ref()
            .is_some_and(|html| html.html.contains("Hello there.")),
        "{:?}",
        parsed.html_body
    );
}

#[test]
fn a_follow_up_threads_under_its_parent() {
    let first = step_one();
    let second = OutboundMessage {
        message_id: "step2-def@acme.com".into(),
        subject: "Re: Quick question about your onboarding".into(),
        in_reply_to: Some(first.message_id.clone()),
        references: first.child_references(),
        text_body: Some("Following up on the below.\r\n".into()),
        html_body: None,
        ..step_one()
    };

    let parsed = roundtrip(&second);
    assert_eq!(
        parsed.in_reply_to,
        vec!["step1-abc@acme.com".to_owned()],
        "In-Reply-To is what most clients thread on"
    );
    assert_eq!(
        parsed.references,
        vec!["step1-abc@acme.com".to_owned()],
        "References is the parent's chain plus the parent's id, not the parent's id alone"
    );
}

#[test]
fn a_third_step_keeps_the_whole_chain() {
    let first = step_one();
    let second = OutboundMessage {
        message_id: "step2-def@acme.com".into(),
        references: first.child_references(),
        ..step_one()
    };
    let third = OutboundMessage {
        message_id: "step3-ghi@acme.com".into(),
        in_reply_to: Some(second.message_id.clone()),
        references: second.child_references(),
        ..step_one()
    };

    let parsed = roundtrip(&third);
    assert_eq!(
        parsed.references,
        vec![
            "step1-abc@acme.com".to_owned(),
            "step2-def@acme.com".to_owned()
        ],
        "losing the root breaks threading in Outlook specifically"
    );
}

#[test]
fn a_long_chain_keeps_the_root_and_the_recent_ancestors() {
    let chain: Vec<String> = (0..40).map(|i| format!("step{i}@acme.com")).collect();
    let message = OutboundMessage {
        references: chain,
        ..step_one()
    };
    let parsed = roundtrip(&message);
    assert!(
        parsed.references.len() <= 20,
        "an unbounded References header gets truncated mid-id by some servers, \
         breaking the thread it was meant to preserve: {}",
        parsed.references.len()
    );
    assert_eq!(
        parsed.references.first().map(String::as_str),
        Some("step0@acme.com"),
        "the root is what most clients thread on"
    );
    assert_eq!(
        parsed.references.last().map(String::as_str),
        Some("step39@acme.com"),
        "the immediate ancestor is what the rest use"
    );
}

#[test]
fn one_click_unsubscribe_round_trips_in_the_rfc_8058_shape() {
    let message = OutboundMessage {
        unsubscribe: Some(OneClickUnsubscribe {
            https_url: "https://track.acme.com/u/abc123".into(),
            mailto: Some("mailto:unsub@acme.com?subject=abc123".into()),
        }),
        ..step_one()
    };
    let raw = message.build().expect("build");
    let text = String::from_utf8_lossy(&raw);

    assert!(
        text.contains("List-Unsubscribe: <https://track.acme.com/u/abc123>, <mailto:unsub@acme.com?subject=abc123>"),
        "{text}"
    );
    assert!(
        text.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"),
        "Google and Yahoo's bulk-sender rules require the pair: {text}"
    );

    let parsed = ParsedMessage::parse(&raw, Sanitizer::safe()).expect("parse");
    assert!(
        parsed
            .list_unsubscribe
            .as_deref()
            .is_some_and(|value| value.contains("https://track.acme.com/u/abc123")),
        "{:?}",
        parsed.list_unsubscribe
    );
}

#[test]
fn attachments_round_trip_with_their_bytes_intact() {
    let payload: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    let message = OutboundMessage {
        attachments: vec![Attachment {
            filename: "report.pdf".into(),
            content_type: "application/pdf".into(),
            content: payload.clone(),
            content_id: None,
        }],
        ..step_one()
    };
    let parsed = roundtrip(&message);
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(
        parsed.attachments[0].filename.as_deref(),
        Some("report.pdf")
    );
    assert_eq!(
        parsed.attachments[0].content, payload,
        "base64 transfer encoding must be lossless for binary content"
    );
}

#[test]
fn a_utf8_subject_and_display_name_survive_encoding() {
    let message = OutboundMessage {
        subject: "Café ☕ — a quick question about 東京".into(),
        from: Some(Mailbox::named("Amélie Dubois", "amelie@acme.com")),
        ..step_one()
    };
    let raw = message.build().expect("build");
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.contains("=?utf-8?"),
        "non-ASCII headers must be RFC 2047 encoded, not sent raw: {text}"
    );

    let parsed = ParsedMessage::parse(&raw, Sanitizer::safe()).expect("parse");
    assert_eq!(
        parsed.subject.as_deref(),
        Some("Café ☕ — a quick question about 東京")
    );
    assert_eq!(parsed.from[0].name.as_deref(), Some("Amélie Dubois"));
}

#[test]
fn header_injection_through_every_field_is_refused() {
    let attacks: Vec<(&str, OutboundMessage)> = vec![
        (
            "subject",
            OutboundMessage {
                subject: "Hi\r\nBcc: everyone@acme.com".into(),
                ..step_one()
            },
        ),
        (
            "bare LF in subject",
            OutboundMessage {
                subject: "Hi\nBcc: everyone@acme.com".into(),
                ..step_one()
            },
        ),
        (
            "display name",
            OutboundMessage {
                from: Some(Mailbox::named("Amy\r\nBcc: x@y.z", "amy@acme.com")),
                ..step_one()
            },
        ),
        (
            "recipient address",
            OutboundMessage {
                to: vec![Mailbox::new("lead@example.com>\r\nBcc: x@y.z")],
                ..step_one()
            },
        ),
        (
            "custom header value",
            OutboundMessage {
                headers: vec![("X-Campaign".into(), "abc\r\nBcc: x@y.z".into())],
                ..step_one()
            },
        ),
        (
            "custom header name",
            OutboundMessage {
                headers: vec![("X-Campaign\r\nBcc".into(), "x@y.z".into())],
                ..step_one()
            },
        ),
        (
            "NUL in subject",
            OutboundMessage {
                subject: "Hi\0there".into(),
                ..step_one()
            },
        ),
        (
            "smuggled Bcc header",
            OutboundMessage {
                headers: vec![("Bcc".into(), "everyone@acme.com".into())],
                ..step_one()
            },
        ),
        (
            "smuggled Message-ID header",
            OutboundMessage {
                headers: vec![("Message-ID".into(), "<forged@evil.example>".into())],
                ..step_one()
            },
        ),
    ];

    for (name, message) in attacks {
        assert!(
            message.build().is_err(),
            "`{name}` was allowed through; a merge tag from an uploaded CSV is \
             exactly how this reaches production"
        );
    }
}

#[test]
fn a_signed_message_still_parses_and_keeps_its_signature() {
    let generated = dkim::generate_rsa(2048).expect("generate");
    let key =
        dkim::SigningKey::rsa_pkcs1("acme.com", "tp1", &generated.private_der).expect("load key");

    let raw = step_one().build().expect("build");
    let signed = dkim::sign_with_all(&[key], &raw, &SignerOptions::default()).expect("sign");
    let text = String::from_utf8_lossy(&signed);

    assert!(text.starts_with("DKIM-Signature: "), "{text}");
    assert!(text.contains("d=acme.com"), "{text}");
    assert!(text.contains("s=tp1"), "{text}");

    let parsed = ParsedMessage::parse(&signed, Sanitizer::safe()).expect("parse");
    assert_eq!(
        parsed.message_id.as_deref(),
        Some("step1-abc@acme.com"),
        "prepending the signature must not disturb the rest of the message"
    );
    assert!(
        parsed
            .text_body
            .as_deref()
            .is_some_and(|body| body.contains("Hello there.")),
        "{:?}",
        parsed.text_body
    );
}

#[test]
fn a_dkim_record_is_publishable_as_segmented_txt() {
    let generated = dkim::generate_rsa(2048).expect("generate");
    let record = generated.record("tp1", "acme.com");

    assert_eq!(record.name, "tp1._domainkey.acme.com");
    assert!(
        record.needs_segmentation(),
        "a 2048-bit key never fits 255 octets"
    );
    assert!(
        record.segments.iter().all(|segment| segment.len() <= 255),
        "a DNS provider either rejects or silently truncates a longer string, \
         and the truncation is the most common \"DKIM is set up but not \
         working\" cause"
    );
    assert_eq!(record.segments.concat(), record.value);

    let zone = record.zone_line();
    assert!(
        zone.starts_with("tp1._domainkey.acme.com IN TXT ( \""),
        "{zone}"
    );
    assert!(zone.ends_with("\" )"), "{zone}");
}

#[test]
fn minted_message_ids_are_unique_and_carry_our_domain() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let id = mint_message_id("acme.com");
        assert!(id.ends_with("@acme.com"));
        assert!(!id.contains('<') && !id.contains('>'));
        assert!(seen.insert(id), "a Message-ID collided");
    }
}

#[test]
fn a_message_with_only_html_still_builds_and_parses() {
    let message = OutboundMessage {
        text_body: None,
        html_body: Some("<p>Hello <b>there</b>.</p>".into()),
        ..step_one()
    };
    let parsed = roundtrip(&message);
    assert!(
        parsed
            .text_body
            .as_deref()
            .is_some_and(|text| text.contains("Hello there")),
        "a text projection must exist for search and reply matching: {:?}",
        parsed.text_body
    );
}
