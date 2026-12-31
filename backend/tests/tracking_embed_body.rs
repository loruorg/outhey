//! What a tracked message actually looks like on the wire.
//!
//! `tests/tracking_embed_urls.rs` proves the URLs are the ones the endpoints
//! answer. This file takes the same three URLs through the transformations
//! `tp_app::…::send::embed_tracking` applies — `tp_mail::mime::tracking` for
//! the bodies, `OutboundMessage` for the headers — and reads the resulting RFC
//! 5322 bytes back.
//!
//! The point is the bytes. A `List-Unsubscribe` header that is present in a
//! struct and absent from the message is exactly the failure this whole feature
//! was: everything built, nothing emitted.
//!
//! # What is not proved here
//!
//! No database (SPEC.md §6), so `SendExecutor::embed_tracking` itself — which
//! reads the campaign policy, the workspace preference, the tracking domain and
//! the `tracked_link` slots — is not called. This file drives the same pure
//! functions it drives, in the same order, with the decisions made by hand. It
//! shows the transformation is correct, not that the gating around it ran.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use chrono::Utc;
use tp_app::jobs::send_email::send;
use tp_db::crypto::master::Keyring;
use tp_domain::ids::{CampaignId, LeadId, ScheduledSendId, SequenceVariantId, WorkspaceId};
use tp_mail::mime::{
    Mailbox, OneClickUnsubscribe, OutboundMessage, embed_pixel, find_links, mint_message_id,
    rewrite_links,
};
use uuid::Uuid;

const BASE: &str = "https://track.acme.example";

const HTML: &str = "<html><body><p>Hi Dana — our \
                    <a href=\"https://acme.example/pricing\">pricing</a> page has the numbers, \
                    and <a href=\"https://acme.example/demo\">book a demo</a> if it helps.</p>\
                    </body></html>";

const TEXT: &str = "Hi Dana — our pricing page has the numbers: \
                    https://acme.example/pricing\nBook a demo: https://acme.example/demo\n";

fn keyring() -> Keyring {
    Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("a well-formed test keyring")
}

fn ids() -> send::TrackingIds {
    send::TrackingIds {
        campaign: CampaignId::new(),
        send: ScheduledSendId::new(),
        lead: LeadId::new(),
        variant: SequenceVariantId::new(),
    }
}

/// A message with a subject, both body alternatives and nothing else.
fn message(text: Option<String>, html: Option<String>) -> OutboundMessage {
    OutboundMessage {
        message_id: mint_message_id("acme.example"),
        from: Some(Mailbox::named("Amy Reyes", "amy@acme.example")),
        to: vec![Mailbox::new("dana@example.com")],
        subject: "Quick question about Northwind".into(),
        text_body: text,
        html_body: html,
        // Fixed, so the bytes are reproducible.
        date: Some(1_800_000_000),
        ..OutboundMessage::default()
    }
}

/// The built message as text, with quoted-printable soft line breaks removed.
///
/// A tracking URL is ~200 characters of base64url and the encoder will fold it;
/// asserting on the folded form would be asserting on the encoder's line
/// budget rather than on the URL.
fn wire(message: &OutboundMessage) -> String {
    let raw = message.build().expect("the message must build");
    String::from_utf8_lossy(&raw)
        .replace("=\r\n", "")
        .replace("=\n", "")
}

/// The token out of a minted URL, which is the part that must survive encoding.
fn token_of(url: &str, prefix: &str, suffix: &str) -> String {
    url.strip_prefix(&format!("{BASE}{prefix}"))
        .and_then(|rest| rest.strip_suffix(suffix))
        .expect("the URL has the shape this module minted")
        .to_owned()
}

// ── the RFC 8058 pair ───────────────────────────────────────────────────────

#[test]
fn a_message_with_the_header_on_carries_both_rfc_8058_headers() {
    let ring = keyring();
    let url =
        send::unsubscribe_url(&ring, BASE, WorkspaceId::new(), ids(), Utc::now()).expect("mints");

    let mut outbound = message(Some(TEXT.to_owned()), Some(HTML.to_owned()));
    outbound.unsubscribe = Some(OneClickUnsubscribe {
        https_url: url.clone(),
        mailto: None,
    });
    let wire = wire(&outbound);

    assert!(
        wire.contains(&format!("List-Unsubscribe: <{url}>")),
        "Gmail and Yahoo's bulk-sender rules want the https URI, not a mailto"
    );
    assert!(
        wire.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"),
        "the URI without the Post header is not one-click and does not satisfy RFC 8058"
    );
    assert!(
        !wire.contains("mailto:"),
        "this build has no inbound address that processes an unsubscribe mail; advertising one \
         would point the recipient at a channel nothing reads"
    );
}

#[test]
fn a_message_with_the_header_off_carries_neither() {
    let outbound = message(Some(TEXT.to_owned()), Some(HTML.to_owned()));
    let wire = wire(&outbound);
    assert!(!wire.contains("List-Unsubscribe"));
}

// ── rewritten links ─────────────────────────────────────────────────────────

#[test]
fn every_link_in_both_parts_is_rewritten_to_the_redirector() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();

    let links = find_links(Some(HTML), Some(TEXT));
    assert_eq!(
        links.len(),
        2,
        "two distinct destinations, four occurrences"
    );
    assert!(
        links.iter().all(|link| link.in_html && link.in_text),
        "both parts carry both links, so both parts must be rewritten or the click rate is \
         biased towards HTML clients"
    );

    let pairs: Vec<(String, String)> = links
        .iter()
        .map(|link| {
            let url =
                send::click_url(&ring, BASE, workspace, ids, Uuid::now_v7(), now).expect("mints");
            (link.url.clone(), url)
        })
        .collect();

    let rewritten = rewrite_links(Some(HTML), Some(TEXT), &pairs);
    assert_eq!(rewritten.replaced, 2);

    let outbound = message(rewritten.text.clone(), rewritten.html.clone());
    let wire = wire(&outbound);

    assert!(
        !wire.contains("acme.example/pricing") && !wire.contains("acme.example/demo"),
        "an original destination left in either part is an untracked click"
    );
    for (_, replacement) in &pairs {
        let token = token_of(replacement, send::CLICK_PREFIX, "");
        assert!(
            wire.contains(&token),
            "the click token must survive transfer encoding: {token}"
        );
    }
}

#[test]
fn a_link_with_no_registered_row_is_sent_exactly_as_the_author_wrote_it() {
    // The `tracked_link` slot could not be claimed, so no pair was produced.
    // The message still goes out — with the author's own link in it.
    let rewritten = rewrite_links(Some(HTML), Some(TEXT), &[]);
    let outbound = message(rewritten.text, rewritten.html);
    let wire = wire(&outbound);

    assert!(wire.contains("acme.example/pricing"));
    assert!(!wire.contains("/c/"));
}

// ── the open pixel ──────────────────────────────────────────────────────────

#[test]
fn the_pixel_is_absent_unless_it_was_asked_for() {
    let outbound = message(Some(TEXT.to_owned()), Some(HTML.to_owned()));
    let wire = wire(&outbound);
    assert!(
        !wire.contains("/o/"),
        "open tracking is off by default and a message that did not ask for a pixel must not \
         carry one"
    );
}

#[test]
fn an_asked_for_pixel_is_the_last_thing_in_the_html_part() {
    let ring = keyring();
    let url = send::open_url(&ring, BASE, WorkspaceId::new(), ids(), Utc::now()).expect("mints");
    let html = embed_pixel(HTML, &url);

    assert!(
        html.ends_with("</body></html>"),
        "the pixel goes inside the body, before the closing tag: {html}"
    );
    let outbound = message(Some(TEXT.to_owned()), Some(html));
    let wire = wire(&outbound);

    let token = token_of(&url, send::OPEN_PREFIX, send::OPEN_SUFFIX);
    assert!(
        wire.contains(&token),
        "the open token must survive transfer encoding: {token}"
    );
}

#[test]
fn a_text_only_message_gains_no_pixel_and_stays_text_only() {
    // There is nowhere to put an image in a text/plain part, and inventing an
    // HTML alternative to hold one would change what the operator wrote.
    let outbound = message(Some(TEXT.to_owned()), None);
    let wire = wire(&outbound);
    assert!(!wire.contains("/o/"));
    assert!(!wire.contains("text/html"));
}

// ── all three at once ───────────────────────────────────────────────────────

#[test]
fn a_fully_tracked_message_carries_the_header_the_links_and_the_pixel() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();

    // The order `embed_tracking` uses: header, then links, then pixel — so the
    // pixel's own URL is never a rewriting candidate.
    let unsubscribe = send::unsubscribe_url(&ring, BASE, workspace, ids, now).expect("mints");

    let links = find_links(Some(HTML), Some(TEXT));
    let pairs: Vec<(String, String)> = links
        .iter()
        .map(|link| {
            (
                link.url.clone(),
                send::click_url(&ring, BASE, workspace, ids, Uuid::now_v7(), now).expect("mints"),
            )
        })
        .collect();
    let rewritten = rewrite_links(Some(HTML), Some(TEXT), &pairs);

    let pixel = send::open_url(&ring, BASE, workspace, ids, now).expect("mints");
    let html = rewritten
        .html
        .as_deref()
        .map(|body| embed_pixel(body, &pixel))
        .expect("an html part went in");

    let mut outbound = message(rewritten.text.clone(), Some(html));
    outbound.unsubscribe = Some(OneClickUnsubscribe {
        https_url: unsubscribe.clone(),
        mailto: None,
    });
    let wire = wire(&outbound);

    assert!(wire.contains(&format!("List-Unsubscribe: <{unsubscribe}>")));
    assert!(wire.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
    assert!(wire.contains(&token_of(&pixel, send::OPEN_PREFIX, send::OPEN_SUFFIX)));
    for (_, replacement) in &pairs {
        assert!(wire.contains(&token_of(replacement, send::CLICK_PREFIX, "")));
    }
    assert!(!wire.contains("acme.example/pricing"));

    // And the message is still a message: the copy the operator wrote is intact.
    assert!(wire.contains("Quick question about Northwind"));
}

#[test]
fn the_pixel_url_is_never_itself_rewritten_as_a_link() {
    let ring = keyring();
    let now = Utc::now();
    let ids = ids();
    let workspace = WorkspaceId::new();

    let pixel = send::open_url(&ring, BASE, workspace, ids, now).expect("mints");
    let html = embed_pixel(HTML, &pixel);

    // Whatever a later pass finds in this body, the pixel is not among it: it
    // is an `img src`, and only `a href` targets are candidates.
    let links = find_links(Some(&html), None);
    assert!(
        links.iter().all(|link| !link.url.contains("/o/")),
        "rewriting the pixel would turn an open into a click and break the image"
    );
}
