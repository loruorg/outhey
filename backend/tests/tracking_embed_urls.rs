//! The URLs the send path puts into a message, checked against the endpoints
//! that have to answer them.
//!
//! This is the test the whole tracking feature rests on. `tp-app` renders the
//! MIME and mints the tokens; `tp-api` serves `/o/`, `/c/` and `/u/`. The two
//! crates cannot see each other — `tp-api` depends on `tp-app`, never the
//! reverse — so `tp-app` restates the three path prefixes as its own constants
//! and builds the URLs itself. An integration test is the only place in this
//! tree that links both crates, so it is the only place the restatement can be
//! checked. Without it a one-character drift would be a dead link in every
//! message sent from that day on, discovered by a customer.
//!
//! # What is proved here
//!
//! 1. Each prefix in `tp_app::…::send` equals the one `tp-api` mounts.
//! 2. For identical inputs, `tp-app`'s minting produces byte-for-byte the URL
//!    `tp-api`'s own `open_path` / `click_path` / `unsubscribe_path` produce —
//!    so the token verifies, and so does its `kind`, workspace, send and lead.
//! 3. A minted open pixel URL, fetched through the real router, is served.
//! 4. Nothing that identifies a person or a destination travels inside a token.
//!
//! # What is not proved here
//!
//! There is no Postgres in this environment (SPEC.md §6), so nothing that
//! writes or reads a `tracked_link` row runs. The click URL here is minted
//! against a `tracked_link` id that exists only in this test's memory; the
//! redirect's row lookup is exercised nowhere.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. Tests may `expect`
// and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use axum::body::Body;
use chrono::Utc;
use http::{Request, StatusCode};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use tp_api::public::track::{CLICK_PREFIX, OPEN_PREFIX, OPEN_SUFFIX, click_path, open_path};
use tp_api::public::unsubscribe::{UNSUBSCRIBE_PREFIX, unsubscribe_path};
use tp_app::jobs::send_email::send;
use tp_db::crypto::master::Keyring;
use tp_db::crypto::token::{self, Kind};
use tp_domain::clock::TestClock;
use tp_domain::ids::{CampaignId, LeadId, ScheduledSendId, SequenceVariantId, WorkspaceId};
use uuid::Uuid;

/// The host a workspace's tracking domain would be, for URLs that carry one.
const BASE: &str = "https://track.acme.example";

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

/// The router with a keyring, so a genuinely signed token takes the real path.
fn app_with_keyring() -> axum::Router {
    let config = tp_api::test_support::config();
    let pool = tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).expect("a lazy pool");
    let ctx = tp_app::AppCtx::build(
        tp_app::CtxParts::new(pool, config, CancellationToken::new())
            .with_clock(Arc::new(TestClock::frozen()))
            .with_keyring(Arc::new(keyring())),
    );
    tp_api::router(ctx, None)
}

// ── 1. the restated prefixes ────────────────────────────────────────────────

#[test]
fn every_path_prefix_the_send_path_writes_is_the_one_the_router_serves() {
    assert_eq!(
        send::OPEN_PREFIX,
        OPEN_PREFIX,
        "the open pixel's path is baked into every message ever sent; a drift here is a dead \
         link in an archive nobody can edit"
    );
    assert_eq!(send::OPEN_SUFFIX, OPEN_SUFFIX);
    assert_eq!(send::CLICK_PREFIX, CLICK_PREFIX);
    assert_eq!(send::UNSUBSCRIBE_PREFIX, UNSUBSCRIBE_PREFIX);
}

// ── 2. the same URL from both sides of the crate edge ───────────────────────

#[test]
fn the_open_url_the_send_path_mints_is_the_one_the_pixel_endpoint_would() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();

    let mine = send::open_url(&ring, BASE, workspace, ids, now).expect("mints");
    let theirs = open_path(
        Some(&ring),
        workspace,
        ids.send,
        ids.lead,
        Some(ids.campaign),
        now,
    )
    .expect("mints");

    assert_eq!(mine, format!("{BASE}{theirs}"));
}

#[test]
fn the_click_url_the_send_path_mints_is_the_one_the_redirector_would() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();
    let tracked_link = Uuid::now_v7();

    let mine = send::click_url(&ring, BASE, workspace, ids, tracked_link, now).expect("mints");
    let theirs = click_path(
        Some(&ring),
        workspace,
        ids.send,
        ids.lead,
        tracked_link,
        now,
    )
    .expect("mints");

    assert_eq!(mine, format!("{BASE}{theirs}"));
}

#[test]
fn the_unsubscribe_url_the_send_path_mints_is_the_one_the_one_click_endpoint_would() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();

    let mine = send::unsubscribe_url(&ring, BASE, workspace, ids, now).expect("mints");
    let theirs = unsubscribe_path(
        Some(&ring),
        workspace,
        ids.lead,
        Some(ids.campaign),
        Some(ids.send),
        now,
    )
    .expect("mints");

    assert_eq!(
        mine,
        format!("{BASE}{theirs}"),
        "an unsubscribe URI the endpoint cannot verify does not merely 404: the hosted page \
         tells the recipient they are opted out while leaving them subscribed"
    );
}

// ── 3. the claim inside each token says what it should ──────────────────────

#[test]
fn each_minted_token_verifies_as_its_own_kind_and_carries_the_right_ids() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let ids = ids();
    let tracked_link = Uuid::now_v7();

    let open = send::open_url(&ring, BASE, workspace, ids, now).expect("mints");
    let raw = open
        .strip_prefix(&format!("{BASE}{}", send::OPEN_PREFIX))
        .and_then(|rest| rest.strip_suffix(send::OPEN_SUFFIX))
        .expect("the shape is prefix + token + suffix");
    let verified = token::verify(Some(&ring), Kind::Open, raw, now).expect("verifies");
    assert_eq!(verified.claim.workspace, workspace);
    assert_eq!(verified.claim.send, ids.send.as_uuid());
    assert_eq!(verified.claim.lead, ids.lead.as_uuid());
    assert_eq!(verified.claim.target, ids.campaign.as_uuid());
    assert!(!verified.expired);

    let click = send::click_url(&ring, BASE, workspace, ids, tracked_link, now).expect("mints");
    let raw = click
        .strip_prefix(&format!("{BASE}{}", send::CLICK_PREFIX))
        .expect("the shape is prefix + token");
    let verified = token::verify(Some(&ring), Kind::Click, raw, now).expect("verifies");
    assert_eq!(
        verified.claim.target, tracked_link,
        "a click token's target is the tracked_link row, which is where the destination lives"
    );

    let unsub = send::unsubscribe_url(&ring, BASE, workspace, ids, now).expect("mints");
    let raw = unsub
        .strip_prefix(&format!("{BASE}{}", send::UNSUBSCRIBE_PREFIX))
        .expect("the shape is prefix + token");
    let verified = token::verify(Some(&ring), Kind::Unsubscribe, raw, now).expect("verifies");
    assert_eq!(verified.claim.lead, ids.lead.as_uuid());
}

#[test]
fn a_minted_click_token_is_not_replayable_as_an_open_or_an_unsubscribe() {
    let ring = keyring();
    let now = Utc::now();
    let click = send::click_url(&ring, BASE, WorkspaceId::new(), ids(), Uuid::now_v7(), now)
        .expect("mints");
    let raw = click
        .strip_prefix(&format!("{BASE}{}", send::CLICK_PREFIX))
        .expect("the shape is prefix + token");

    assert!(token::verify(Some(&ring), Kind::Open, raw, now).is_err());
    assert!(token::verify(Some(&ring), Kind::Unsubscribe, raw, now).is_err());
    assert!(token::verify(Some(&ring), Kind::Click, raw, now).is_ok());
}

// ── 4. the pixel URL is one the running router answers ──────────────────────

#[tokio::test]
async fn a_pixel_url_minted_by_the_send_path_is_served_by_the_router() {
    let ring = keyring();
    let now = Utc::now();
    let url = send::open_url(&ring, BASE, WorkspaceId::new(), ids(), now).expect("mints");
    let path = url.strip_prefix(BASE).expect("the base is a prefix");

    let response = app_with_keyring()
        .oneshot(
            Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("a request"),
        )
        .await
        .expect("the router answers");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("image/gif")
    );
}

// ── 5. nothing identifying travels inside a token ───────────────────────────

#[test]
fn no_url_and_no_address_is_carried_inside_a_minted_token() {
    let ring = keyring();
    let unsub =
        send::unsubscribe_url(&ring, BASE, WorkspaceId::new(), ids(), Utc::now()).expect("mints");
    let raw = unsub
        .strip_prefix(&format!("{BASE}{}", send::UNSUBSCRIBE_PREFIX))
        .expect("the shape is prefix + token");
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        raw.as_bytes(),
    )
    .expect("the token is base64url");
    let body = String::from_utf8_lossy(&decoded);

    assert!(
        !body.contains("http") && !body.contains('@'),
        "a destination or an address inside the token would make the redirector an open \
         redirect and the opt-out link a leak: {body}"
    );
}

// ── 6. the base is the caller's, not this module's ──────────────────────────

#[test]
fn the_tracking_host_is_whatever_the_caller_resolved_and_never_a_default() {
    let ring = keyring();
    let now = Utc::now();
    let ids = ids();
    let workspace = WorkspaceId::new();

    let on_tracking_domain = send::open_url(&ring, BASE, workspace, ids, now).expect("mints");
    let on_instance =
        send::open_url(&ring, "https://mail.self.example", workspace, ids, now).expect("mints");

    assert!(on_tracking_domain.starts_with(BASE));
    assert!(on_instance.starts_with("https://mail.self.example"));
    assert_ne!(
        on_tracking_domain, on_instance,
        "there is no shared host baked in here: the origin is resolved from the workspace's \
         own tracking-domain configuration and passed in"
    );
}
