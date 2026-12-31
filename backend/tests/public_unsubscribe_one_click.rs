//! RFC 8058 one-click unsubscribe, driven through the real router.
//!
//! `List-Unsubscribe` with an `https:` URI plus `List-Unsubscribe-Post:
//! List-Unsubscribe=One-Click` is on every message this product sends, DKIM
//! signs both headers, and Gmail's and Yahoo's bulk-sender rules measure the
//! sender on whether the endpoint works. So the properties asserted here are
//! not polish:
//!
//! 1. the `POST` route **exists**, so no signed header points at a 404;
//! 2. it works with **no session, no cookie and no CSRF token**;
//! 3. it is **idempotent** — a mail client may fire it more than once;
//! 4. `GET` **asks** rather than acts, because every scanner GETs every URL;
//! 5. a forged, an expired and an unknown token are **indistinguishable**; and
//! 6. an unsubscribe token is not replayable as a click, open or file token.
//!
//! # What cannot be checked here
//!
//! This environment has no Postgres (SPEC.md §6). Everything below runs against
//! a lazy pool pointing at a closed port, so the *writes* an opt-out performs —
//! the suppression entry, the `unsubscribe` evidence row, the `campaign_lead`
//! transition — are **not** exercised. Where a test reaches that boundary it
//! says so loudly on stderr rather than passing quietly and implying coverage
//! it does not have.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use axum::body::Body;
use chrono::{Duration, Utc};
use http::{Request, StatusCode, header};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use tp_api::public::track::token::{self, Claim, Kind};
use tp_api::public::unsubscribe::{UNSUBSCRIBE_PREFIX, unsubscribe_path};
use tp_db::crypto::master::Keyring;
use tp_domain::clock::TestClock;
use tp_domain::ids::{CampaignId, LeadId, ScheduledSendId, WorkspaceId};
use uuid::Uuid;

/// The body RFC 8058 §3.1 specifies.
const ONE_CLICK: &str = "List-Unsubscribe=One-Click";

/// The media type it comes with.
const FORM: &str = "application/x-www-form-urlencoded";

fn keyring() -> Keyring {
    Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("a well-formed test keyring")
}

/// The router as the binary builds it, with **no** keyring: nothing verifies,
/// so no database is ever reached.
fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

/// The router with a keyring, so a genuinely signed token takes the real path.
///
/// The pool still points at a closed port with a 50 ms acquire timeout, so the
/// write fails and is swallowed — which is itself one of the properties under
/// test: a database outage must not turn a compliance endpoint into an error
/// page.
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

async fn send(
    app: axum::Router,
    request: Request<Body>,
) -> (StatusCode, Vec<(String, String)>, String) {
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .filter(|(name, _)| name != "x-request-id")
        .collect();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads");
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn post(token: &str, content_type: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("{UNSUBSCRIBE_PREFIX}{token}"));
    if let Some(value) = content_type {
        builder = builder.header(header::CONTENT_TYPE, value);
    }
    builder
        .body(Body::from(body.to_owned()))
        .expect("a well-formed request")
}

fn get(token: &str) -> Request<Body> {
    Request::builder()
        .uri(format!("{UNSUBSCRIBE_PREFIX}{token}"))
        .body(Body::empty())
        .expect("a well-formed request")
}

/// A token this instance really minted.
fn signed(expires_at: chrono::DateTime<Utc>) -> String {
    let claim = Claim {
        kind: Kind::Unsubscribe,
        workspace: WorkspaceId::new(),
        send: ScheduledSendId::new().as_uuid(),
        lead: LeadId::new().as_uuid(),
        target: CampaignId::new().as_uuid(),
        expires_at,
    };
    token::mint(Some(&keyring()), &claim).expect("mints")
}

// ── 1. The route exists ─────────────────────────────────────────────────────

#[tokio::test]
async fn the_one_click_endpoint_is_mounted() {
    let (status, _, _) = send(app(), post("AAAA", Some(FORM), ONE_CLICK)).await;
    assert_ne!(
        status,
        StatusCode::NOT_FOUND,
        "every List-Unsubscribe https URI this product signs points at POST /u/{{token}}; a 404 \
         here means every one of them is a broken promise a bulk-sender programme measures"
    );
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_hosted_page_is_mounted() {
    let (status, _, _) = send(app(), get("AAAA")).await;
    assert_eq!(status, StatusCode::OK);
}

// ── 2. No session, no cookie, no CSRF ───────────────────────────────────────

#[tokio::test]
async fn the_post_needs_no_credential_and_sets_no_cookie() {
    let (status, headers, _) = send(app(), post("AAAA", Some(FORM), ONE_CLICK)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !headers.iter().any(|(name, _)| name == "set-cookie"),
        "a recipient's mail client must leave with no state: {headers:?}"
    );
    assert!(
        !headers
            .iter()
            .any(|(name, _)| name == "www-authenticate" || name == "x-csrf-token"),
        "RFC 8058 gives the client nothing to authenticate with: {headers:?}"
    );
}

#[tokio::test]
async fn a_post_with_no_body_and_no_media_type_is_still_accepted() {
    // Our own hosted form submits an empty body. Requiring the RFC's exact body
    // would break the human-facing half of the same endpoint.
    let (status, _, body) = send(app(), post("AAAA", None, "")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Unsubscribed"));
}

// ── 3. Idempotent ───────────────────────────────────────────────────────────

#[tokio::test]
async fn firing_one_click_twice_answers_identically() {
    let token = signed(Utc::now() + Duration::days(30));
    let first = send(app_with_keyring(), post(&token, Some(FORM), ONE_CLICK)).await;
    let second = send(app_with_keyring(), post(&token, Some(FORM), ONE_CLICK)).await;
    assert_eq!(
        first, second,
        "a mail client may fire one-click more than once"
    );
    assert_eq!(first.0, StatusCode::OK);

    // NOT COVERED HERE: the *durable* half of idempotence — one suppression
    // entry and one `unsubscribe` row after two POSTs, enforced by
    // `unsubscribe_dedupe_uidx` and the suppression partial unique indexes.
    // Only the HTTP response is asserted above. Written as a comment rather
    // than the `eprintln!` it used to be — libtest captures the output of
    // *passing* tests, so the notice was invisible without `--nocapture`, and
    // it announced "no database in this environment" unconditionally, including
    // on the `--include-ignored` run that does have one.
}

// ── 4. GET asks, it does not act ────────────────────────────────────────────

#[tokio::test]
async fn get_renders_a_form_and_never_claims_to_have_unsubscribed() {
    let (status, _, body) = send(app(), get("AAAA")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("<form method=\"post\""),
        "a link-preview bot GETs every URL in every message; a GET that opted people out would \
         manufacture one phantom unsubscribe per security appliance: {body}"
    );
    assert!(
        !body.contains("<h1>Unsubscribed</h1>"),
        "the confirmation page must not assert an opt-out that has not happened: {body}"
    );
}

#[tokio::test]
async fn the_get_page_names_no_recipient_campaign_or_sender() {
    let token = signed(Utc::now() + Duration::days(30));
    let (_, _, body) = send(app_with_keyring(), get(&token)).await;
    assert!(!body.contains('@'), "no address may reach the page: {body}");
    assert!(
        !body.to_ascii_lowercase().contains("campaign"),
        "a bot that fetches this URL must learn nothing about the mailing: {body}"
    );
}

#[tokio::test]
async fn the_page_loads_nothing_from_the_network() {
    let (_, _, body) = send(app(), get("AAAA")).await;
    for probe in ["<script", "src=", "href=", "//"] {
        assert!(
            !body.contains(probe),
            "the hosted page must be self-contained: it is rendered in a recipient's browser \
             and must not phone home; found {probe} in {body}"
        );
    }
}

// ── 5. Every refusal renders identically ────────────────────────────────────

#[tokio::test]
async fn forged_unknown_and_malformed_tokens_are_indistinguishable() {
    let app = app_with_keyring;

    let mut forged = signed(Utc::now() + Duration::days(30)).into_bytes();
    let last = forged.last_mut().expect("a non-empty token");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("ascii");

    // Every case is one path segment, because that is what the route matches.
    // A multi-segment path is a routing outcome and is covered separately.
    let cases = [
        forged.as_str(),
        "AAAA",
        "not-a-token",
        "%00",
        "0000000000000000000000000000000000000000",
    ];

    let mut answers = Vec::new();
    for case in cases {
        answers.push(send(app(), post(case, Some(FORM), ONE_CLICK)).await);
    }
    let first = answers.first().expect("at least one case").clone();
    for answer in &answers {
        assert_eq!(
            *answer, first,
            "a forged, an unknown and a malformed token must be one response, or this endpoint \
             tells an attacker which tokens are real"
        );
    }
}

#[tokio::test]
async fn a_traversal_attempt_is_a_plain_routing_miss_and_reveals_nothing() {
    // `/u/{token}` matches exactly one segment, so a path with slashes in it
    // never reaches the handler. It is a 404 from the router's fallback — the
    // same 404 any unrouted path gets — and no filesystem path is ever built
    // from the token, here or anywhere downstream.
    let (status, _, body) = send(app(), post("../../etc/passwd", Some(FORM), ONE_CLICK)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("\"code\":\"not_found\""), "{body}");
}

#[tokio::test]
async fn an_expired_token_is_answered_exactly_like_a_current_one() {
    let current = signed(Utc::now() + Duration::days(30));
    let expired = signed(Utc::now() - Duration::days(1));
    let a = send(app_with_keyring(), post(&current, Some(FORM), ONE_CLICK)).await;
    let b = send(app_with_keyring(), post(&expired, Some(FORM), ONE_CLICK)).await;
    assert_eq!(a, b);

    // NOT COVERED HERE: that a late opt-out is still HONOURED and flagged
    // `token_expired`/`late` on the `unsubscribe` row — the behaviour
    // 0122_engagement.sql asks for. That is asserted only at the token layer
    // below, not against a stored row.
}

#[tokio::test]
async fn a_database_outage_does_not_become_an_error_page() {
    // The pool points at a closed port. A valid token therefore takes the full
    // path and every write fails.
    let token = signed(Utc::now() + Duration::days(30));
    let (status, _, body) = send(app_with_keyring(), post(&token, Some(FORM), ONE_CLICK)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a 5xx here trains mail clients and bulk-sender programmes to call the endpoint broken"
    );
    assert!(body.contains("Unsubscribed"));
}

#[tokio::test]
async fn an_oversized_body_changes_nothing_about_the_answer() {
    let small = send(app(), post("AAAA", Some(FORM), ONE_CLICK)).await;
    let large = send(app(), post("AAAA", Some(FORM), &"x".repeat(64 * 1024))).await;
    assert_eq!(small, large);
}

// ── 6. One label per token kind ─────────────────────────────────────────────

#[tokio::test]
async fn an_unsubscribe_token_is_not_a_click_or_open_token() {
    let now = Utc::now();
    let unsubscribe = signed(now + Duration::days(30));

    let ring = keyring();
    assert!(token::verify(Some(&ring), Kind::Unsubscribe, &unsubscribe, now).is_ok());
    assert!(
        token::verify(Some(&ring), Kind::Click, &unsubscribe, now).is_err(),
        "one HKDF label per kind, or an opt-out link doubles as a tracked link"
    );
    assert!(token::verify(Some(&ring), Kind::Open, &unsubscribe, now).is_err());

    // And the routers agree: the click endpoint refuses it.
    let (status, _, _) = send(
        app_with_keyring(),
        Request::builder()
            .uri(format!("/c/{unsubscribe}"))
            .body(Body::empty())
            .expect("a well-formed request"),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn a_token_is_bound_to_one_workspace_recipient_and_campaign() {
    let now = Utc::now();
    let ring = keyring();
    let mine = Claim {
        kind: Kind::Unsubscribe,
        workspace: WorkspaceId::new(),
        send: ScheduledSendId::new().as_uuid(),
        lead: LeadId::new().as_uuid(),
        target: CampaignId::new().as_uuid(),
        expires_at: now + Duration::days(30),
    };
    let minted = token::mint(Some(&ring), &mine).expect("mints");
    let verified = token::verify(Some(&ring), Kind::Unsubscribe, &minted, now).expect("verifies");

    assert_eq!(verified.claim.workspace, mine.workspace);
    assert_eq!(verified.claim.lead, mine.lead);
    assert_eq!(verified.claim.target, mine.target);
    assert!(!verified.expired);

    // Every field is inside the MAC, so none of them can be swapped.
    let theirs = Claim {
        lead: LeadId::new().as_uuid(),
        ..mine
    };
    let other = token::mint(Some(&ring), &theirs).expect("mints");
    assert_ne!(minted, other);
}

#[tokio::test]
async fn a_token_carries_no_address_and_no_url() {
    let ring = keyring();
    let path = unsubscribe_path(
        Some(&ring),
        WorkspaceId::new(),
        LeadId::new(),
        Some(CampaignId::new()),
        Some(ScheduledSendId::new()),
        Utc::now(),
    )
    .expect("mints");
    assert!(path.starts_with(UNSUBSCRIBE_PREFIX));

    let token = path
        .strip_prefix(UNSUBSCRIBE_PREFIX)
        .expect("the prefix is there");
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        token.as_bytes(),
    )
    .expect("the token is base64url");
    let body = String::from_utf8_lossy(&decoded);
    assert!(
        !body.contains('@') && !body.contains("http"),
        "an address in a URL leaks through referrers, proxies and screenshots, and an encoded \
         URL makes the endpoint an open redirect: {body}"
    );
}

#[tokio::test]
async fn an_instance_that_cannot_sign_emits_no_header_at_all() {
    assert_eq!(
        unsubscribe_path(
            None,
            WorkspaceId::new(),
            LeadId::new(),
            None,
            None,
            Utc::now()
        ),
        None,
        "an unsigned https URI in List-Unsubscribe is exactly the 404 this endpoint exists to \
         prevent"
    );
}

#[tokio::test]
async fn a_late_token_still_verifies_so_the_opt_out_can_be_honoured() {
    let ring = keyring();
    let now = Utc::now();
    let claim = Claim {
        kind: Kind::Unsubscribe,
        workspace: WorkspaceId::new(),
        send: Uuid::nil(),
        lead: LeadId::new().as_uuid(),
        target: Uuid::nil(),
        expires_at: now - Duration::days(1),
    };
    let minted = token::mint(Some(&ring), &claim).expect("mints");
    let verified = token::verify(Some(&ring), Kind::Unsubscribe, &minted, now)
        .expect("a late token still verifies");
    assert!(
        verified.expired,
        "refusing a late opt-out under-honours the recipient; the flag is what lets the row say \
         it arrived late while still stopping the mail"
    );
}
