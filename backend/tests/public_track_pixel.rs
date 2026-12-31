//! Open and click tracking, driven through the real router.
//!
//! Both endpoints are unauthenticated, internet-facing and reached by every
//! scanner that inspects a message we sent. The properties asserted here:
//!
//! 1. **open tracking is off by default and stays off** — the pixel is served
//!    and nothing is recorded unless a campaign and its workspace both opted in;
//! 2. the pixel is **the same 43 bytes for every token**, so it is no oracle;
//! 3. the redirect is **302, never 301**, and never a cached one;
//! 4. the destination is **stored server-side** — no URL in a token, none in
//!    the query string — and only `http`/`https` are ever redirected to; and
//! 5. a click token is not replayable as an open or unsubscribe token.
//!
//! # What cannot be checked here
//!
//! There is no Postgres in this environment (SPEC.md §6). The pool points at a
//! closed port, so `message_event`, the `campaign_lead` first-event stamps and
//! the `tracked_link` lookup are **not** exercised. Every test that reaches
//! that boundary says so on stderr instead of implying coverage it lacks.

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
use tp_api::public::track::{CLICK_PREFIX, OPEN_PREFIX, OPEN_SUFFIX, click_path, open_path};
use tp_db::crypto::master::Keyring;
use tp_domain::clock::TestClock;
use tp_domain::ids::{CampaignId, LeadId, ScheduledSendId, WorkspaceId};
use uuid::Uuid;

fn keyring() -> Keyring {
    Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("a well-formed test keyring")
}

/// The router with no keyring: nothing verifies, no database is reached.
fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct Answer {
    status: StatusCode,
    content_type: Option<String>,
    cache_control: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
}

async fn fetch(app: axum::Router, request: Request<Body>) -> Answer {
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let text = |name: header::HeaderName| {
        response
            .headers()
            .get(&name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = text(header::CONTENT_TYPE);
    let cache_control = text(header::CACHE_CONTROL);
    let location = text(header::LOCATION);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads")
        .to_vec();
    Answer {
        status,
        content_type,
        cache_control,
        location,
        body,
    }
}

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("a well-formed request")
}

fn head(path: &str) -> Request<Body> {
    Request::builder()
        .method("HEAD")
        .uri(path)
        .body(Body::empty())
        .expect("a well-formed request")
}

/// A token this instance really minted.
fn signed(kind: Kind, expires_at: chrono::DateTime<Utc>) -> String {
    let claim = Claim {
        kind,
        workspace: WorkspaceId::new(),
        send: ScheduledSendId::new().as_uuid(),
        lead: LeadId::new().as_uuid(),
        target: Uuid::now_v7(),
        expires_at,
    };
    token::mint(Some(&keyring()), &claim).expect("mints")
}

// ── The pixel ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_pixel_route_is_mounted_and_serves_a_gif() {
    let answer = fetch(app(), get(&format!("{OPEN_PREFIX}AAAA{OPEN_SUFFIX}"))).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.content_type.as_deref(), Some("image/gif"));
    assert_eq!(answer.body.len(), 43, "a 1x1 transparent GIF89a");
    assert_eq!(answer.body.first(), Some(&0x47), "the GIF signature");
    assert_eq!(answer.body.last(), Some(&0x3B), "the GIF trailer");
}

#[tokio::test]
async fn every_token_gets_byte_for_byte_the_same_image() {
    let good = signed(Kind::Open, Utc::now() + Duration::days(30));
    let expired = signed(Kind::Open, Utc::now() - Duration::days(1));

    let mut forged = good.clone().into_bytes();
    let last = forged.last_mut().expect("a non-empty token");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("ascii");

    let mut answers = Vec::new();
    for token in [
        good.as_str(),
        expired.as_str(),
        forged.as_str(),
        "AAAA",
        "%zz",
    ] {
        answers.push(
            fetch(
                app_with_keyring(),
                get(&format!("{OPEN_PREFIX}{token}{OPEN_SUFFIX}")),
            )
            .await,
        );
    }
    let first = answers.first().expect("a case").clone();
    for answer in &answers {
        assert_eq!(
            *answer, first,
            "a valid, an expired and a forged token must produce one indistinguishable response"
        );
    }
}

#[tokio::test]
async fn the_pixel_is_served_with_and_without_the_gif_suffix() {
    let with = fetch(app(), get(&format!("{OPEN_PREFIX}AAAA{OPEN_SUFFIX}"))).await;
    let without = fetch(app(), get(&format!("{OPEN_PREFIX}AAAA"))).await;
    assert_eq!(
        with, without,
        "a client that trims the extension must not get a 404 that a client which keeps it does \
         not"
    );
}

#[tokio::test]
async fn the_pixel_is_never_cached() {
    let answer = fetch(app(), get(&format!("{OPEN_PREFIX}AAAA{OPEN_SUFFIX}"))).await;
    let cache = answer.cache_control.unwrap_or_default();
    assert!(cache.contains("no-store"), "{cache}");
    assert!(
        cache.contains("no-cache"),
        "a corporate proxy that caches the pixel swallows every open after the first: {cache}"
    );
}

#[tokio::test]
async fn a_head_request_is_answered_like_a_get() {
    let answer = fetch(app(), head(&format!("{OPEN_PREFIX}AAAA{OPEN_SUFFIX}"))).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.content_type.as_deref(), Some("image/gif"));
}

#[tokio::test]
async fn open_tracking_writes_nothing_by_default() {
    // Both defaults are off: `campaign_policy.open_tracking` is `false` and
    // `workspace_preference.disable_open_tracking_globally` is `true`. With no
    // database reachable, "the pixel is still served" is the half that can be
    // proven here.
    let token = signed(Kind::Open, Utc::now() + Duration::days(30));
    let answer = fetch(
        app_with_keyring(),
        get(&format!("{OPEN_PREFIX}{token}{OPEN_SUFFIX}")),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body.len(), 43);

    // NOT COVERED HERE: that a pixel fetch for a campaign which has NOT opted in
    // writes no `message_event` row. That is enforced in
    // `public::track::record_open` and needs a database; only the response is
    // asserted above. Written as a comment rather than the `eprintln!` it used
    // to be — libtest captures the output of *passing* tests, so the notice was
    // invisible without `--nocapture`, and it announced "no database in this
    // environment" unconditionally, including on the `--include-ignored` run
    // that does have one.
}

#[tokio::test]
async fn a_database_outage_still_returns_the_pixel() {
    let token = signed(Kind::Open, Utc::now() + Duration::days(30));
    let answer = fetch(
        app_with_keyring(),
        get(&format!("{OPEN_PREFIX}{token}{OPEN_SUFFIX}")),
    )
    .await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "a broken image in a recipient's inbox is a visible product defect caused by our outage"
    );
}

// ── The click redirect ──────────────────────────────────────────────────────

#[tokio::test]
async fn the_click_route_is_mounted() {
    let answer = fetch(app(), get(&format!("{CLICK_PREFIX}AAAA"))).await;
    assert_ne!(
        answer.status,
        StatusCode::NOT_FOUND,
        "a tracked link in a delivered message must not 404"
    );
}

#[tokio::test]
async fn a_forged_and_an_unknown_click_token_are_indistinguishable() {
    let good = signed(Kind::Click, Utc::now() + Duration::days(30));
    let mut forged = good.into_bytes();
    let last = forged.last_mut().expect("a non-empty token");
    *last = if *last == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).expect("ascii");

    let mut answers = Vec::new();
    for token in [forged.as_str(), "AAAA", "not-a-token", "..%2f..%2fetc"] {
        answers.push(fetch(app_with_keyring(), get(&format!("{CLICK_PREFIX}{token}"))).await);
    }
    let first = answers.first().expect("a case").clone();
    for answer in &answers {
        assert_eq!(*answer, first);
    }
    assert_eq!(first.status, StatusCode::GONE);
    assert!(first.location.is_none(), "a refusal redirects nowhere");
}

#[tokio::test]
async fn a_valid_token_with_no_reachable_link_refuses_exactly_like_a_forged_one() {
    // The pool is closed, so the `tracked_link` lookup fails. That must render
    // as the same refusal as a forgery, or the difference is an oracle for
    // which tokens this instance signed.
    let good = signed(Kind::Click, Utc::now() + Duration::days(30));
    let valid = fetch(app_with_keyring(), get(&format!("{CLICK_PREFIX}{good}"))).await;
    let bogus = fetch(app_with_keyring(), get(&format!("{CLICK_PREFIX}AAAA"))).await;
    assert_eq!(valid, bogus);

    // NOT COVERED HERE: the successful redirect — a 302 to the URL stored in
    // `tracked_link` — which cannot be exercised without Postgres. Only the
    // refusal path is covered above.
}

#[tokio::test]
async fn a_click_refusal_is_never_cached_and_never_permanent() {
    let answer = fetch(app(), get(&format!("{CLICK_PREFIX}AAAA"))).await;
    assert_ne!(
        answer.status,
        StatusCode::MOVED_PERMANENTLY,
        "a 301 is cached by the browser and every repeat click after the first is invisible"
    );
    let cache = answer.cache_control.unwrap_or_default();
    assert!(cache.contains("no-store"), "{cache}");
}

// ── The URLs the send path will mint ────────────────────────────────────────

#[tokio::test]
async fn the_minted_paths_are_the_ones_the_router_serves() {
    let ring = keyring();
    let now = Utc::now();
    let workspace = WorkspaceId::new();
    let send = ScheduledSendId::new();
    let lead = LeadId::new();

    let open = open_path(
        Some(&ring),
        workspace,
        send,
        lead,
        Some(CampaignId::new()),
        now,
    )
    .expect("mints");
    assert!(open.starts_with(OPEN_PREFIX));
    assert!(open.ends_with(OPEN_SUFFIX));
    let answer = fetch(app_with_keyring(), get(&open)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.content_type.as_deref(), Some("image/gif"));

    let click = click_path(Some(&ring), workspace, send, lead, Uuid::now_v7(), now).expect("mints");
    assert!(click.starts_with(CLICK_PREFIX));
    let token = click
        .strip_prefix(CLICK_PREFIX)
        .expect("the prefix is there");
    assert!(token::verify(Some(&ring), Kind::Click, token, now).is_ok());
}

#[tokio::test]
async fn an_instance_that_cannot_sign_mints_no_tracking_url() {
    let now = Utc::now();
    assert_eq!(
        open_path(
            None,
            WorkspaceId::new(),
            ScheduledSendId::new(),
            LeadId::new(),
            None,
            now
        ),
        None
    );
    assert_eq!(
        click_path(
            None,
            WorkspaceId::new(),
            ScheduledSendId::new(),
            LeadId::new(),
            Uuid::now_v7(),
            now
        ),
        None
    );
}

#[tokio::test]
async fn no_url_and_no_address_travels_inside_a_tracking_token() {
    let ring = keyring();
    let click = click_path(
        Some(&ring),
        WorkspaceId::new(),
        ScheduledSendId::new(),
        LeadId::new(),
        Uuid::now_v7(),
        Utc::now(),
    )
    .expect("mints");
    let token = click
        .strip_prefix(CLICK_PREFIX)
        .expect("the prefix is there");
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        token.as_bytes(),
    )
    .expect("the token is base64url");
    let body = String::from_utf8_lossy(&decoded);
    assert!(
        !body.contains("http") && !body.contains('@'),
        "the destination is a row id resolved server-side; a URL inside the token would make \
         this an open redirect: {body}"
    );
}

// ── One label per token kind ────────────────────────────────────────────────

#[tokio::test]
async fn the_three_kinds_are_three_different_keys() {
    let ring = keyring();
    let now = Utc::now();
    let claim = Claim {
        kind: Kind::Click,
        workspace: WorkspaceId::new(),
        send: ScheduledSendId::new().as_uuid(),
        lead: LeadId::new().as_uuid(),
        target: Uuid::now_v7(),
        expires_at: now + Duration::days(30),
    };

    let click = token::mint(Some(&ring), &claim).expect("mints");
    let open = token::mint(
        Some(&ring),
        &Claim {
            kind: Kind::Open,
            ..claim
        },
    )
    .expect("mints");
    let unsubscribe = token::mint(
        Some(&ring),
        &Claim {
            kind: Kind::Unsubscribe,
            ..claim
        },
    )
    .expect("mints");

    assert_ne!(click, open);
    assert_ne!(open, unsubscribe);
    assert_ne!(click, unsubscribe);

    assert!(token::verify(Some(&ring), Kind::Click, &click, now).is_ok());
    assert!(token::verify(Some(&ring), Kind::Open, &click, now).is_err());
    assert!(token::verify(Some(&ring), Kind::Unsubscribe, &click, now).is_err());

    // And the endpoints agree.
    let pixel = fetch(
        app_with_keyring(),
        get(&format!("{OPEN_PREFIX}{click}{OPEN_SUFFIX}")),
    )
    .await;
    assert_eq!(pixel.status, StatusCode::OK, "the pixel refuses in silence");
    let redirect = fetch(
        app_with_keyring(),
        get(&format!("{CLICK_PREFIX}{unsubscribe}")),
    )
    .await;
    assert_eq!(redirect.status, StatusCode::GONE);
}

#[tokio::test]
async fn an_instance_with_no_keyring_verifies_nothing() {
    let good = signed(Kind::Click, Utc::now() + Duration::days(30));
    assert!(token::verify(None, Kind::Click, &good, Utc::now()).is_err());
    // Which is what the keyring-less router does with every token it is given.
    let answer = fetch(app(), get(&format!("{CLICK_PREFIX}{good}"))).await;
    assert_eq!(answer.status, StatusCode::GONE);
}

#[tokio::test]
async fn the_tracking_endpoints_set_no_cookie() {
    for path in [
        format!("{OPEN_PREFIX}AAAA{OPEN_SUFFIX}"),
        format!("{CLICK_PREFIX}AAAA"),
    ] {
        let response = app()
            .oneshot(get(&path))
            .await
            .expect("the router is infallible");
        assert!(
            response.headers().get(header::SET_COOKIE).is_none(),
            "a recipient's mail client must leave with no state: {path}"
        );
    }
}
