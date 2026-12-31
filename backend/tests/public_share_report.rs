//! `GET /s/{token}` — that it is reachable, and that it cannot be made to talk.
//!
//! # The defect this file exists for
//!
//! `crates/tp-api/src/public/share.rs` was a sixteen-line stub whose `routes()`
//! returned an empty `Router`, merged at `public/mod.rs` and serving nothing —
//! while `TP_ENABLE_PUBLIC_SHARE_LINKS` defaulted to **true**, `GET
//! /system/config` reported it, and `web/src/components/settings/api.ts`
//! rendered it in the settings screen. Migration 0143 had created
//! `report_share_link` and `report_share_access` and no Rust file in the
//! workspace named either table.
//!
//! So this file leads with **reachability**, because that is the half that was
//! missing and the half a unit test inside the module cannot prove: a handler
//! can be perfect and unmerged.
//!
//! # What runs without a database
//!
//! The census and the edge behaviour. Every refusal `/s/` can produce for a
//! caller who does not hold a real token is reachable with no Postgres at all —
//! the test context has no keyring, so no token verifies — which means the
//! **enumeration properties are fully tested here**, not deferred.
//!
//! # What needs one, and says so
//!
//! The round trip: mint a link, fetch the report, revoke it, fetch again. That
//! needs rows. It skips loudly when `OUTHEY_TEST_DATABASE_URL` is unset,
//! which is the state of this environment (SPEC.md §6). Nothing below silently
//! passes for want of a database.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. Tests may expect,
// index and panic: an assertion that cannot fail loudly is not an assertion.
// `print_stderr` is allowed so a skip is visible; a skip nobody can see is
// indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;

use axum::body::Body;
use http::{Request, StatusCode, header};
use tower::ServiceExt as _;

/// The crate root: `<repo>/backend`.
fn backend_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(relative: &str) -> String {
    let path: PathBuf = backend_root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("{} is unreadable: {error}", path.display());
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Reachability — the half that was missing
// ─────────────────────────────────────────────────────────────────────────────

/// A production caller reaches the handler, proved by the router rather than by
/// reading the source.
///
/// The test context has no keyring, so the token cannot verify and the answer
/// is a refusal either way. What separates "this route exists" from "this route
/// is the application's 404 fallback" is the *shape*: the fallback answers
/// `application/problem+json` with a `code`, and this module answers a page.
#[tokio::test]
async fn the_public_router_actually_serves_the_share_path() {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/s/some-token")
                .body(Body::empty())
                .expect("a well-formed request"),
        )
        .await
        .expect("the router is infallible");

    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    assert_eq!(
        content_type.as_deref(),
        Some("text/html; charset=utf-8"),
        "`/s/{{token}}` fell through to the application fallback, which means \
         `public::share::routes()` is empty again — the exact defect this file \
         was opened for"
    );
    assert!(
        response.headers().get("x-robots-tag").is_some(),
        "the share route sets X-Robots-Tag; the fallback does not"
    );
}

/// The merge site still merges it.
///
/// `public::routes()` composes the public subtree and `router()` mounts that at
/// the root. Both links are asserted in source as well as over HTTP, because
/// the HTTP assertion above would also pass if some *other* module started
/// answering `/s/` — and the point of this file is that share's own module is
/// the one wired in.
#[test]
fn the_share_module_is_merged_into_the_public_subtree() {
    let source = read("crates/tp-api/src/public/mod.rs");
    assert!(
        source.contains("share::routes()"),
        "`public/mod.rs` no longer merges `share::routes()`"
    );
    assert!(
        read("crates/tp-api/src/router.rs").contains("public::routes()"),
        "`router.rs` no longer mounts the public subtree"
    );
}

/// The share route is rate-limited as `public`, and that choice is deliberate.
///
/// design-api.md §3.1 makes the classes non-interchangeable. `tracking` is the
/// loosest ceiling in the product because a dropped open pixel is a lost data
/// point and corporate proxies share source addresses. A share fetch is the
/// opposite case: it runs several aggregate reads and an audit write for an
/// anonymous caller, which is `public`'s definition. Classifying it `tracking`
/// would hand an unauthenticated caller the loosest limit on the most expensive
/// public endpoint.
///
/// Asserted in source because the class travels as an `Extension` attached at
/// the merge site, and a `Router` does not expose its layers for inspection.
#[test]
fn the_share_route_takes_the_public_rate_class_and_not_the_tracking_one() {
    let source = read("crates/tp-api/src/public/mod.rs");
    let line = source
        .lines()
        .find(|line| line.contains("share::routes()"))
        .expect("the merge line exists");
    assert!(
        line.contains("RateClass::Public"),
        "the share route's rate class changed: {line}"
    );
    assert!(
        !line.contains("RateClass::Tracking"),
        "`tracking` is the loosest public ceiling and exists for the open pixel; \
         a shared report does real work per request: {line}"
    );
}

/// The authenticated half is mounted too.
///
/// `401`, not `404`. A `404` here would mean the route is absent and nobody can
/// mint a link — which would leave `/s/` correct, reachable and permanently
/// empty, the same defect one layer up.
#[tokio::test]
async fn the_minting_routes_are_mounted_and_demand_a_credential() {
    for (method, path, body) in [
        (
            "POST",
            "/api/v1/campaigns/0190bf6d-0000-7000-8000-000000000000/share",
            r#"{"label":"Client report"}"#,
        ),
        (
            "GET",
            "/api/v1/campaigns/0190bf6d-0000-7000-8000-000000000000/shares",
            "",
        ),
        (
            "DELETE",
            "/api/v1/campaigns/0190bf6d-0000-7000-8000-000000000000/shares/\
             0190bf6d-0000-7000-8000-000000000001",
            "",
        ),
    ] {
        let app = tp_api::router(tp_api::test_support::ctx(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .expect("a well-formed request"),
            )
            .await
            .expect("the router is infallible");
        assert_ne!(
            response.status(),
            StatusCode::NOT_FOUND,
            "`{method} {path}` is not mounted, so no share link can ever be created"
        );
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "`{method} {path}` must demand a credential"
        );
    }
}

/// The three minting routes are in the published contract.
///
/// `/s/{token}` is deliberately **not**: `openapi_spec()` is built from
/// `v1::routes()` alone, so no public path — not `/o/`, `/c/`, `/u/`, `/d/` nor
/// this one — has ever appeared there. Asserting its absence keeps that fact
/// deliberate rather than letting a future reader take it as evidence the route
/// is missing, which is what `docs/spec/research-parity.md` once concluded.
#[tokio::test]
async fn the_document_describes_the_minting_routes_and_no_public_path() {
    let response = tp_api::router(tp_api::test_support::ctx(), None)
        .oneshot(
            Request::get("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("the API document is readable");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid OpenAPI JSON");
    let paths = document["paths"].as_object().expect("paths");

    for (path, method) in [
        ("/campaigns/{campaign_id}/share", "post"),
        ("/campaigns/{campaign_id}/shares", "get"),
        ("/campaigns/{campaign_id}/shares/{share_id}", "delete"),
    ] {
        let operation = &paths[path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` needs an OpenAPI operation"
        );
    }

    // The mint's response schema must not have grown a place to leak the token
    // on the listing, and the listing must not carry one at all.
    let listed = document["components"]["schemas"]["SharedLinkView"]["properties"]
        .as_object()
        .expect("the listing view is a documented schema");
    assert!(
        !listed.contains_key("token") && !listed.contains_key("url"),
        "the share *listing* must never carry the token: only `sha256(token)` is \
         stored, so a `token` field here could only be filled by starting to keep it"
    );

    assert!(
        !paths.keys().any(|path| path.starts_with("/s/")),
        "a public path appeared in the v1 document"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. The enumeration properties, with no database in reach
// ─────────────────────────────────────────────────────────────────────────────

/// Fetch `/s/{token}` against a context built from `config`.
async fn fetch_share(
    config: tp_app::AppConfig,
    token: &str,
    accept: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let app = tp_api::router(tp_api::test_support::ctx_with(config), None);
    let mut builder = Request::builder().uri(format!("/s/{token}"));
    if let Some(accept) = accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    let response = app
        .oneshot(builder.body(Body::empty()).expect("a well-formed request"))
        .await
        .expect("the router is infallible");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("the body reads");
    (
        status,
        content_type,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn config_with_share_links(enabled: bool) -> tp_app::AppConfig {
    let mut config = tp_api::test_support::config();
    config.features.public_share_links = enabled;
    config
}

/// Every way of being wrong produces one response, byte for byte.
///
/// The list is the point: garbage, valid base64 of the wrong thing, a token
/// shaped like one of ours, an empty-ish segment, and something long enough to
/// look expensive. If any of them ever diverges, `/s/` has become a way to ask
/// an instance a question about itself.
#[tokio::test]
async fn every_bad_token_gets_one_answer() {
    let mut answers = Vec::new();
    for token in [
        "x",
        "AAAA",
        "Zm9yZ2Vk",
        "....",
        "MS52MS5zLjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw",
        &"A".repeat(2000),
    ] {
        answers.push((
            token.to_owned(),
            fetch_share(config_with_share_links(true), token, None).await,
        ));
    }
    let (first_token, first) = &answers[0];
    let shape = |answer: &(StatusCode, Option<String>, String)| {
        (answer.0, answer.1.clone(), without_request_id(&answer.2))
    };
    for (token, answer) in &answers[1..] {
        assert_eq!(
            shape(answer),
            shape(first),
            "`/s/{token}` answered differently from `/s/{first_token}`"
        );
    }
    assert_eq!(first.0, StatusCode::NOT_FOUND);
}

/// Blank the one field that legitimately differs between any two requests.
///
/// Every problem document carries a fresh `request_id` — that is the whole
/// point of it, and it is not a side channel. Without this the comparison below
/// would fail on the correct implementation, which is the shape of assertion
/// that gets deleted rather than fixed. Nothing else is normalised: a `code`, a
/// `title`, a `detail` or a status that differed *would* be the leak.
fn without_request_id(body: &str) -> String {
    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_owned();
    };
    if let Some(object) = parsed.as_object_mut() {
        object.remove("request_id");
    }
    parsed.to_string()
}

/// An instance with the feature off is not identifiable from outside.
///
/// The requirement in full. Not "it refuses" — it must refuse *the same way* an
/// instance with the feature on refuses an unknown token, or the flag's value
/// is readable by anyone who can send one request.
#[tokio::test]
async fn the_feature_flag_is_invisible_to_a_caller() {
    for accept in [None, Some("application/json")] {
        let off = fetch_share(config_with_share_links(false), "AAAA", accept).await;
        let on = fetch_share(config_with_share_links(true), "AAAA", accept).await;
        assert_eq!(
            (off.0, off.1.clone(), without_request_id(&off.2)),
            (on.0, on.1.clone(), without_request_id(&on.2)),
            "with Accept={accept:?}, `TP_ENABLE_PUBLIC_SHARE_LINKS` is readable \
             from outside the instance"
        );
    }
}

/// Nothing here is cacheable or indexable, in either representation.
///
/// A cached or indexed copy outlives revocation, which would make the revoke
/// button a claim rather than a control. The refusals carry the same headers as
/// a served report, because a `Cache-Control` that varied by outcome would
/// itself answer the question the outcome is hiding.
#[tokio::test]
async fn no_representation_is_cacheable_or_indexable() {
    for accept in [None, Some("application/json")] {
        let app = tp_api::router(tp_api::test_support::ctx(), None);
        let mut builder = Request::builder().uri("/s/AAAA");
        if let Some(accept) = accept {
            builder = builder.header(header::ACCEPT, accept);
        }
        let response = app
            .oneshot(builder.body(Body::empty()).expect("a well-formed request"))
            .await
            .expect("the router is infallible");
        let headers = response.headers().clone();

        let cache = headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            cache.contains("no-store"),
            "Accept={accept:?} got `{cache}`; a cached shared report outlives its revocation"
        );

        let robots = headers
            .get("x-robots-tag")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            robots.contains("noindex"),
            "Accept={accept:?} got `{robots}`"
        );
        assert!(
            robots.contains("noarchive"),
            "Accept={accept:?} got `{robots}`; an archived copy survives revocation"
        );
    }
}

/// A share token is not a token for anything else, and nothing else is one.
///
/// The full kind matrix lives in `tp_db::crypto::token`'s own tests. What is
/// asserted here is the property at the *URL* level, which is what an attacker
/// actually holds: a minted share token pasted into `/u/`, `/o/` or `/c/` must
/// not be honoured. Those endpoints answer identically for a good and a bad
/// token by design, so the assertion is on `verify`, which is the thing that
/// decides — the endpoints' uniform responses are why it cannot be on the HTTP
/// status.
#[test]
fn a_share_token_is_refused_by_every_other_public_verifier() {
    use tp_db::crypto::token::{self, Claim, Kind};

    let keyring =
        tp_db::crypto::master::Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("a well-formed test keyring");
    let now = chrono::Utc::now();
    let claim = Claim::expiring_at(
        Kind::Share,
        tp_domain::ids::WorkspaceId::new(),
        uuid::Uuid::nil(),
        uuid::Uuid::nil(),
        uuid::Uuid::now_v7(),
        now + chrono::Duration::days(30),
    );
    let share = token::mint(Some(&keyring), &claim).expect("mints");

    assert!(token::verify(Some(&keyring), Kind::Share, &share, now).is_ok());
    for other in [Kind::Open, Kind::Click, Kind::Unsubscribe] {
        assert!(
            token::verify(Some(&keyring), other, &share, now).is_err(),
            "a share token verified as {other:?}: the URL in a client report would \
             double as an opt-out or a tracking hit"
        );
    }

    // And the other direction: an unsubscribe token pasted into `/s/` must not
    // become a report on the campaign it names.
    let unsub = token::mint(
        Some(&keyring),
        &Claim::new(
            Kind::Unsubscribe,
            tp_domain::ids::WorkspaceId::new(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            uuid::Uuid::now_v7(),
            now,
        ),
    )
    .expect("mints");
    assert!(
        token::verify(Some(&keyring), Kind::Share, &unsub, now).is_err(),
        "every recipient of every message holds an unsubscribe token; if one \
         verified as a share token, every recipient could read the campaign's numbers"
    );
}

/// An instance that cannot sign refuses rather than serving.
///
/// The test context has no keyring. That is the same state a fresh instance is
/// in before `TP_ENCRYPTION_KEY` is set, and it must not be a state in which
/// `/s/` starts trusting the token.
#[tokio::test]
async fn an_instance_with_no_keyring_verifies_nothing() {
    let ctx = tp_api::test_support::ctx();
    assert!(
        ctx.keyring().is_none(),
        "this assertion is about the no-keyring case; the fixture grew one"
    );
    let (status, _, _) = fetch_share(config_with_share_links(true), "AAAA", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. The round trip, against a real database
// ─────────────────────────────────────────────────────────────────────────────

/// A context on a real database **with a keyring**.
///
/// `test_support::ctx_with` deliberately attaches none, and minting is HKDF
/// over one — an instance without a keyring correctly refuses to sign, which is
/// the property `an_instance_with_no_keyring_verifies_nothing` pins. The
/// harness attaches one, so that property is asserted against
/// `test_support::ctx()` a few lines up and not against this.
///
/// The wall clock rather than the harness's frozen one, because a share link's
/// `expires_at` is minted here and checked by the handler: this file's subject
/// is the round trip, and freezing time is a variable it has never had.
fn ctx_with_database(url: String) -> tp_app::AppCtx {
    common::TestCtx::on(url).with_system_clock().build()
}

/// A registered operator with a workspace and a campaign.
struct Operator {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl Operator {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "share").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn request(&self, method: &str, path: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            )
            .body(Body::from(body.to_owned()))
            .expect("a well-formed request")
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app
            .oneshot(request)
            .await
            .expect("the router is infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("the body reads");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// An anonymous fetch of a share URL — no cookie, no CSRF, no workspace
    /// header. Exactly what a client of the agency sends.
    async fn anonymous_get(&self, path: &str, accept: &str) -> (StatusCode, String) {
        let (status, _, body) = self.anonymous_get_full(path, accept).await;
        (status, body)
    }

    /// The same fetch, keeping the response headers.
    ///
    /// Separate because most of the assertions here are about the *body*, and
    /// one — the header profile on a report that really was served — is about
    /// what a browser and a crawler see.
    async fn anonymous_get_full(
        &self,
        path: &str,
        accept: &str,
    ) -> (StatusCode, http::HeaderMap, String) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::ACCEPT, accept)
                    .body(Body::empty())
                    .expect("a well-formed request"),
            )
            .await
            .expect("the router is infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("the body reads");
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }
}

/// The path part of a minted URL, so the test does not depend on `public_url`.
fn path_of(url: &str) -> String {
    url.find("/s/").map_or_else(
        || panic!("`{url}` does not contain the /s/ prefix"),
        |at| url[at..].to_owned(),
    )
}

/// Mint, read, revoke, read again — the whole life of a link, over HTTP.
///
/// End to end rather than against the service, because the failure this file
/// exists for was a **wiring** failure: every service-level test would have
/// passed throughout it.
///
/// # Running it
///
/// Set `OUTHEY_TEST_DATABASE_URL` to a migrated database. It is not run by
/// default and skips loudly rather than failing, so the suite stays green on a
/// host with no Postgres — but it is *not* unrunnable. It has been run: against
/// `postgres:17-alpine` with all 93 migrations applied, mint → read → tamper →
/// revoke → read, all green. On this host the test process cannot open a TCP
/// connection to a published container port, so the run was done by executing
/// the compiled test binary inside a container on the same Docker network.
#[expect(
    clippy::too_many_lines,
    reason = "one linear narrative — mint, list, read, tamper, revoke, read again \
              — against one campaign. Splitting it would either duplicate the \
              registration and campaign setup in each half or share mutable state \
              between two tests whose order cargo does not fix, and the property \
              being asserted is the *sequence*: that a link stops working after \
              the revoke and not before"
)]
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_share_link_serves_then_revokes() {
    let url = common::require_database_url();
    let operator = Operator::register(ctx_with_database(url)).await;

    let (status, campaign) = operator
        .call(operator.request("POST", "/api/v1/campaigns", r#"{"name":"Q3 agencies"}"#))
        .await;
    assert_eq!(status, StatusCode::CREATED, "campaign creation: {campaign}");
    let campaign_id = campaign["id"].as_str().expect("an id").to_owned();

    // ── mint ────────────────────────────────────────────────────────────────
    let (status, minted) = operator
        .call(operator.request(
            "POST",
            &format!("/api/v1/campaigns/{campaign_id}/share"),
            r#"{"label":"Client report","expires_in_days":30}"#,
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "mint: {minted}");
    let share_url = minted["url"].as_str().expect("a url").to_owned();
    let share_id = minted["id"].as_str().expect("an id").to_owned();
    assert_eq!(
        minted["token_prefix"].as_str().map(str::len),
        Some(6),
        "the hint is exactly six characters, as the column's CHECK requires"
    );
    let path = path_of(&share_url);

    // ── the listing never carries the token ─────────────────────────────────
    let (status, listed) = operator
        .call(operator.request(
            "GET",
            &format!("/api/v1/campaigns/{campaign_id}/shares"),
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "listing: {listed}");
    let listing = serde_json::to_string(&listed).expect("serialises");
    let token = path.trim_start_matches("/s/");
    assert!(
        !listing.contains(token),
        "the listing carries the token; only sha256(token) is stored, so this \
         could only happen by starting to keep it"
    );

    // ── an anonymous read works and names no lead ───────────────────────────
    let (status, report) = operator.anonymous_get(&path, "application/json").await;
    assert_eq!(status, StatusCode::OK, "anonymous read: {report}");
    assert!(
        !report.contains('@'),
        "an address reached a public shared report: {report}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&report).expect("valid json");
    assert_eq!(parsed["object"], "shared_campaign_report");
    assert_eq!(parsed["campaign"]["name"], "Q3 agencies");
    assert!(parsed["metrics"].is_array());
    assert!(parsed["steps"].is_array());
    assert!(parsed["timeline"].is_array());
    for entry in parsed["timeline"].as_array().expect("an array") {
        let keys: Vec<&String> = entry.as_object().expect("an object").keys().collect();
        assert_eq!(
            keys.len(),
            3,
            "a timeline entry grew a field: {keys:?}. `summary` and `detail` are \
             free-form and can name a recipient"
        );
    }

    // The HTML representation carries the same guarantee.
    let (status, headers, page) = operator.anonymous_get_full(&path, "text/html").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !page.contains('@'),
        "an address reached the HTML page: {page}"
    );
    assert!(page.contains("noindex"));

    // ── the header profile, on a report that really was served ──────────────
    // The other assertions in this file read headers off a *refusal*, because
    // that is all a run without a database can produce. This is the 200, and it
    // is the response a crawler would actually index. See
    // `tests/public_header_profiles.rs` for the per-surface argument;
    // `X-Api-Version` is the one that was shipping before it existed.
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    assert_eq!(
        header("x-robots-tag").as_deref(),
        Some("noindex, nofollow, noarchive, nosnippet"),
        "a served report is the one a crawler would index"
    );
    assert_eq!(
        header("x-api-version"),
        None,
        "a public host must not advertise the API behind it (design-api.md §6)"
    );
    assert_eq!(
        header("content-security-policy").as_deref(),
        Some(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
             frame-ancestors 'none'; base-uri 'none'"
        ),
        "the page carries an inline <style> and no script; a policy without \
         `style-src` renders it unstyled and one with `script-src 'self'` is \
         looser than this page ever needs"
    );
    assert_eq!(header("referrer-policy").as_deref(), Some("no-referrer"));

    // ── one character off is a 404, not a 410 ───────────────────────────────
    let mut tampered = path.clone();
    let last = tampered.pop().unwrap_or('A');
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let (status, _) = operator.anonymous_get(&tampered, "text/html").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a forged token must be indistinguishable from an unknown one — a 410 \
         here would confirm that a link with that id exists"
    );

    // ── revoke ──────────────────────────────────────────────────────────────
    let (status, body) = operator
        .call(operator.request(
            "DELETE",
            &format!("/api/v1/campaigns/{campaign_id}/shares/{share_id}"),
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "revoke: {body}");

    let (status, after) = operator.anonymous_get(&path, "application/json").await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "a revoked link must stop working immediately: {after}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&after).expect("valid json");
    assert_eq!(parsed["code"], "share_revoked");

    // Revoking twice is a 404: the row is no longer live, and the first
    // revocation's timestamp is the honest record of when it stopped working.
    let (status, _) = operator
        .call(operator.request(
            "DELETE",
            &format!("/api/v1/campaigns/{campaign_id}/shares/{share_id}"),
            "",
        ))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A link on campaign A cannot be revoked through campaign B's path.
///
/// Both campaigns are in the same workspace, so tenancy does not catch this —
/// only the `campaign_id` predicate in `repo::report_share::revoke` does.
///
/// # Not executed in this environment
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_share_link_cannot_be_revoked_through_another_campaigns_path() {
    let url = common::require_database_url();
    let operator = Operator::register(ctx_with_database(url)).await;

    let mut ids = Vec::new();
    for name in ["Campaign A", "Campaign B"] {
        let (status, campaign) = operator
            .call(operator.request(
                "POST",
                "/api/v1/campaigns",
                &format!(r#"{{"name":"{name}"}}"#),
            ))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{name}: {campaign}");
        ids.push(campaign["id"].as_str().expect("an id").to_owned());
    }
    let (first, second) = (&ids[0], &ids[1]);

    let (status, minted) = operator
        .call(operator.request(
            "POST",
            &format!("/api/v1/campaigns/{first}/share"),
            r#"{"label":"A"}"#,
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "mint: {minted}");
    let share_id = minted["id"].as_str().expect("an id").to_owned();

    let (status, _) = operator
        .call(operator.request(
            "DELETE",
            &format!("/api/v1/campaigns/{second}/shares/{share_id}"),
            "",
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "campaign B's path revoked campaign A's link"
    );

    // And A's link is still live, which is what makes the assertion above about
    // the guard rather than about the response code.
    let (status, listed) = operator
        .call(operator.request("GET", &format!("/api/v1/campaigns/{first}/shares"), ""))
        .await;
    assert_eq!(status, StatusCode::OK, "listing: {listed}");
    assert_eq!(listed["data"][0]["live"], serde_json::Value::Bool(true));
}
