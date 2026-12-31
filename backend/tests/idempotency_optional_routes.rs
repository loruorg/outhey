//! `Idem: yes` across the fourteen modules that landed together.
//!
//! `tests/idempotency_routes.rs` polices the `Idem: req` half — the routes that
//! *refuse* a keyless request. This file polices the other half, which is the
//! easier one to get wrong in the direction nobody notices: an `Idem: yes` route
//! that quietly stopped honouring the header still answers `201` to every
//! request, so no client complains and no other test goes red. The only symptom
//! is two provider tenants, two briefs or two prompt versions where the operator
//! made one thing.
//!
//! Three properties, per route:
//!
//! 1. the census — every handler in these modules that takes an optional key is
//!    on the list below, so un-wiring one is a failing test rather than a silent
//!    edit;
//! 2. the document says what a reused key earns, because a client that cannot
//!    read the `409` out of the schema will not handle it;
//! 3. against a real database: no key still works, the same key replays, and the
//!    **effect happened once** — counted by listing the resource, not inferred
//!    from the response.
//!
//! Property 3 needs Postgres and skips cleanly without it (SPEC.md §6). That is
//! stated plainly rather than dressed up: without a database this file proves
//! the wiring is present and documented, not that it behaves.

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

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;

/// The fourteen modules this package owns.
///
/// Scoped deliberately. A census over all of `v1/` would be a hand-maintained
/// list of every optional-key route in the product, edited by every package that
/// adds one — which is the artefact `idempotency_routes.rs` already documents as
/// the kind that silently shrinks. This one covers exactly the files this
/// package is responsible for, and the count below is checked against them.
const MODULES: &[&str] = &[
    "verification.rs",
    "providers.rs",
    "provider_tenants.rs",
    "tracking_domains.rs",
    "subsequences.rs",
    "tags.rs",
    "ai.rs",
    "briefs.rs",
    "notifications.rs",
    "incidents.rs",
    "imports.rs",
    "files.rs",
    "events.rs",
    "jobs.rs",
];

/// Every `Idem: yes` route in [`MODULES`], as OpenAPI names it, with the reason
/// a duplicate is worth preventing. The reason is not decoration: a route whose
/// duplicate costs nothing does not belong here, and writing the sentence is how
/// that gets noticed.
const OPTIONAL: &[(&str, &str, &str)] = &[
    // ── Wired by this package ──────────────────────────────────────────────
    (
        "post",
        "/provider_tenants",
        "two tenant records for one Workspace estate; the second is invisible until \
         credentials are attached to the wrong half of it",
    ),
    (
        "post",
        "/provider_tenants/{id}/blast_radius_acknowledgement",
        "an acknowledgement is a claim that a human read the statement; replaying one \
         re-stamps who and when",
    ),
    (
        "put",
        "/provider_tenants/{id}/credentials/{purpose}",
        "each call supersedes the live credential, so a retried rotation leaves two \
         supersessions in the audit trail for one operator action",
    ),
    (
        "post",
        "/tracking_domains/{tracking_domain_id}/verify",
        "several live DNS queries and an appended check row per call",
    ),
    (
        "post",
        "/tags",
        "two tags with the same name and different ids, attached to different campaigns",
    ),
    (
        "post",
        "/briefs",
        "two briefs an agent can be grounded on, saying slightly different things",
    ),
    (
        "post",
        "/ai/prompts",
        "a second prompt writing cells nobody can trace back to the prompt they reviewed",
    ),
    (
        "post",
        "/ai/prompts/{id}/versions",
        "versions are monotonic, so a retry appends rather than overwrites — and with \
         `activate` defaulting on it switches production to a version nobody reviewed",
    ),
    (
        "post",
        "/ai/generations/{id}/review",
        "the verdict overwrites, but `reviewed_by` and `reviewed_at` move, and a review \
         trail whose timestamps move cannot answer when something was approved",
    ),
    // ── Wired before this package, kept here because the same regression in
    //    any of them belongs in the same place ─────────────────────────────
    (
        "post",
        "/tracking_domains",
        "a tracking host is instance-unique, so the duplicate is a 409 the client cannot \
         distinguish from someone else having taken the name",
    ),
    (
        "post",
        "/verification/check",
        "billed per address by the operator's own vendor",
    ),
    (
        "post",
        "/ai/prompts/{id}/preview",
        "a preview really does call the model; a retry pays for the sample twice",
    ),
    (
        "post",
        "/ai/prompts/{id}/generate",
        "spends model credits and writes generation rows",
    ),
    (
        "post",
        "/notification_channels",
        "a duplicate channel double-delivers every future notification",
    ),
    (
        "post",
        "/import_templates",
        "two column mappings with the same name; the wrong one gets picked next import",
    ),
    (
        "post",
        "/jobs/{id}/cancel",
        "cancelling is not free — it writes the cancellation and its reason",
    ),
];

// ── The census ──────────────────────────────────────────────────────────────

/// The list above, counted against the source.
///
/// A handler accepts an optional key by destructuring `MaybeIdempotent` or the
/// bodyless `OptionalAction` in its signature — there is no other way — so
/// counting those across [`MODULES`] is an exact census. Reading the source
/// rather than the OpenAPI document is deliberate: the document reports the
/// annotation, and the failure guarded against here is a handler and its
/// annotation disagreeing.
#[test]
fn the_optional_inventory_covers_every_route_in_these_modules_that_accepts_a_key() {
    let v1 = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-api/src/v1");

    let mut accepting = Vec::new();
    for module in MODULES {
        let path = v1.join(module);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("{module} is one of the fourteen and must be readable"));
        for line in source.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            // Anchored on the `: Type` half of the destructuring pattern, so a
            // `use` line, a doc comment or the `Idempotent<T>` of an `Idem: req`
            // route is not counted.
            if trimmed.contains(": MaybeIdempotent<") || trimmed.contains(": OptionalAction,") {
                accepting.push(format!("{module}: {trimmed}"));
            }
        }
    }

    assert!(
        !accepting.is_empty(),
        "found no handler accepting an optional idempotency key — the scan is broken, and a \
         broken scan would let this check pass while proving nothing"
    );
    assert_eq!(
        accepting.len(),
        OPTIONAL.len(),
        "{} handlers in these modules accept an Idempotency-Key but OPTIONAL lists {}. Every one \
         of them must be exercised here. Handlers found:\n  {}",
        accepting.len(),
        OPTIONAL.len(),
        accepting.join("\n  ")
    );
}

/// Every route on the list states, in the published schema, what a key reused
/// against a different body earns.
///
/// `409 idempotency_key_reuse` is the one outcome a correct client must branch
/// on and cannot guess: `200` and `201` it already handles, and the replay is
/// indistinguishable from a first success by design. A route that deduplicates
/// but does not document the conflict has hidden the only part the client needs.
#[tokio::test]
async fn every_optional_route_documents_the_conflict_a_reused_key_earns() {
    let app = tp_api::router(tp_api::test_support::ctx(), None);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/openapi.json")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    for (method, path, why) in OPTIONAL {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is wired for idempotency but is not in the document"
        );
        assert!(
            operation["responses"]["409"].is_object(),
            "`{method} {path}` deduplicates ({why}), so its document must say what a reused key \
             earns — that is the branch a correct client cannot infer"
        );
    }
}

// ── Behaviour, against a real database ──────────────────────────────────────

struct SignedIn {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl SignedIn {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "idem-optional").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn request(&self, method: &str, path: &str, key: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("cookie", format!("tp_session={}", self.session))
            .header("x-csrf-token", &self.csrf)
            .header(
                tp_api::middleware::tenancy::WORKSPACE_HEADER,
                self.workspace_id.as_uuid().to_string(),
            );
        if let Some(key) = key {
            builder = builder.header(tp_api::extract::idempotency::HEADER, key);
        }
        builder
            .body(Body::from(body.to_owned()))
            .expect("valid request")
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, bool, serde_json::Value) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let replayed = response
            .headers()
            .get(tp_api::extract::idempotency::REPLAY_HEADER)
            .is_some_and(|value| value == "true");
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, replayed, body)
    }

    /// How many rows a listing returns. The **effect**, counted rather than
    /// inferred: a replay that returned the stored body while executing the work
    /// a second time would pass every assertion about the response and fail
    /// this one.
    async fn count(&self, path: &str) -> usize {
        let (status, _, body) = self.call(self.request("GET", path, None, "")).await;
        assert_eq!(status, StatusCode::OK, "listing {path} failed: {body}");
        body["data"].as_array().map_or(0, Vec::len)
    }
}

fn unique_key(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::now_v7())
}

/// The whole `Idem: yes` contract on one route, end to end.
///
/// `POST /tags` is the subject because it is reachable from a bare registration
/// — no mailbox, no campaign, no model provider — and because its listing makes
/// the effect countable. The combinator underneath is the one every route in
/// [`OPTIONAL`] calls, so what is proved here is proved for the mechanism; what
/// the census above proves is that each of those routes still calls it.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_tag_creation_replays_and_leaves_exactly_one_tag() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("tag");
    let body = r##"{"name":"Priority","color":"#ff8800"}"##;

    let before = signed_in.count("/api/v1/tags").await;

    let (first_status, first_replayed, first) = signed_in
        .call(signed_in.request("POST", "/api/v1/tags", Some(&key), body))
        .await;
    assert_eq!(
        first_status,
        StatusCode::CREATED,
        "the first creation was refused: {first}"
    );
    assert!(!first_replayed, "a fresh key must not be a replay");

    // The client's connection dropped and it sent the identical request again.
    let (second_status, second_replayed, second) = signed_in
        .call(signed_in.request("POST", "/api/v1/tags", Some(&key), body))
        .await;
    assert_eq!(second_status, first_status);
    assert!(
        second_replayed,
        "a retry must be labelled a replay, or the client cannot tell it from a second creation"
    );
    assert_eq!(
        second, first,
        "a replay returns the stored response verbatim, down to the tag id"
    );

    assert_eq!(
        signed_in.count("/api/v1/tags").await,
        before + 1,
        "the retry created a second tag: the response was replayed but the work ran twice, which \
         is the failure a response-only assertion cannot see"
    );
}

/// The header is **accepted**, not required — the distinction `Idem: yes` turns
/// on, and the one most easily broken by reaching for `Idempotent` instead of
/// `MaybeIdempotent`.
///
/// Getting it wrong answers `422` to every client that followed the
/// specification and sent no key. That happened on four CRM routes before the
/// combinator existed.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_tag_creation_with_no_key_at_all_still_succeeds() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    let (status, replayed, body) = signed_in
        .call(signed_in.request("POST", "/api/v1/tags", None, r#"{"name":"Keyless"}"#))
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "an `Idem: yes` route must not demand the header: {body}"
    );
    assert!(!replayed, "nothing was claimed, so nothing can be replayed");
}

/// One key, two different bodies, is a conflict rather than a replay.
///
/// Replaying here would hand the second caller the first one's tag — a `201`
/// naming a colour and a scope they did not ask for, which is the wrong answer
/// served with a success code.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn one_key_on_two_different_tag_bodies_is_a_conflict() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("tag-reuse");

    let (first, _, body) = signed_in
        .call(signed_in.request("POST", "/api/v1/tags", Some(&key), r#"{"name":"One"}"#))
        .await;
    assert_eq!(first, StatusCode::CREATED, "{body}");

    let (status, replayed, body) = signed_in
        .call(signed_in.request("POST", "/api/v1/tags", Some(&key), r#"{"name":"Two"}"#))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(!replayed, "a conflict is not a replay");
    assert_eq!(body["code"], "idempotency_key_reuse", "{body}");
}

/// The same three properties on a second, differently-shaped route: `POST
/// /briefs` goes through a service that opens its own transaction, which is the
/// `run_scoped` path rather than `run`.
///
/// Worth its own test because the two paths fail differently. `run_scoped`
/// commits the claim on a short transaction *before* the work runs, so a bug in
/// the release path shows up as a claim that outlives a failed request — and a
/// test that only ever exercised `run` would never touch that code.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_brief_creation_replays_and_leaves_exactly_one_brief() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("brief");
    let body = r#"{"name":"Cold outbound","offer":"A self-hosted sending stack"}"#;

    let before = signed_in.count("/api/v1/briefs").await;

    let (first_status, first_replayed, first) = signed_in
        .call(signed_in.request("POST", "/api/v1/briefs", Some(&key), body))
        .await;
    assert_eq!(
        first_status,
        StatusCode::CREATED,
        "the first creation was refused: {first}"
    );
    assert!(!first_replayed, "a fresh key must not be a replay");

    let (second_status, second_replayed, second) = signed_in
        .call(signed_in.request("POST", "/api/v1/briefs", Some(&key), body))
        .await;
    assert_eq!(second_status, first_status);
    assert!(second_replayed, "a retry must be labelled a replay");
    assert_eq!(
        second, first,
        "a replay returns the stored response verbatim"
    );

    assert_eq!(
        signed_in.count("/api/v1/briefs").await,
        before + 1,
        "the retry created a second brief, so an agent can now be grounded on either of two \
         briefs the operator believes is one"
    );
}
