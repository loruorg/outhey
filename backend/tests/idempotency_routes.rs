//! `Idem: req` as the *routes* hold it, not as the combinator implements it.
//!
//! `tests/idempotency_replay.rs` covers the claim primitive and
//! `tests/idempotency_enforcement.rs` covers the combinator built on it. Both
//! would keep passing if every handler stopped asking for a key tomorrow, which
//! is the failure this file exists to catch: the wiring is the part that rots,
//! because un-wiring it is a one-line edit that makes no test go red anywhere
//! else.
//!
//! So everything here goes through `tp_api::router` — the real middleware
//! stack, the real extractor order, the real handler — and asserts the three
//! properties design-api.md §1.8 fixes, per route:
//!
//! 1. a request with **no** `Idempotency-Key` is refused `422` and told why;
//! 2. a byte-identical retry **replays** rather than executing twice;
//! 3. one key on two different bodies is `409 idempotency_key_reuse`;
//! 4. a request whose work **failed** releases its claim, so the retry really
//!    re-executes instead of meeting `409 idempotency_key_in_flight` for the
//!    next 24 hours.
//!
//! Everything but the documentation check needs a live database, because the
//! extractor that demands the key runs *after* the one that authenticates the
//! caller — a keyless request from nobody is a `401`, and asserting on that
//! would prove nothing about idempotency. Those tests are gated on
//! `OUTHEY_TEST_DATABASE_URL` and skip cleanly when it is unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed because the database-gated tests announce that they
// skipped, and a skip nobody can see is indistinguishable from a pass.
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

/// Every `Idem: req` route that has a handler today, as `(method, path)`.
///
/// The three that were wired before this file existed are here too: they are the
/// same contract and there is no reason for a regression in `POST
/// /campaigns/{id}/activate` to be caught anywhere else.
///
/// `{workspace}` is substituted with the registered workspace's id. Routes whose
/// path names a resource that does not exist are still valid here — the key is
/// demanded by an extractor, so the refusal happens before any lookup, which is
/// exactly the ordering worth pinning down.
const WIRED: &[(&str, &str)] = &[
    ("DELETE", "/api/v1/workspaces/{workspace}"),
    ("POST", "/api/v1/workspaces/{workspace}/transfer_ownership"),
    (
        "POST",
        "/api/v1/api_keys/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/roll",
    ),
    (
        "POST",
        "/api/v1/agent_approvals/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/approve",
    ),
    (
        "POST",
        "/api/v1/webhooks/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/rotate_secret",
    ),
    ("POST", "/api/v1/billing/checkout_sessions"),
    (
        "POST",
        "/api/v1/queue/dead_letters/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/replay",
    ),
    ("POST", "/api/v1/exports"),
    ("POST", "/api/v1/gdpr/subject_requests"),
    (
        "POST",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/activate",
    ),
    ("POST", "/api/v1/leads/import"),
    ("POST", "/api/v1/discover/reveal"),
    ("POST", "/api/v1/contact_tools"),
    // The recovery half of the import contract: re-importing a batch's rejected
    // rows stages a whole child batch, so a retried request without a key
    // leaves two recovery batches for one recovery.
    (
        "POST",
        "/api/v1/imports/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/reimport",
    ),
    // A retry re-runs work that may send mail, spend credits or write leads.
    (
        "POST",
        "/api/v1/jobs/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/retry",
    ),
    (
        "POST",
        "/api/v1/leads/imports/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/confirm",
    ),
    // design-api.md §4.15: "sending or scheduling any message" is the canonical
    // `Idem: req` case — a duplicate here is a duplicated email to a prospect.
    ("POST", "/api/v1/messages"),
    (
        "POST",
        "/api/v1/threads/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/reply",
    ),
    (
        "POST",
        "/api/v1/threads/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/forward",
    ),
    // Acknowledging or resolving twice would overwrite the first operator's name
    // and time on the incident — the record of who actually responded.
    (
        "POST",
        "/api/v1/incidents/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/acknowledge",
    ),
    (
        "POST",
        "/api/v1/incidents/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/resolve",
    ),
    // A test send is a real send, to a real address, from this instance.
    (
        "POST",
        "/api/v1/notification_channels/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/test",
    ),
    // Duplicating a subsequence twice leaves two copies with the same name and no
    // way to tell which one the campaign is running.
    (
        "POST",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/subsequences/\
         0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11/duplicate",
    ),
    // A lead must be in exactly one track. A retried move is how it ends up in
    // two, receiving both sequences.
    (
        "POST",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/subsequences/\
         0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11/leads",
    ),
    (
        "DELETE",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/subsequences/\
         0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11/leads",
    ),
    // Verification is billed per address by the operator's own vendor: a retried
    // submission is a second invoice for the same list.
    ("POST", "/api/v1/verification/jobs"),
    (
        "POST",
        "/api/v1/verification/jobs/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/cancel",
    ),
    // A retried bulk connect would create a second mailbox per row — or, where
    // the address is unique per workspace, would report two hundred spurious
    // `mailbox_exists` failures for an import that actually succeeded.
    ("POST", "/api/v1/mailboxes/bulk_connect"),
    ("POST", "/api/v1/placement/tests"),
    // Enrolment is the call that puts a person in front of a sequence.
    // `campaign_lead_key` already makes a second enrolment impossible, so what
    // the key buys is the *answer*: a client that posted, lost the connection
    // and posted again reads its own first report rather than one that says
    // everything was already enrolled.
    (
        "POST",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/audience",
    ),
    (
        "DELETE",
        "/api/v1/campaigns/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/audience",
    ),
    ("POST", "/api/v1/crm/activities"),
    // A duplicate stage move appends a second entry to the audit trail.
    // `CrmService::move_to_stage` does not compare
    // the deal's current stage with the requested one, so a keyless retry
    // writes a second `deal_stage_history` interval and fires
    // `deal_stage_changed` — and `deal_won` — a second time at whatever
    // subscribes. Both of these were `MaybeIdempotent` and accepted a keyless
    // write until the board suite was first run against a database.
    (
        "POST",
        "/api/v1/crm/deals/0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10/move",
    ),
    // The same damage multiplied by the five hundred deals a bulk move takes.
    ("POST", "/api/v1/crm/deals/bulk"),
];

/// The same routes as OpenAPI sees them: no `/api/v1` prefix, path templates
/// rather than ids.
const DOCUMENTED: &[(&str, &str)] = &[
    ("delete", "/workspaces/{workspace_id}"),
    ("post", "/workspaces/{workspace_id}/transfer_ownership"),
    ("post", "/api_keys/{id}/roll"),
    ("post", "/agent_approvals/{id}/approve"),
    ("post", "/webhooks/{id}/rotate_secret"),
    ("post", "/billing/checkout_sessions"),
    ("post", "/queue/dead_letters/{id}/replay"),
    ("post", "/exports"),
    ("post", "/gdpr/subject_requests"),
    ("post", "/campaigns/{campaign_id}/activate"),
    ("post", "/leads/import"),
    ("post", "/discover/reveal"),
    ("post", "/contact_tools"),
    ("post", "/imports/{id}/reimport"),
    ("post", "/jobs/{id}/retry"),
    ("post", "/leads/imports/{id}/confirm"),
    ("post", "/messages"),
    ("post", "/threads/{id}/reply"),
    ("post", "/threads/{id}/forward"),
    ("post", "/incidents/{id}/acknowledge"),
    ("post", "/incidents/{id}/resolve"),
    ("post", "/notification_channels/{id}/test"),
    (
        "post",
        "/campaigns/{campaign_id}/subsequences/{subsequence_id}/duplicate",
    ),
    (
        "post",
        "/campaigns/{campaign_id}/subsequences/{subsequence_id}/leads",
    ),
    (
        "delete",
        "/campaigns/{campaign_id}/subsequences/{subsequence_id}/leads",
    ),
    ("post", "/verification/jobs"),
    ("post", "/verification/jobs/{id}/cancel"),
    ("post", "/mailboxes/bulk_connect"),
    ("post", "/placement/tests"),
    ("post", "/campaigns/{campaign_id}/audience"),
    ("delete", "/campaigns/{campaign_id}/audience"),
    ("post", "/crm/activities"),
    ("post", "/crm/deals/{id}/move"),
    ("post", "/crm/deals/bulk"),
];

// ── The inventory polices itself ────────────────────────────────────────────

/// `WIRED` is hand-maintained, and a hand-maintained inventory of "every route
/// that must be checked" is precisely the artefact that silently shrinks: add
/// an `Idem: req` route, forget this file, and every test below keeps passing
/// while covering one route less. Three sending routes and four CRM routes were
/// added by parallel work packages without reaching this list, which is how
/// this check came to exist.
///
/// So the list is counted against the source. A handler takes the key by
/// destructuring [`tp_api::extract::idempotency::Idempotent`] or
/// `IdempotentAction` in its signature — there is no other way to demand one —
/// so counting those occurrences across `v1/` is an exact census of the routes
/// that require a key, and it must equal the length of `WIRED`.
///
/// This deliberately reads the source text rather than the OpenAPI document:
/// the document reports the *annotation*, and the failure being guarded
/// against is a handler and its annotation disagreeing.
#[test]
fn the_wired_inventory_covers_every_route_that_demands_a_key() {
    let v1 = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-api/src/v1");

    let mut demanding = Vec::new();
    let mut stack = vec![v1.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("v1/ is readable") {
            let path = entry.expect("a readable entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("a readable module");
            for line in source.lines() {
                // The destructuring pattern in a handler signature, e.g.
                // `Idempotent { body, plan }: Idempotent<SendRequest>,` or
                // `IdempotentAction { plan }: IdempotentAction,`. Anchored on
                // the `: Type` half so a `use` line, a doc comment or the
                // `MaybeIdempotent` of an `Idem: yes` route is not counted.
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains(": Idempotent<") || trimmed.contains(": IdempotentAction,") {
                    demanding.push(format!(
                        "{}: {trimmed}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    ));
                }
            }
        }
    }

    assert!(
        !demanding.is_empty(),
        "found no handler taking a required idempotency key — the scan is broken, and a broken \
         scan would let this check pass while proving nothing"
    );
    assert_eq!(
        demanding.len(),
        WIRED.len(),
        "{} handlers demand an Idempotency-Key but WIRED lists {}. Every one of them must be \
         exercised here. Handlers found:\n  {}",
        demanding.len(),
        WIRED.len(),
        demanding.join("\n  ")
    );
    assert_eq!(
        WIRED.len(),
        DOCUMENTED.len(),
        "WIRED and DOCUMENTED describe the same routes and must stay the same length"
    );
}

// ── The contract as the published document states it ────────────────────────

#[tokio::test]
async fn every_wired_route_documents_the_refusal_a_missing_key_earns() {
    // A drift guard, and an honest one about what it proves: it checks the
    // annotation, not the behaviour. The behaviour is checked below, against a
    // database. What this catches is the half-edit — a handler quietly reverted
    // to `Json<T>` while its `#[utoipa::path]` still promises a `422` — which is
    // the shape this kind of regression actually takes.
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

    for (method, path) in DOCUMENTED {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is marked `Idem: req` in design-api.md but is not in the document"
        );
        assert!(
            operation["responses"]["422"].is_object(),
            "`{method} {path}` requires an Idempotency-Key, so its document must say what happens \
             without one"
        );
    }
}

// ── Against a real database, through the real router ────────────────────────

/// A registered owner, their workspace, and the two headers a cookie-authenticated
/// mutation needs.
struct SignedIn {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl SignedIn {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "idem-routes").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    fn path(&self, template: &str) -> String {
        template.replace("{workspace}", &self.workspace_id.as_uuid().to_string())
    }

    /// One authenticated request. `key` is `None` to send no `Idempotency-Key`
    /// at all — the case every one of these routes must refuse.
    fn request(&self, method: &str, path: &str, key: Option<&str>, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(self.path(path))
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

    /// Send it, and read back the status, the replay marker and the body.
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
}

fn unique_key(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::now_v7())
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_wired_route_refuses_a_request_that_brought_no_key() {
    // The property, route by route: an `Idem: req` endpoint that quietly accepts
    // a keyless request has promised retry safety it cannot provide, and the
    // caller finds out in a prospect's inbox or on an invoice.
    //
    // The refusal must also happen *before* the resource is looked up, which is
    // why most of the ids below are fictional: the extractor is the gate, and a
    // `404` here would mean the key stopped being the first question asked.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    for (method, path) in WIRED {
        let (status, _, body) = signed_in
            .call(signed_in.request(method, path, None, "{}"))
            .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "`{method} {path}` accepted a request with no Idempotency-Key: {body}"
        );
        let detail = body["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("Idempotency-Key"),
            "`{method} {path}` refused without naming the header the caller is missing: {body}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_retried_export_replays_rather_than_starting_a_second_walk() {
    // `POST /exports` stands in for the whole `Idem: req` set here because it is
    // the one that can be exercised end to end from a bare registration: no
    // mailbox, no campaign, no Stripe. The combinator underneath is the same one
    // every route in `WIRED` calls.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("export");

    let (first_status, first_replayed, first) = signed_in
        .call(signed_in.request("POST", "/api/v1/exports", Some(&key), "{}"))
        .await;
    assert_eq!(
        first_status,
        StatusCode::ACCEPTED,
        "the first export was not accepted: {first}"
    );
    assert!(!first_replayed, "a fresh key must not be a replay");

    // The client's connection dropped and it sent the identical request again.
    let (second_status, second_replayed, second) = signed_in
        .call(signed_in.request("POST", "/api/v1/exports", Some(&key), "{}"))
        .await;
    assert_eq!(second_status, first_status);
    assert!(
        second_replayed,
        "a retry must be labelled a replay, or the client cannot tell it from a second execution"
    );
    assert_eq!(
        second, first,
        "a replay returns the stored response verbatim, down to the job id"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn one_key_on_two_different_export_bodies_is_a_conflict_not_a_replay() {
    // Replaying here would hand the second request the first one's job — a
    // full-workspace export answered to a caller who asked for one group, with a
    // `202` that looks like agreement.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("reuse");

    let (first, _, body) = signed_in
        .call(signed_in.request("POST", "/api/v1/exports", Some(&key), "{}"))
        .await;
    assert_eq!(first, StatusCode::ACCEPTED, "{body}");

    let (status, replayed, body) = signed_in
        .call(signed_in.request(
            "POST",
            "/api/v1/exports",
            Some(&key),
            r#"{"include":["leads"]}"#,
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(!replayed, "a conflict is not a replay");
    assert_eq!(body["code"], "idempotency_key_reuse", "{body}");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_transfer_that_failed_releases_its_claim_so_the_retry_re_executes() {
    // The failure mode this guards is the nastiest one this mechanism has: a
    // claim that is taken and never released blocks its own retry for the full
    // 24-hour retention window, and the caller cannot work around it except by
    // inventing a new key — which is precisely what a client with correct retry
    // logic will not do.
    //
    // `transfer_ownership` is the right subject: the failure happens *inside*
    // the work, after the claim was taken, rather than in a validation branch
    // before it. A caller naming a user who is not a live member here gets a
    // `404`, and the second identical attempt must get the same `404` — not
    // `409 idempotency_key_in_flight`, and not a replay of a rejection that was
    // never stored.
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;
    let key = unique_key("transfer");
    let body = format!(r#"{{"new_owner_user_id":"{}"}}"#, uuid::Uuid::now_v7());
    let path = "/api/v1/workspaces/{workspace}/transfer_ownership";

    let (first, _, first_body) = signed_in
        .call(signed_in.request("POST", path, Some(&key), &body))
        .await;
    assert_eq!(
        first,
        StatusCode::NOT_FOUND,
        "transferring to a stranger must fail: {first_body}"
    );

    let (second, replayed, second_body) = signed_in
        .call(signed_in.request("POST", path, Some(&key), &body))
        .await;
    assert!(
        !replayed,
        "nothing was stored, so there is nothing to replay: {second_body}"
    );
    assert_ne!(
        second_body["code"], "idempotency_key_in_flight",
        "the failed attempt left its claim behind, and the retry is now blocked until the record \
         expires"
    );
    assert_eq!(
        second, first,
        "the retry must genuinely re-execute and reach the same answer: {second_body}"
    );
}
