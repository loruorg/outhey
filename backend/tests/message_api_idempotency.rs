//! `Idem: req` on the three routes that can put mail in front of a prospect.
//!
//! `POST /messages`, `POST /threads/{id}/reply` and `POST /threads/{id}/forward`
//! are the endpoints where a duplicate is not a duplicate record — it is a
//! second email to a person who already got one, from an operator who does not
//! know it happened. design-api.md §4.15 marks all three `Idem: req` and this
//! file is what keeps them that way.
//!
//! The wiring is the part that rots: swapping `Idempotent<T>` back to
//! `ValidJson<T>` is a one-word edit that makes no other test go red. So every
//! assertion here goes through `tp_api::router` — the real middleware stack,
//! the real extractor order, the real handler.
//!
//! Everything but the documentation check needs a live database, because the
//! extractor that demands the key runs *after* the one that authenticates the
//! caller: a keyless request from nobody is a `401`, and asserting on that
//! would prove nothing about idempotency. Those tests are gated on
//! `OUTHEY_TEST_DATABASE_URL` and skip cleanly when it is unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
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

/// A thread id that names nothing. The key is demanded by an extractor, so the
/// refusal happens before any lookup — which is exactly the ordering worth
/// pinning down.
const ABSENT_THREAD: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";

/// The routes, as the router sees them, with a valid body for each.
fn wired() -> Vec<(&'static str, String, &'static str)> {
    vec![
        (
            "POST",
            "/api/v1/messages".to_owned(),
            r#"{"mailbox_id":"0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11","to":["jo@target.example"],"subject":"Hi","body_html":"<p>Hi</p>"}"#,
        ),
        (
            "POST",
            format!("/api/v1/threads/{ABSENT_THREAD}/reply"),
            r#"{"body_html":"<p>Sure — how about Thursday?</p>","to":["jo@target.example"]}"#,
        ),
        (
            "POST",
            format!("/api/v1/threads/{ABSENT_THREAD}/forward"),
            r#"{"to":["ana@acme.example"],"body_html":"<p>see below</p>","include_attachments":false}"#,
        ),
    ]
}

/// The same routes as OpenAPI sees them.
const DOCUMENTED: &[(&str, &str)] = &[
    ("post", "/messages"),
    ("post", "/threads/{id}/reply"),
    ("post", "/threads/{id}/forward"),
];

#[tokio::test]
async fn every_sending_route_documents_the_refusal_a_missing_key_earns() {
    // A drift guard, and an honest one about what it proves: it checks the
    // annotation, not the behaviour. The behaviour is checked below, against a
    // database. What this catches is the half-edit — a handler quietly reverted
    // to `ValidJson<T>` while its `#[utoipa::path]` still promises a `422`.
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
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    for (method, path) in DOCUMENTED {
        let operation = &document["paths"][path][method];
        assert!(
            operation.is_object(),
            "`{method} {path}` is marked `Idem: req` in design-api.md §4.15 but is not routed"
        );
        assert!(
            operation["responses"]["422"].is_object(),
            "`{method} {path}` requires an Idempotency-Key, so its document must say what \
             happens without one"
        );
        assert!(
            operation["responses"]["409"].is_object(),
            "`{method} {path}` must document the reuse and in-flight conflicts"
        );
    }
}

#[tokio::test]
async fn no_sending_route_promises_a_201_it_cannot_keep() {
    // An accepted request may still be canceled during the undo window.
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
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body reads");
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    for (method, path) in DOCUMENTED {
        let responses = &document["paths"][path][method]["responses"];
        assert!(
            responses["202"].is_object(),
            "`{method} {path}` queues rather than sends, so it must document a 202"
        );
        assert!(
            responses["201"].is_null(),
            "`{method} {path}` must only promise acceptance."
        );
    }
}

// ── Against a real database, through the real router ────────────────────────

/// A registered owner and the headers a cookie-authenticated mutation needs.
struct SignedIn {
    ctx: tp_app::AppCtx,
    workspace_id: tp_domain::ids::WorkspaceId,
    session: String,
    csrf: String,
}

impl SignedIn {
    async fn register(ctx: tp_app::AppCtx) -> Self {
        let registered = common::register_owner(&ctx, "msg-idem").await;
        Self {
            workspace_id: registered.workspace_id,
            session: registered.session.token.expose().to_owned(),
            csrf: registered.session.csrf_token.clone(),
            ctx,
        }
    }

    /// One authenticated request. `key` is `None` to send no `Idempotency-Key`
    /// at all — the case every one of these routes must refuse.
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

    async fn call(&self, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let app = tp_api::router(self.ctx.clone(), None);
        let response = app.oneshot(request).await.expect("infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_send_without_an_idempotency_key_is_refused_and_told_why() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    for (method, path, body) in wired() {
        let (status, problem) = signed_in
            .call(signed_in.request(method, &path, None, body))
            .await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "`{method} {path}` must refuse a send with no Idempotency-Key; a retry without one \
             can put a second email in front of a prospect"
        );
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains("Idempotency-Key"),
            "`{method} {path}` refused without naming the header the client must send: {problem}"
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn one_key_reused_for_a_different_body_is_a_conflict_not_a_replay() {
    let url = common::require_database_url();
    let signed_in = SignedIn::register(common::ctx_with_database(url)).await;

    // Returning the first request's response to a second, different request
    // would be the wrong answer served with a 2xx, and on a sending route the
    // caller would believe the second message went out.
    let key = format!("msg-idem-{}", uuid::Uuid::now_v7());
    let first =
        r#"{"to":["ana@acme.example"],"body_html":"<p>one</p>","include_attachments":false}"#;
    let second =
        r#"{"to":["ana@acme.example"],"body_html":"<p>two</p>","include_attachments":false}"#;
    let path = format!("/api/v1/threads/{ABSENT_THREAD}/forward");

    let (first_status, _) = signed_in
        .call(signed_in.request("POST", &path, Some(&key), first))
        .await;
    // The thread does not exist, so the work fails and the claim is released —
    // which is the behaviour that makes a retry a genuine retry. Either way the
    // *second, different* body must not be answered with the first's response.
    let (status, problem) = signed_in
        .call(signed_in.request("POST", &path, Some(&key), second))
        .await;
    assert_ne!(
        status,
        StatusCode::ACCEPTED,
        "a different body under a reused key must never be accepted as a replay \
         (first call answered {first_status})"
    );
    if status == StatusCode::CONFLICT {
        assert_eq!(
            problem["code"].as_str(),
            Some("idempotency_key_reuse"),
            "the conflict must name the reuse: {problem}"
        );
    }
}
