//! The delivery-evidence surface, as the router and the published document
//! hold it.
//!
//! This product's claim is that it hands back the whole chain a delivery
//! verdict was derived from — the verbatim SMTP transcript, the RFC 3463
//! enhanced status code with its registry meaning, our classification and the
//! arm of the classifier that produced it. Three things can quietly break that
//! claim, and each has a test here:
//!
//! 1. **The routes stop existing.** A module whose `routes()` is not merged
//!    compiles, passes every unit test, and serves nothing. That is the
//!    dominant defect class in this repo's history, so the first assertion is
//!    that the paths are in `/api/v1/openapi.json` at all.
//! 2. **The three states of an artefact collapse into one.** "Never captured",
//!    "purged by retention" and "here it is" are different facts; an endpoint
//!    that answers `404` for the middle one is lying to an operator arguing
//!    with a recipient. The document must carry `404` *and* `410` on
//!    `/messages/{id}/raw`.
//! 3. **A credential leaks through a transcript.** Redaction happens at
//!    capture, in `tp_mail`'s recorder. The API re-checks anyway, and the
//!    re-check is what these tests exercise against the shapes the capture path
//!    actually writes.
//!
//! Everything that needs rows is gated on `OUTHEY_TEST_DATABASE_URL` and
//! skips cleanly: this environment has no TCP access to Postgres (SPEC.md §6),
//! and a suite that goes red for a missing dependency teaches people to ignore
//! red suites.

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
use tp_app::services::message::{EnhancedStatusView, looks_unredacted};

/// Every route this package owns, as OpenAPI sees them.
const DOCUMENTED: &[(&str, &str)] = &[
    ("get", "/messages/{id}"),
    ("get", "/messages/{id}/raw"),
    ("get", "/messages/{id}/delivery"),
    ("post", "/messages"),
    ("post", "/threads/{id}/reply"),
    ("post", "/threads/{id}/forward"),
    ("get", "/scheduled_messages"),
    ("get", "/scheduled_messages/{id}"),
    ("patch", "/scheduled_messages/{id}"),
    ("delete", "/scheduled_messages/{id}"),
];

/// Read the published document through the real router.
async fn openapi() -> serde_json::Value {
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
    serde_json::from_slice(&bytes).expect("valid json")
}

#[tokio::test]
async fn every_message_route_is_actually_reachable() {
    // The registration check. `crates/tp-api/src/v1/messages.rs` can hold a
    // perfect handler for every one of these and serve none of them if its
    // `routes()` never merges them — which is precisely how fifteen job
    // handlers, a worker pool and an idempotency combinator ended up in this
    // repo doing nothing.
    let document = openapi().await;
    for (method, path) in DOCUMENTED {
        assert!(
            document["paths"][path][method].is_object(),
            "`{method} {path}` is in design-api.md §4.14/§4.15 but is not in the document, which \
             means it is not routed"
        );
    }
}

#[tokio::test]
async fn raw_mime_distinguishes_never_captured_from_purged() {
    // 404 and 410 are different facts and the document has to carry both. An
    // operator who is told "not found" for bytes that were captured and then
    // dropped on a known date has been given the wrong answer to the only
    // question they were asking.
    let document = openapi().await;
    let operation = &document["paths"]["/messages/{id}/raw"]["get"];
    assert!(
        operation["responses"]["404"].is_object(),
        "`GET /messages/{{id}}/raw` must document the never-captured case"
    );
    assert!(
        operation["responses"]["410"].is_object(),
        "`GET /messages/{{id}}/raw` must document the purged-by-retention case separately from \
         the never-captured one"
    );
}

#[tokio::test]
async fn the_delivery_route_is_documented_as_returning_evidence() {
    let document = openapi().await;
    let operation = &document["paths"]["/messages/{id}/delivery"]["get"];
    assert!(operation.is_object(), "the delivery route must be routed");
    assert!(
        operation["responses"]["200"].is_object(),
        "the delivery route must document what a success returns"
    );
    assert!(
        operation["responses"]["404"].is_object(),
        "a message in another workspace is a 404, never a 403 — a 403 confirms it exists"
    );
}

// ── The credential re-check, against the shapes capture actually writes ─────

#[test]
fn a_captured_transcript_that_still_holds_a_credential_is_caught() {
    // `smtp_transcript.exchanges` as `0112_send_attempt.sql` documents it.
    let leaked = serde_json::json!([
        {"at_ms": 3,  "command": "EHLO mail.acme.example", "code": 250, "lines": ["OK"]},
        {"at_ms": 8,  "command": "STARTTLS", "code": 220, "lines": ["ready"]},
        {"at_ms": 21, "command": "AUTH PLAIN AGFteQBodW50ZXIy", "code": 235, "lines": ["accepted"]},
    ]);
    assert!(
        looks_unredacted(&leaked),
        "an AUTH argument left in the stored exchanges must be detected; the API withholds the \
         whole transcript rather than serving a mailbox password to everyone holding inbox:read"
    );
}

#[test]
fn the_shape_the_recorder_actually_writes_passes_the_recheck() {
    use tp_mail::smtp::transcript::redact_command;

    // Redaction is `tp_mail`'s, at capture. This test pins the two halves
    // together: if the recorder's marker ever changes and the API's check is
    // not updated, every real transcript starts being withheld and this test
    // goes red before an operator's diagnostics panel does.
    let redacted = redact_command("AUTH PLAIN AGFteQBodW50ZXIy");
    let stored = serde_json::json!([
        {"at_ms": 3,  "command": "EHLO mail.acme.example", "code": 250, "lines": ["OK"]},
        {"at_ms": 21, "command": redacted, "code": 235, "lines": ["accepted"]},
    ]);
    assert!(
        !looks_unredacted(&stored),
        "a transcript redacted by the recorder must survive the API's re-check; withholding \
         every real transcript would be as bad as leaking one"
    );
}

#[test]
fn a_two_step_auth_login_exchange_is_not_mistaken_for_a_leak() {
    // `AUTH LOGIN` carries no argument. Flagging it would withhold the
    // transcript of every LOGIN-authenticating mailbox on the instance.
    let stored = serde_json::json!([
        {"at_ms": 10, "command": "AUTH LOGIN", "code": 334, "lines": ["VXNlcm5hbWU6"]},
        {"at_ms": 12, "command": "<redacted 12 bytes>", "code": 334, "lines": ["UGFzc3dvcmQ6"]},
        {"at_ms": 15, "command": "<redacted 16 bytes>", "code": 235, "lines": ["accepted"]},
    ]);
    assert!(!looks_unredacted(&stored));
}

#[test]
fn the_recheck_does_not_depend_on_a_field_name() {
    // The column is `jsonb` and its internal shape is the capture path's
    // business. A check keyed on `"command"` would silently stop working the
    // day that key is renamed, and silently-stopped credential checks are the
    // worst kind.
    let renamed = serde_json::json!({
        "wire": [{"direction": "client", "text": "AUTH XOAUTH2 dXNlcj1hQGIuY29tAQE="}]
    });
    assert!(looks_unredacted(&renamed));
}

// ── The enhanced-code registry ──────────────────────────────────────────────

#[test]
fn an_enhanced_code_arrives_decoded_with_its_registry_meaning() {
    // The difference between this product and a hosted one, in one assertion:
    // the operator gets `5.1.1`, "permanent", and *what the RFC says it means*,
    // rather than the word "bounced".
    let view = EnhancedStatusView::parse(Some("5.1.1")).expect("a registered code parses");
    assert_eq!(view.code, "5.1.1");
    assert!(view.permanent);
    assert!(!view.transient);
    assert_eq!(
        view.registry_meaning.as_deref(),
        Some("bad destination mailbox address")
    );
    assert!(view.registry.contains("3463"));

    // A transient code must not read as permanent: suppressing an address on a
    // 4.x.x is how a deliverable prospect gets permanently blocked.
    let transient = EnhancedStatusView::parse(Some("4.2.2")).expect("a registered code parses");
    assert!(transient.transient);
    assert!(!transient.permanent);
    assert_eq!(transient.registry_meaning.as_deref(), Some("mailbox full"));
}

#[test]
fn an_unregistered_code_says_nothing_rather_than_inventing_a_meaning() {
    let view = EnhancedStatusView::parse(Some("5.9.99")).expect("a well-formed code parses");
    assert_eq!(view.code, "5.9.99");
    assert!(view.permanent, "the class digit is still meaningful");
    assert!(
        view.registry_meaning.is_none(),
        "a gloss invented for an unregistered code is worse than no gloss"
    );

    assert!(EnhancedStatusView::parse(Some("Postfix 5.7.2")).is_none());
    assert!(EnhancedStatusView::parse(None).is_none());
}

// ── Against a real database ─────────────────────────────────────────────────

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_message_in_another_workspace_is_a_404_and_never_a_403() {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let registered = common::register_owner(&ctx, "msg-evidence").await;

    // A message id that belongs to nobody. RLS filters it out and the query
    // returns no row, which must surface as a 404 — a 403 would confirm the id
    // names something real somewhere else.
    let stranger = uuid::Uuid::now_v7();
    for path in [
        format!("/api/v1/messages/{stranger}"),
        format!("/api/v1/messages/{stranger}/raw"),
        format!("/api/v1/messages/{stranger}/delivery"),
    ] {
        let app = tp_api::router(ctx.clone(), None);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(&path)
                    .header(
                        "cookie",
                        format!("tp_session={}", registered.session.token.expose()),
                    )
                    .header(
                        tp_api::middleware::tenancy::WORKSPACE_HEADER,
                        registered.workspace_id.as_uuid().to_string(),
                    )
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "{path} must answer 404 for a message this workspace cannot see"
        );
    }
}
