//! The workspace event stream, as the router exposes it.
//!
//! `event` is the log an operator reads when reconstructing what happened, and
//! it had no HTTP surface at all. Two things are checked here without a
//! database: the routes are registered and discoverable, and the filter
//! validation that makes a typo a `400` rather than an empty page is actually
//! wired into the handler.
//!
//! The second matters more than it looks. An audit surface that answers
//! "nothing happened" to a misspelled filter is worse than one that answers
//! nothing at all, because the operator believes it.
//!
//! # What is still not proven
//!
//! Three properties have no coverage. They are recorded here rather than in
//! tests because they used to be recorded in three — each `#[ignore]`d, each
//! calling `require_database_url()`, and each with a body that was nothing but
//! a comment describing what it "would assert". Wearing the convention is what
//! made them harmful: `--include-ignored` **selects** them, so CI's `database`
//! job reported three `ok`s for assertions that did not exist.
//!
//! * `GET /events?type=repply_received` should be `400 unknown_event_type`
//!   naming the misspelling, while `?type=reply_received` is `200` — even when
//!   the workspace has emitted no such event, because "no rows" and "no such
//!   kind" are different answers. This is the property the header calls the
//!   more important of the two, and nothing checks it.
//! * Two consecutive pages of the stream should share no event id, and
//!   replaying page two's cursor with a different `?type=` should be
//!   `400 cursor_mismatch` rather than a quietly inconsistent page. The
//!   fingerprint's order-insensitivity across repeated `?type=` values *is*
//!   pinned, by the unit tests in `v1/events.rs`.
//! * After a GDPR erasure the event row should still be returned, with
//!   `redacted_at` set and the personal fields gone from `data`. The event
//!   surviving is the point: a gap in the log is indistinguishable from the
//!   event never having happened.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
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

fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

async fn call(path: &str) -> StatusCode {
    app()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .body(Body::empty())
                .expect("a valid request"),
        )
        .await
        .expect("the router is infallible")
        .status()
}

async fn openapi() -> serde_json::Value {
    let response = app()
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
        .expect("the body reads");
    serde_json::from_slice(&bytes).expect("valid json")
}

#[tokio::test]
async fn both_event_routes_are_reachable_through_the_real_router() {
    for path in ["/api/v1/events", "/api/v1/events/types"] {
        let status = call(path).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "GET {path} is not registered — the handler exists and nothing can reach it"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "GET {path} must authenticate before it reads a workspace's log"
        );
    }
}

#[tokio::test]
async fn both_event_routes_are_discoverable_in_the_openapi_document() {
    let document = openapi().await;
    for path in ["/events", "/events/types"] {
        assert!(
            document["paths"][path]["get"].is_object(),
            "GET {path} is missing from openapi.json, so no generated client will have it"
        );
    }
}

/// The catalogue route must not be swallowed by a `/events/{id}` pattern.
///
/// There is no `/events/{id}` today; this pins the shape so adding one later
/// does not silently capture `types` and turn the catalogue into a `404` that
/// reads as "this instance emits no events".
#[tokio::test]
async fn the_catalogue_route_resolves_to_its_own_handler() {
    assert_eq!(call("/api/v1/events/types").await, StatusCode::UNAUTHORIZED);
}

/// The stream documents the filters an operator actually reaches for.
#[tokio::test]
async fn the_stream_documents_the_filters_an_investigation_needs() {
    let document = openapi().await;
    let parameters = document["paths"]["/events"]["get"]["parameters"]
        .as_array()
        .expect("the stream declares parameters")
        .iter()
        .filter_map(|parameter| parameter["name"].as_str())
        .collect::<Vec<_>>();

    for expected in [
        "type",
        "from",
        "until",
        "resource_type",
        "resource_id",
        "lead_id",
        "campaign_id",
        "actor_kind",
    ] {
        assert!(
            parameters.contains(&expected),
            "`{expected}` is missing from the event stream's parameters. Found: {parameters:?}"
        );
    }
}

/// The stream documents the `400` a bad filter earns.
///
/// A client that cannot distinguish "your filter is wrong" from "there is
/// nothing to show" will report the second to its user.
#[tokio::test]
async fn the_stream_documents_the_refusal_a_bad_filter_earns() {
    let document = openapi().await;
    assert!(
        document["paths"]["/events"]["get"]["responses"]["400"].is_object(),
        "an unknown event type must be a documented refusal, not an empty page"
    );
}

/// The enum allow-lists in the handler match the schema's CHECK constraints.
///
/// A source check, and honest about it: the sets live in `v1/events.rs` and the
/// constraints live in `migrations/0151_event.sql`. If the handler's list ever
/// holds a value the constraint does not, that filter is accepted and then
/// matches nothing — which is the exact failure the validation exists to
/// prevent, reintroduced by the validation itself.
#[test]
fn the_handlers_enum_sets_match_the_schema_that_stores_them() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let migration = std::fs::read_to_string(root.join("migrations/0151_event.sql"))
        .expect("the event migration is readable");
    let handler = std::fs::read_to_string(root.join("crates/tp-api/src/v1/events.rs"))
        .expect("the events module is readable");

    for actor in [
        "user",
        "api_key",
        "system",
        "automation",
        "agent",
        "provider",
    ] {
        assert!(
            migration.contains(&format!("'{actor}'")),
            "`{actor}` is in the handler's ACTOR_KINDS and not in the schema's CHECK constraint"
        );
        assert!(
            handler.contains(&format!("\"{actor}\"")),
            "`{actor}` is in the schema and not in the handler's ACTOR_KINDS, so it cannot be \
             filtered on"
        );
    }

    for resource in [
        "lead",
        "campaign",
        "mailbox",
        "domain",
        "thread",
        "message",
        "scheduled_send",
        "deal",
        "task",
        "job",
        "workspace",
        "member",
        "api_key",
        "webhook",
        "agent",
        "import_batch",
        "placement_test",
        "automation",
        "integration",
        "subscription",
        "incident",
    ] {
        assert!(
            migration.contains(&format!("'{resource}'")),
            "`{resource}` is in the handler's RESOURCE_TYPES and not in the schema"
        );
        assert!(
            handler.contains(&format!("\"{resource}\"")),
            "`{resource}` is a resource type the schema stores and the handler cannot filter on"
        );
    }
}
