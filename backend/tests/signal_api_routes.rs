//! The wiring for the health-signal surface, and the one honesty rule that can
//! be checked without a database.
//!
//! `0086_health_signals.sql` seeds nine named conditions and `v1/signals.rs` was
//! a 508-byte stub, so the fleet view of "which mailbox is held back, by which
//! condition, and by how much" had no HTTP surface at all. These assertions are
//! what fail if the routes stop being registered.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;

fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

async fn call(request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = app()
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

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(path)
        .body(Body::empty())
        .expect("a valid request")
}

const MAILBOX: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a20";

#[tokio::test]
async fn every_health_signal_route_is_reachable_through_the_real_router() {
    let paths = [
        "/api/v1/health_signals".to_owned(),
        "/api/v1/health_signals/observations".to_owned(),
        "/api/v1/health_signals/observations?attention=true".to_owned(),
        "/api/v1/health_signals/tally".to_owned(),
        format!("/api/v1/health_signals/history?mailbox_id={MAILBOX}&signal=hard_bounce_rate"),
    ];
    for path in paths {
        let (status, payload) = call(get(&path)).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "GET {path} is not registered on the router — the evidence behind readiness is \
             unreachable again"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "GET {path} answered {status} to an unauthenticated request: {payload}"
        );
    }
}

#[tokio::test]
async fn every_health_signal_route_is_in_the_openapi_document() {
    let (status, document) = call(get("/api/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");

    for expected in [
        "/health_signals",
        "/health_signals/observations",
        "/health_signals/tally",
        "/health_signals/history",
    ] {
        assert!(
            paths
                .get(expected)
                .and_then(|entry| entry.get("get"))
                .is_some_and(serde_json::Value::is_object),
            "GET {expected} is missing from the OpenAPI document, so no generated client can \
             reach it"
        );
    }
}

#[tokio::test]
async fn nothing_in_the_health_signal_surface_offers_a_composite_score() {
    // design-ux-flows.md C1 is binding: no composite 0–100 mailbox health score
    // ships, because a blended number can only fail in the direction the
    // research documents — it reads healthy while mail lands in spam. The
    // schemas are the contract a client codes against, so the absence has to be
    // checkable there rather than only in a review comment.
    let (status, document) = call(get("/api/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);

    let schemas = document["components"]["schemas"]
        .as_object()
        .expect("the document has schemas");
    for name in [
        "SignalDefinitionView",
        "ObservationView",
        "TallyView",
        "SampleView",
    ] {
        let schema = schemas
            .get(name)
            .unwrap_or_else(|| panic!("`{name}` is missing from the OpenAPI components"));
        let properties = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("`{name}` has no properties"));
        for forbidden in ["score", "health_score", "band", "grade", "overall"] {
            assert!(
                !properties.contains_key(forbidden),
                "`{name}.{forbidden}` is a composite score. The surface exposes named, \
                 individually thresholded conditions with their samples; a blended number \
                 with no breakdown is the thing this product exists to replace."
            );
        }
    }

    // And the positive half: the four things that make a claim arguable are all
    // present on an observation. A surface that dropped `denominator` would be
    // reporting a rate with no sample behind it.
    let observation = schemas["ObservationView"]["properties"]
        .as_object()
        .expect("ObservationView has properties");
    for required in [
        "signal_key",
        "threshold_warn",
        "threshold_action",
        "value",
        "numerator",
        "denominator",
        "min_sample",
        "coverage_rate",
        "no_data_reason",
        "distance_from_action",
        "source_description",
        "evidence_count",
    ] {
        assert!(
            observation.contains_key(required),
            "`ObservationView.{required}` is missing — without it, \"this mailbox is not \
             ready\" stops being answerable with which condition and by how much"
        );
    }
}
