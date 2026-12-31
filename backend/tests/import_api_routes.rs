//! The import history, the row ledger and the saved mappings, **as the router
//! actually exposes them.**
//!
//! `crates/tp-db/src/repo/import_batch.rs` was 40 KB of tested ledger with a
//! partial HTTP surface: the in-flight upload had endpoints, and the history,
//! the per-row outcomes, the templates and the re-import did not. A complete
//! subsystem nothing can reach is the dominant defect class in this repo, and
//! the way it happens is that `routes()` stops registering a handler and no
//! unit test notices.
//!
//! So this file goes through the real router and asserts, per route, that the
//! path exists (a `401` from the auth extractor, not a `404` from the router)
//! and that it appears in `/api/v1/openapi.json`, which is how a client
//! discovers it. Both hold with **no database**: every route here
//! authenticates first, so an unauthenticated request stops at the auth
//! extractor, and that is precisely the signal wanted.
//!
//! # What is still not proven
//!
//! Three properties have no coverage. They are recorded here rather than in
//! tests because they used to be recorded in three — each `#[ignore]`d, each
//! calling `require_database_url()`, and each with a body that was nothing but
//! a comment describing what it "would assert" (one of them said "stated so the
//! intent survives the skip", which a header does at least as well). Wearing
//! the convention is what made them harmful: `--include-ignored` **selects**
//! them, so CI's `database` job reported three `ok`s for assertions that did
//! not exist. Each needs a registered workspace and seeded history.
//!
//! * Two consecutive pages of `GET /imports` should share no batch id, and the
//!   second should be fetched with `next_cursor` rather than an offset. The
//!   cursor is opaque and signed, so following it is the only way to walk the
//!   list.
//! * A reimport should link to its parent and count recovered rows once: stage
//!   a batch whose file has rows the policy drops; `POST /imports/{id}/reimport`
//!   returns a **child** whose `parent_import_batch_id` is the first;
//!   `rows_recovered_from_parent` equals the parent's `rows_dropped`;
//!   `counts.parse_balances` is true with `rows_recovered_from_parent` **not**
//!   part of that arithmetic, since a recovered row is also a row in the child's
//!   file and counting it twice would inflate the total the CHECK constraints
//!   police; and the child is `awaiting_review` with `has_written_leads` false,
//!   because a recovery writes no leads until confirmed like any other import.
//! * `import_template_name_uidx` is on `(workspace_id, lower(name)) where
//!   deleted_at is null`, so "Vendor weekly" and "vendor WEEKLY" should collide,
//!   a deleted template's name should become free again, and the same name in
//!   another workspace should be fine — rendered as a named field error rather
//!   than a raw database conflict.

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

async fn call(request: Request<Body>) -> StatusCode {
    app()
        .oneshot(request)
        .await
        .expect("the router is infallible")
        .status()
}

fn request(method: &str, path: &str, body: Option<serde_json::Value>) -> Request<Body> {
    let builder = Request::builder().method(method).uri(path);
    match body {
        Some(json) => builder
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_string()))
            .expect("a valid request"),
        None => builder.body(Body::empty()).expect("a valid request"),
    }
}

/// A concrete uuid, so a path parameter parses and the route is exercised
/// rather than rejected by the extractor.
const ID: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";

/// Every route `v1::imports` registers, as `(method, path, has_body)`.
fn wired() -> Vec<(&'static str, String, bool)> {
    vec![
        ("GET", "/api/v1/imports".to_owned(), false),
        ("GET", "/api/v1/imports/drop_reasons".to_owned(), false),
        ("GET", format!("/api/v1/imports/{ID}"), false),
        ("GET", format!("/api/v1/imports/{ID}/rows"), false),
        ("GET", format!("/api/v1/imports/{ID}/tallies"), false),
        ("POST", format!("/api/v1/imports/{ID}/reimport"), true),
        ("GET", "/api/v1/import_templates".to_owned(), false),
        ("POST", "/api/v1/import_templates".to_owned(), true),
        ("GET", format!("/api/v1/import_templates/{ID}"), false),
        ("PATCH", format!("/api/v1/import_templates/{ID}"), true),
        ("DELETE", format!("/api/v1/import_templates/{ID}"), false),
    ]
}

/// The same routes as the OpenAPI document sees them.
const DOCUMENTED: &[(&str, &str)] = &[
    ("get", "/imports"),
    ("get", "/imports/drop_reasons"),
    ("get", "/imports/{id}"),
    ("get", "/imports/{id}/rows"),
    ("get", "/imports/{id}/tallies"),
    ("post", "/imports/{id}/reimport"),
    ("get", "/import_templates"),
    ("post", "/import_templates"),
    ("get", "/import_templates/{id}"),
    ("patch", "/import_templates/{id}"),
    ("delete", "/import_templates/{id}"),
];

#[tokio::test]
async fn every_import_route_is_reachable_through_the_real_router() {
    for (method, path, has_body) in wired() {
        let body = has_body.then(|| serde_json::json!({}));
        let status = call(request(method, &path, body)).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} is not registered — the handler exists and nothing can reach it"
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path} is registered under a different method"
        );
    }
}

#[tokio::test]
async fn every_import_route_is_discoverable_in_the_openapi_document() {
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
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    for (method, path) in DOCUMENTED {
        assert!(
            document["paths"][path][method].is_object(),
            "{method} {path} is missing from openapi.json, so no generated client will have it"
        );
    }
}

/// The static path must not be shadowed by the dynamic one.
///
/// `/imports/drop_reasons` and `/imports/{id}` overlap. axum 0.8 prefers the
/// literal segment, and a regression that reversed it would send every
/// catalogue read into the batch lookup, where it would fail to parse a uuid
/// and answer `404` — a failure that reads as "the catalogue is empty".
#[tokio::test]
async fn the_drop_reason_catalogue_is_not_shadowed_by_the_batch_lookup() {
    let status = call(request("GET", "/api/v1/imports/drop_reasons", None)).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the catalogue route resolved to something other than its own handler"
    );
}

/// The re-import route demands an `Idempotency-Key` **before** it looks
/// anything up.
///
/// The ordering is the point: the key is demanded by an extractor, so a request
/// without one is refused before a database connection is taken. That is what
/// makes the refusal reachable in a test with no database, and it is also what
/// stops a keyless retry from doing half the work first.
#[tokio::test]
async fn reimport_refuses_a_request_with_no_idempotency_key_before_touching_anything() {
    let status = call(request(
        "POST",
        &format!("/api/v1/imports/{ID}/reimport"),
        Some(serde_json::json!({})),
    ))
    .await;
    // Unauthenticated, because auth runs first — which is the correct order.
    // The key check is exercised against a database in
    // `tests/idempotency_routes.rs`, where a caller exists.
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The published contract for the re-import, checked against the annotation.
#[tokio::test]
async fn the_reimport_route_documents_the_child_batch_it_returns() {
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
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    let operation = &document["paths"]["/imports/{id}/reimport"]["post"];
    for code in ["200", "404", "409", "422"] {
        assert!(
            operation["responses"][code].is_object(),
            "the re-import route must document a {code}; a client cannot branch on a status the \
             document does not mention"
        );
    }
}

/// The ledger route documents the filters that make a drop bucket clickable.
#[tokio::test]
async fn the_ledger_route_accepts_the_filters_the_balance_sheet_links_to() {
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
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");

    let parameters = document["paths"]["/imports/{id}/rows"]["get"]["parameters"]
        .as_array()
        .expect("the ledger route declares parameters")
        .iter()
        .filter_map(|parameter| parameter["name"].as_str())
        .collect::<Vec<_>>();

    for expected in ["reason_code", "outcome", "after", "limit"] {
        assert!(
            parameters.contains(&expected),
            "`{expected}` is missing from the ledger route's parameters; without it the balance \
             sheet's buckets have nothing to link to. Found: {parameters:?}"
        );
    }
}
