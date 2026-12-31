//! The wiring, not the logic.
//!
//! `verification`, `providers` and `provider_tenants` were 505-byte stubs whose
//! tables already existed. The dominant defect class in this repo is a complete
//! subsystem nothing can reach, so this file goes through the real router and
//! asserts, per route, that the path exists and that it appears in
//! `/api/v1/openapi.json` — the two facts that make a handler reachable by a
//! human and by a generated client.
//!
//! Both hold with **no database**: every route here authenticates first, so an
//! unauthenticated request stops at the auth extractor. `401` means "the route
//! is there", `404` means it is not.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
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

/// Every route these three modules register, as `(method, path, has_body)`.
fn wired() -> Vec<(&'static str, String, bool)> {
    vec![
        // Verification
        ("GET", "/api/v1/verification/policy".to_owned(), false),
        ("GET", "/api/v1/verification/pricing".to_owned(), false),
        ("GET", "/api/v1/verification/stats".to_owned(), false),
        ("POST", "/api/v1/verification/check".to_owned(), true),
        ("GET", "/api/v1/verification/results".to_owned(), false),
        ("GET", format!("/api/v1/verification/results/{ID}"), false),
        ("GET", format!("/api/v1/verification/raw/{ID}"), false),
        ("GET", "/api/v1/verification/jobs".to_owned(), false),
        ("POST", "/api/v1/verification/jobs".to_owned(), true),
        ("GET", format!("/api/v1/verification/jobs/{ID}"), false),
        (
            "GET",
            format!("/api/v1/verification/jobs/{ID}/units"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/verification/jobs/{ID}/cancel"),
            false,
        ),
        // The provider registry
        ("GET", "/api/v1/providers".to_owned(), false),
        (
            "GET",
            "/api/v1/providers/verification/zerobounce".to_owned(),
            false,
        ),
        (
            "PUT",
            "/api/v1/providers/verification/zerobounce".to_owned(),
            true,
        ),
        (
            "DELETE",
            "/api/v1/providers/verification/zerobounce".to_owned(),
            false,
        ),
        (
            "POST",
            "/api/v1/providers/verification/zerobounce/test".to_owned(),
            true,
        ),
        // Provider tenants
        ("GET", "/api/v1/provider_tenants".to_owned(), false),
        ("POST", "/api/v1/provider_tenants".to_owned(), true),
        ("GET", format!("/api/v1/provider_tenants/{ID}"), false),
        ("DELETE", format!("/api/v1/provider_tenants/{ID}"), false),
        (
            "GET",
            format!("/api/v1/provider_tenants/{ID}/blast_radius"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/provider_tenants/{ID}/blast_radius_acknowledgement"),
            true,
        ),
        (
            "PUT",
            format!("/api/v1/provider_tenants/{ID}/credentials/oauth_client_secret"),
            true,
        ),
    ]
}

#[tokio::test]
async fn every_route_is_reachable_through_the_real_router() {
    for (method, path, has_body) in wired() {
        let body = has_body.then(|| serde_json::json!({}));
        let (status, _) = call(request(method, &path, body)).await;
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
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} answered {status} without a credential"
        );
    }
}

#[tokio::test]
async fn the_documented_paths_reach_the_openapi_document() {
    let (status, spec) = call(request("GET", "/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);

    for (path, method) in [
        ("/verification/policy", "get"),
        ("/verification/pricing", "get"),
        ("/verification/stats", "get"),
        ("/verification/check", "post"),
        ("/verification/results", "get"),
        ("/verification/results/{id}", "get"),
        ("/verification/raw/{id}", "get"),
        ("/verification/jobs", "get"),
        ("/verification/jobs", "post"),
        ("/verification/jobs/{id}", "get"),
        ("/verification/jobs/{id}/units", "get"),
        ("/verification/jobs/{id}/cancel", "post"),
        ("/providers", "get"),
        ("/providers/{kind}/{provider}", "get"),
        ("/providers/{kind}/{provider}", "put"),
        ("/providers/{kind}/{provider}", "delete"),
        ("/providers/{kind}/{provider}/test", "post"),
        ("/provider_tenants", "get"),
        ("/provider_tenants", "post"),
        ("/provider_tenants/{id}", "get"),
        ("/provider_tenants/{id}", "delete"),
        ("/provider_tenants/{id}/blast_radius", "get"),
        (
            "/provider_tenants/{id}/blast_radius_acknowledgement",
            "post",
        ),
        ("/provider_tenants/{id}/credentials/{purpose}", "put"),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "{} {path} is missing from the OpenAPI document, so no generated client has it",
            method.to_uppercase()
        );
    }
}

#[tokio::test]
async fn the_static_paths_win_over_the_id_parameters() {
    // `/verification/policy`, `/verification/pricing` and `/verification/stats`
    // sit beside `/verification/results/{id}` and `/verification/raw/{id}`. If a
    // parameter won, `policy` would be parsed as a uuid, fail, and the screen
    // that explains what `risky` does would 404 forever.
    for path in [
        "/api/v1/verification/policy",
        "/api/v1/verification/pricing",
        "/api/v1/verification/stats",
    ] {
        let (status, body) = call(request("GET", path, None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            body["code"], "unauthenticated",
            "{path} must be matched as itself, not as a result id"
        );
    }
}

#[tokio::test]
async fn the_error_catalogue_documents_the_codes_these_routes_return() {
    // A `422 provider_unconfigured` or a `410 transcript_expired` that has no
    // entry in the catalogue is a code a client cannot look up.
    for code in [
        "provider_unconfigured",
        "transcript_expired",
        "risk_acknowledgement_required",
        "resource_in_use",
        "invalid_enum_value",
    ] {
        let response = app()
            .oneshot(request("GET", &format!("/problems/{code}"), None))
            .await
            .expect("the router is infallible");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/problems/{code} must resolve — a code with no page is a code a client cannot \
             look up"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("the body reads");
        assert!(
            String::from_utf8_lossy(&bytes).contains(code),
            "/problems/{code} must name the code"
        );
    }
}

#[tokio::test]
async fn the_idempotent_routes_are_documented_as_such() {
    let (_, spec) = call(request("GET", "/api/v1/openapi.json", None)).await;
    // `POST /verification/jobs` spends the operator's money at a third party.
    // design-api.md §1.8 marks it `Idem: req`, and the extractor enforces it;
    // this asserts the route is at least present so the enforcement has
    // something to attach to.
    assert!(spec["paths"]["/verification/jobs"]["post"].is_object());
    assert!(spec["paths"]["/verification/jobs/{id}/cancel"]["post"].is_object());
}
