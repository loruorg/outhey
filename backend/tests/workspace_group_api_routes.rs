//! The wiring, not the logic.
//!
//! `0008_tenancy_workspace_group.sql` shipped three tables in the foundation
//! slice and `v1/workspace_groups.rs` was a 517-byte stub for the whole of the
//! project's life, so the agency feature existed everywhere except where a
//! client could reach it. That is this repository's signature defect, and the
//! only thing that keeps it from recurring is a test that fails when a route
//! stops being registered.
//!
//! So this file goes through the real router and asserts two things per route:
//! the path exists (a `404` here comes from the router itself, and means the
//! route is gone) and it appears in `/api/v1/openapi.json`, which is how a
//! client discovers it. Both hold with **no database** — every route
//! authenticates first, so an unauthenticated request stops at the auth
//! extractor, and `401` is exactly the signal we want.

// An integration test is its own crate, so `cfg(test)` is not set here and the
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

/// Concrete uuids, so the path parameters parse and the route is exercised
/// rather than rejected by the extractor.
const GROUP: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";
const WORKSPACE: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11";
const MEMBER: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a12";

/// Every route this module registers, as `(method, path, has_body)`.
fn wired() -> Vec<(&'static str, String, bool)> {
    vec![
        ("GET", "/api/v1/workspace_groups".to_owned(), false),
        ("POST", "/api/v1/workspace_groups".to_owned(), true),
        ("PATCH", format!("/api/v1/workspace_groups/{GROUP}"), true),
        ("DELETE", format!("/api/v1/workspace_groups/{GROUP}"), false),
        (
            "POST",
            format!("/api/v1/workspace_groups/{GROUP}/workspaces"),
            true,
        ),
        (
            "DELETE",
            format!("/api/v1/workspace_groups/{GROUP}/workspaces/{WORKSPACE}"),
            false,
        ),
        (
            "GET",
            format!("/api/v1/workspace_groups/{GROUP}/members"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/workspace_groups/{GROUP}/members"),
            true,
        ),
        (
            "PATCH",
            format!("/api/v1/workspace_groups/{GROUP}/members/{MEMBER}"),
            true,
        ),
        (
            "DELETE",
            format!("/api/v1/workspace_groups/{GROUP}/members/{MEMBER}"),
            false,
        ),
    ]
}

#[tokio::test]
async fn every_workspace_group_route_is_reachable_through_the_real_router() {
    for (method, path, has_body) in wired() {
        let body = has_body.then(|| serde_json::json!({}));
        let (status, payload) = call(request(method, &path, body)).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} is not registered on the router — the agency surface is \
             unreachable again"
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path} exists under a different method: {payload}"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} answered {status} to an unauthenticated request; every group \
             route authenticates first: {payload}"
        );
    }
}

#[tokio::test]
async fn every_workspace_group_route_is_in_the_openapi_document() {
    let (status, document) = call(request("GET", "/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");

    for (path, method) in [
        ("/workspace_groups", "get"),
        ("/workspace_groups", "post"),
        ("/workspace_groups/{id}", "patch"),
        ("/workspace_groups/{id}", "delete"),
        ("/workspace_groups/{id}/workspaces", "post"),
        (
            "/workspace_groups/{id}/workspaces/{sub_workspace_id}",
            "delete",
        ),
        ("/workspace_groups/{id}/members", "get"),
        ("/workspace_groups/{id}/members", "post"),
        ("/workspace_groups/{id}/members/{mid}", "patch"),
        ("/workspace_groups/{id}/members/{mid}", "delete"),
    ] {
        assert!(
            paths
                .get(path)
                .and_then(|entry| entry.get(method))
                .is_some_and(serde_json::Value::is_object),
            "{} {path} is missing from the OpenAPI document, so no generated client can \
             reach it",
            method.to_uppercase()
        );
    }
}

/// A `{workspace_id}` path segment must always name the *acting* workspace.
///
/// `middleware/tenancy.rs::requested_workspace` resolves the tenant from a
/// `{workspace_id}` path segment **before** it reads `X-Workspace-Id` — its
/// documented precedence rule 1 beating rule 2. That is correct for
/// `/workspaces/{workspace_id}`, where the segment is the tenant. It is a live
/// defect anywhere else: a route that uses the name for an *object* silently
/// makes the middleware adopt that object as the caller's tenant, and every
/// workspace-scoped lookup in the handler is then scoped to the wrong tenant.
///
/// That is exactly what broke `DELETE /workspace_groups/{id}/workspaces/{...}`:
/// the tenant became the client workspace being detached, `open_group` searched
/// for a group administered by the client instead of the agency, and the only
/// caller who could legitimately succeed got a `404`. Renaming the parameter
/// fixed it, and this test is what stops the next route reintroducing it.
#[tokio::test]
async fn every_workspace_id_path_segment_names_the_tenant() {
    let (status, document) = call(request("GET", "/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);
    let paths = document["paths"]
        .as_object()
        .expect("the document has paths");

    // Positive control: the convention only means something if the document
    // actually contains the routes that legitimately carry the segment.
    let tenant_routes: Vec<&String> = paths
        .keys()
        .filter(|path| path.starts_with("/workspaces/{workspace_id}"))
        .collect();
    assert!(
        !tenant_routes.is_empty(),
        "no `/workspaces/{{workspace_id}}` route is in the document, so this test is \
         asserting nothing — the document or the filter is wrong, not the convention"
    );

    let offenders: Vec<&String> = paths
        .keys()
        .filter(|path| path.contains("{workspace_id}"))
        .filter(|path| !path.starts_with("/workspaces/{workspace_id}"))
        .collect();
    assert!(
        offenders.is_empty(),
        "these routes use `{{workspace_id}}` for something that is not the acting \
         workspace, so `middleware/tenancy.rs` will silently resolve the tenant to that \
         object and scope the whole handler to the wrong workspace: {offenders:?}. Name \
         the parameter after what it is (`sub_workspace_id`, `target_workspace_id`, …)."
    );
}

#[tokio::test]
async fn the_group_surface_does_not_squat_on_the_intent_signal_paths() {
    // design-api.md §4.22 reserves `/signals` and `/signals/ingest` for
    // bring-your-own intent signals about *leads*. No table backs them yet, so
    // they are not built — and the health-signal surface deliberately lives
    // under `/health_signals` rather than taking a path that means something
    // else. A 404 here is the honest answer for a feature that does not exist;
    // a 401 would mean something had quietly claimed the path.
    let (status, _) = call(request("GET", "/api/v1/signals", None)).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "`/signals` is the intent-signal surface and is not built; nothing may occupy it"
    );
}
