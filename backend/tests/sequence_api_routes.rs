//! The wiring, not the logic.
//!
//! `crates/tp-db/src/repo/sequence.rs` was 49 KB of tested queries for the core
//! object of a cold-email product — steps, variants, branches, merge tags,
//! variant assignment — with **no HTTP surface at all**. A sequence could not be
//! created or edited over the API. That is the dominant defect class in this
//! repo: a complete, tested subsystem nothing can reach.
//!
//! So this file goes through the real router and asserts three things: the path
//! exists (it is not a `404` from the router itself), it is registered under the
//! method design-api.md §4.10.10–§4.10.12 gives it, and it appears in
//! `/api/v1/openapi.json`, which is how a client discovers it.
//!
//! All of it holds with **no database**. Every route authenticates first, so an
//! unauthenticated request reaches the auth extractor and stops — and that is
//! exactly the signal: `401` means "the route is there and it is guarded",
//! `404` means it is not there at all.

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

/// Concrete uuids, so a path parameter parses and the route is exercised rather
/// than rejected by the extractor.
const CAMPAIGN: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";
const STEP: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a11";
const VARIANT: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a12";
const VERSION: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a13";
const SUBSEQUENCE: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a14";
const LEAD: &str = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a15";

/// Every route `v1::sequences` registers, as `(method, path, has_body)`.
///
/// Split by area rather than written as one list, so a reader can see at a
/// glance which part of the sequence surface is missing when one of these
/// assertions fires.
fn wired() -> Vec<(&'static str, String, bool)> {
    let mut all = versions_and_tracks();
    all.extend(steps_and_variants());
    all.extend(merge_tags_and_assignments());
    all.extend(subsequences());
    all
}

/// Versions — the immutability story — and the tracks a version holds.
fn versions_and_tracks() -> Vec<(&'static str, String, bool)> {
    vec![
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence"),
            false,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/versions"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/versions"),
            true,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/versions/{VERSION}"),
            false,
        ),
        // Tracks — branching and sub-sequence bodies.
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/tracks"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/tracks"),
            true,
        ),
    ]
}

/// Steps, their delays and kinds, their branch conditions, and their variants.
fn steps_and_variants() -> Vec<(&'static str, String, bool)> {
    vec![
        ("GET", format!("/api/v1/campaigns/{CAMPAIGN}/steps"), false),
        ("POST", format!("/api/v1/campaigns/{CAMPAIGN}/steps"), true),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/reorder"),
            true,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}"),
            false,
        ),
        (
            "PATCH",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}"),
            true,
        ),
        (
            "DELETE",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}"),
            false,
        ),
        // Conditional branching.
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/conditions"),
            false,
        ),
        (
            "PUT",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/conditions"),
            true,
        ),
        // Variants — A/Z testing.
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/variants"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/variants"),
            true,
        ),
        (
            "PATCH",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/variants/{VARIANT}"),
            true,
        ),
        (
            "DELETE",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/variants/{VARIANT}"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/variants/{VARIANT}/toggle"),
            true,
        ),
    ]
}

/// Merge-tag capture and coverage, and the A/Z assignment audit.
fn merge_tags_and_assignments() -> Vec<(&'static str, String, bool)> {
    vec![
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/variables"),
            false,
        ),
        (
            "PUT",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/variables/company_name"),
            true,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/variables/company_name/missing_leads"),
            false,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/coverage"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/sequence/coverage/refresh"),
            true,
        ),
        // Variant assignment: reproducible and auditable.
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/assignments"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/assignments"),
            true,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/assignments/{LEAD}"),
            false,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/steps/{STEP}/assignments/{LEAD}/explain"),
            false,
        ),
    ]
}

/// Sub-sequences and their triggers.
fn subsequences() -> Vec<(&'static str, String, bool)> {
    vec![
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences"),
            true,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}"),
            false,
        ),
        (
            "PATCH",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}"),
            true,
        ),
        (
            "DELETE",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}/pause"),
            false,
        ),
        (
            "POST",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}/resume"),
            false,
        ),
        (
            "GET",
            format!("/api/v1/campaigns/{CAMPAIGN}/subsequences/{SUBSEQUENCE}/triggers"),
            false,
        ),
    ]
}

#[tokio::test]
async fn every_sequence_route_is_reachable_through_the_real_router() {
    for (method, path, has_body) in wired() {
        let body = has_body.then(|| serde_json::json!({}));
        let (status, _) = call(request(method, &path, body)).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} is not registered — the sequence repository exists and nothing \
             can reach it, which is the exact failure this file guards"
        );
        assert_ne!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} {path} is registered under a different method than design-api.md gives it"
        );
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} answered {status} without a credential; a sequence handler must \
             never run before the workspace scope is resolved"
        );
    }
}

#[tokio::test]
async fn the_sequence_surface_reaches_the_openapi_document() {
    let (status, spec) = call(request("GET", "/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);

    for (path, method) in [
        ("/campaigns/{campaign_id}/sequence", "get"),
        ("/campaigns/{campaign_id}/sequence/versions", "get"),
        ("/campaigns/{campaign_id}/sequence/versions", "post"),
        (
            "/campaigns/{campaign_id}/sequence/versions/{version_id}",
            "get",
        ),
        ("/campaigns/{campaign_id}/sequence/tracks", "get"),
        ("/campaigns/{campaign_id}/sequence/tracks", "post"),
        ("/campaigns/{campaign_id}/steps", "get"),
        ("/campaigns/{campaign_id}/steps", "post"),
        ("/campaigns/{campaign_id}/steps/reorder", "post"),
        ("/campaigns/{campaign_id}/steps/{step_id}", "get"),
        ("/campaigns/{campaign_id}/steps/{step_id}", "patch"),
        ("/campaigns/{campaign_id}/steps/{step_id}", "delete"),
        ("/campaigns/{campaign_id}/steps/{step_id}/conditions", "get"),
        ("/campaigns/{campaign_id}/steps/{step_id}/conditions", "put"),
        ("/campaigns/{campaign_id}/steps/{step_id}/variants", "get"),
        ("/campaigns/{campaign_id}/steps/{step_id}/variants", "post"),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}",
            "patch",
        ),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}",
            "delete",
        ),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/variants/{variant_id}/toggle",
            "post",
        ),
        ("/campaigns/{campaign_id}/sequence/variables", "get"),
        (
            "/campaigns/{campaign_id}/sequence/variables/{variable_key}",
            "put",
        ),
        (
            "/campaigns/{campaign_id}/sequence/variables/{variable_key}/missing_leads",
            "get",
        ),
        ("/campaigns/{campaign_id}/sequence/coverage", "get"),
        ("/campaigns/{campaign_id}/sequence/coverage/refresh", "post"),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/assignments",
            "get",
        ),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/assignments",
            "post",
        ),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/assignments/{lead_id}",
            "get",
        ),
        (
            "/campaigns/{campaign_id}/steps/{step_id}/assignments/{lead_id}/explain",
            "get",
        ),
        ("/campaigns/{campaign_id}/subsequences", "get"),
        ("/campaigns/{campaign_id}/subsequences", "post"),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
            "get",
        ),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
            "patch",
        ),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}",
            "delete",
        ),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}/pause",
            "post",
        ),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}/resume",
            "post",
        ),
        (
            "/campaigns/{campaign_id}/subsequences/{subsequence_id}/triggers",
            "get",
        ),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "{} {path} is missing from the OpenAPI document, so no generated client has it",
            method.to_uppercase()
        );
    }
}

#[tokio::test]
async fn publishing_a_draft_stays_where_it_already_lives() {
    // `POST /campaigns/{id}/sequence/publish` belongs to `v1::campaigns`. If a
    // second module ever claimed it, axum would panic on a duplicate route at
    // startup — this asserts it is present exactly once, from wherever it comes.
    let (status, spec) = call(request("GET", "/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        spec["paths"]["/campaigns/{campaign_id}/sequence/publish"]["post"].is_object(),
        "publishing the draft is what makes a version immutable; without it the whole \
         versioning story is unreachable"
    );
}

#[tokio::test]
async fn a_sequence_route_is_not_reachable_under_a_workspace_prefixed_path() {
    // These paths carry no `{workspace_id}` segment on purpose: the workspace
    // comes from `X-Workspace-Id` or from the credential itself. A second,
    // prefixed spelling would be a second tenancy path to get wrong.
    let (status, _) = call(request(
        "GET",
        &format!("/api/v1/workspaces/{CAMPAIGN}/campaigns/{CAMPAIGN}/steps"),
        None,
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
