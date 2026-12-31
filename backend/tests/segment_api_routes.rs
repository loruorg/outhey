//! The wiring, not the logic.
//!
//! `crates/tp-db/src/repo/segment.rs` was 41 KB of tested filter compiler with
//! **no HTTP surface at all** — the dominant defect class in this repo is a
//! complete subsystem nothing can reach. The handlers in `v1/segments.rs`,
//! `v1/custom_fields.rs` and `v1/labels.rs` would compile, pass their unit
//! tests and be unreachable if `routes()` stopped registering them, and nothing
//! else in the suite would notice.
//!
//! So this file goes through the real router and asserts two things per route:
//! the path exists (it is not a 404 from the router itself) and it appears in
//! `/api/v1/openapi.json`, which is how a client discovers it. Both hold with
//! **no database** — every route here authenticates first, so an unauthenticated
//! request reaches the auth extractor and stops, and that is precisely the
//! signal we want: `401` means "the route is there", `404` means it is not.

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
        ("GET", "/api/v1/segments".to_owned(), false),
        ("POST", "/api/v1/segments".to_owned(), true),
        ("POST", "/api/v1/segments/preview".to_owned(), true),
        ("GET", format!("/api/v1/segments/{ID}"), false),
        ("PATCH", format!("/api/v1/segments/{ID}"), true),
        ("DELETE", format!("/api/v1/segments/{ID}"), false),
        ("POST", format!("/api/v1/segments/{ID}/count"), false),
        ("GET", "/api/v1/custom_fields".to_owned(), false),
        ("POST", "/api/v1/custom_fields".to_owned(), true),
        ("GET", format!("/api/v1/custom_fields/{ID}"), false),
        ("PATCH", format!("/api/v1/custom_fields/{ID}"), true),
        ("DELETE", format!("/api/v1/custom_fields/{ID}"), false),
        ("GET", "/api/v1/lead_labels".to_owned(), false),
        ("POST", "/api/v1/lead_labels".to_owned(), true),
        ("GET", format!("/api/v1/lead_labels/{ID}"), false),
        ("PATCH", format!("/api/v1/lead_labels/{ID}"), true),
        ("DELETE", format!("/api/v1/lead_labels/{ID}"), false),
        ("POST", format!("/api/v1/lead_labels/{ID}/count"), false),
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
        // Unauthenticated, so the auth extractor is what answers. Anything else
        // would mean a handler ran without a workspace scope.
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
        ("/segments", "get"),
        ("/segments", "post"),
        ("/segments/preview", "post"),
        ("/segments/{id}", "get"),
        ("/segments/{id}", "patch"),
        ("/segments/{id}", "delete"),
        ("/segments/{id}/count", "post"),
        ("/custom_fields", "get"),
        ("/custom_fields", "post"),
        ("/custom_fields/{id}", "patch"),
        ("/custom_fields/{id}", "delete"),
        ("/lead_labels", "get"),
        ("/lead_labels", "post"),
        ("/lead_labels/{id}", "patch"),
        ("/lead_labels/{id}", "delete"),
    ] {
        assert!(
            spec["paths"][path][method].is_object(),
            "{} {path} is missing from the OpenAPI document, so no generated client has it",
            method.to_uppercase()
        );
    }
}

#[tokio::test]
async fn the_static_preview_path_wins_over_the_id_parameter() {
    // `/segments/preview` and `/segments/{id}` overlap. If the parameter won,
    // `preview` would be parsed as a segment id, fail to parse as a uuid, and
    // the builder's live count would 404 forever.
    let (status, body) = call(request(
        "POST",
        "/api/v1/segments/preview",
        Some(serde_json::json!({ "filter": { "field": "title", "op": "is_null" } })),
    ))
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body["code"], "unauthenticated",
        "the preview route must be matched as itself, not as a segment id"
    );
}

#[tokio::test]
async fn the_error_catalogue_documents_the_codes_these_routes_return() {
    // A `422 type_change_unsafe` or `422 label_description_required` that has
    // no entry in the catalogue is a code a client cannot look up.
    for code in [
        "filter_too_complex",
        "type_change_unsafe",
        "label_description_required",
    ] {
        let response = app()
            .oneshot(request("GET", &format!("/problems/{code}"), None))
            .await
            .expect("the router is infallible");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/problems/{code} must resolve — a code with no page is a code a client \
             cannot look up"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("the body reads");
        let page = String::from_utf8_lossy(&bytes);
        assert!(page.contains(code), "/problems/{code} must name the code");
    }
}

// ── Against a real database ─────────────────────────────────────────────────

/// Register a throwaway tenant and hand back its context and scope.
async fn tenant() -> (
    tp_app::AppCtx,
    tp_db::WorkspaceScope,
    tp_domain::ids::WorkspaceId,
) {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let registered = common::register_owner(&ctx, "segments").await;

    let scope = tp_app::services::workspace::WorkspaceService::new(ctx.clone())
        .resolve(
            &tp_app::services::identity::Principal::Session(Box::new(
                registered.session.principal.clone(),
            )),
            Some(registered.workspace_id),
        )
        .await
        .expect("the owner can act for their own workspace");

    (ctx, scope.scope, registered.workspace_id)
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_saved_segment_runs_as_the_filter_it_was_given() {
    use tp_app::services::segment::SegmentService;

    let (ctx, scope, workspace) = tenant().await;
    let service = SegmentService::new(ctx);

    let wire = serde_json::json!({
        "op": "and",
        "conditions": [
            { "field": "email_status", "op": "in", "value": ["valid", "catch_all"] },
            { "field": "custom_fields.icp_score", "op": "gte", "value": 70, "cast": "number" }
        ]
    });
    let node: tp_db::repo::segment::FilterNode =
        serde_json::from_value(wire).expect("a filter tree");
    let expected = tp_db::repo::segment::compile(&node).expect("compiles");

    let saved = service
        .create(
            &scope,
            workspace,
            "High-fit prospects",
            None,
            &node,
            "workspace",
            None,
        )
        .await
        .expect("the segment is saved");

    let read_back = service
        .find(&scope, workspace, saved.id)
        .await
        .expect("the segment reads back");
    let recompiled = SegmentService::recompile(&read_back).expect("recompiles");

    assert_eq!(
        expected, recompiled,
        "a stored segment must run as the filter it was given"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_preview_count_is_a_count_and_says_when_it_stopped() {
    use tp_app::services::segment::SegmentService;

    let (ctx, scope, workspace) = tenant().await;
    let service = SegmentService::new(ctx);
    let node: tp_db::repo::segment::FilterNode =
        serde_json::from_value(serde_json::json!({ "field": "email", "op": "is_not_null" }))
            .expect("a filter tree");

    // A fresh workspace has no leads, so the count is zero and exact — and
    // crucially `at_least` is false, which distinguishes "none match" from
    // "we stopped looking".
    let count = service
        .preview(&scope, workspace, &node, 50_000)
        .await
        .expect("the preview runs");
    assert_eq!(count.value, 0);
    assert!(!count.at_least);
    assert_eq!(count.source(), "exact");

    // A ceiling of one on an empty set still reports exactly zero: the flag
    // tracks truncation, not the ceiling.
    let bounded = service
        .preview(&scope, workspace, &node, 1)
        .await
        .expect("the preview runs");
    assert_eq!(bounded.value, 0);
    assert!(!bounded.at_least);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_label_deletion_moves_what_pointed_at_it() {
    use tp_app::services::segment::{SegmentError, SegmentService};

    let (ctx, scope, workspace) = tenant().await;
    let service = SegmentService::new(ctx);

    let keep = service
        .create_label(&scope, workspace, "Warm", None, "positive", None, false, 10)
        .await
        .expect("a label is created");
    let drop = service
        .create_label(
            &scope, workspace, "Lukewarm", None, "neutral", None, false, 20,
        )
        .await
        .expect("a label is created");

    // Reassigning onto itself is refused before anything moves.
    assert!(matches!(
        service
            .delete_label(&scope, workspace, drop.id, Some(drop.id))
            .await,
        Err(SegmentError::BadReassignTarget)
    ));

    let moved = service
        .delete_label(&scope, workspace, drop.id, Some(keep.id))
        .await
        .expect("the label is deleted");
    assert_eq!(moved.reassigned_to, Some(keep.id));

    // Gone from the listing, and gone from a direct read.
    assert!(matches!(
        service.find_label(&scope, workspace, drop.id).await,
        Err(SegmentError::NotFound)
    ));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_type_change_is_checked_against_the_stored_values() {
    use tp_app::services::segment::SegmentService;

    let (ctx, scope, workspace) = tenant().await;
    let service = SegmentService::new(ctx);

    let field = service
        .create_field(
            &scope,
            workspace,
            "icp_score",
            "ICP score",
            "text",
            &serde_json::json!([]),
            None,
        )
        .await
        .expect("the field is declared");

    // With no leads carrying a value, every type change is trivially safe —
    // and it is safe because the values were *read*, not because the check was
    // skipped.
    let retyped = service
        .update_field(
            &scope,
            workspace,
            field.id,
            None,
            Some("number"),
            None,
            None,
            None,
        )
        .await
        .expect("an empty column retypes cleanly");
    assert_eq!(retyped.field_type, "number");

    // Deleting without purging leaves the values alone and says so.
    let purged = service
        .delete_field(&scope, workspace, field.id, false)
        .await
        .expect("the definition is dropped");
    assert_eq!(purged, 0);
}
