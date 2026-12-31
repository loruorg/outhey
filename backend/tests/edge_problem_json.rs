//! RFC 9457 `application/problem+json`, proven on a live router.
//!
//! This file is the definition-of-done evidence for WP-01's error contract:
//! *"a deliberate validation failure returns a well-formed RFC 9457 body with
//! `code`, `request_id` and a JSON-Pointer field error"* (SPEC.md §6).
//!
//! The routes under test are mounted here rather than on the product router
//! because WP-01 owns the *edge*, not any resource — every `/api/v1` module is
//! still a stub for a later package. What is exercised is the real
//! `tp_api::extract::ValidJson` extractor, the real `ApiError`, and the real
//! middleware stack, on a real axum service. When WP-04 and the packages after
//! it mount their handlers, they inherit exactly this behaviour by using the
//! same extractor.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]
use axum::body::Body;
use axum::routing::post;
use http::{Request, StatusCode, header};
use tower::ServiceExt as _;
use tp_api::error::{ApiError, ErrorCode};
use tp_api::extract::ValidJson;
use tp_domain::error::{DomainError, FieldError, Validate, ValidationErrors};

/// A request body with the shape and the rules a real endpoint would have.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignInput {
    name: String,
    daily_limit: u32,
    schedule: Schedule,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    days: Vec<String>,
    start: String,
}

impl Validate for CampaignInput {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.name.trim().is_empty() {
            errors.field("/name", "required", "a name is required");
        }
        if self.daily_limit > 1000 {
            errors.push(
                FieldError::new("/daily_limit", "max_value", "must be <= 1000").with("max", 1000),
            );
        }
        if self.schedule.days.is_empty() {
            errors.field(
                "/schedule/days",
                "required",
                "at least one day must be selected",
            );
        }
        if self.schedule.start.len() != 5 {
            errors.field("/schedule/start", "format", "must be HH:MM");
        }
        errors.into_result()
    }
}

async fn create(ValidJson(input): ValidJson<CampaignInput>) -> String {
    input.name
}

async fn always_conflicts() -> ApiError {
    ApiError::with_detail(
        ErrorCode::CampaignNameTaken,
        "a campaign named \"Q3 agencies\" already exists in this workspace",
    )
}

fn app() -> axum::Router {
    // Merged *beside* the product router rather than added to it: `router()`
    // returns an already-layered service, so a route appended afterwards would
    // sit outside the middleware and lose its request context. The test routes
    // therefore carry the same request-id layer the product routes do, which is
    // what puts `request_id` and `instance` in the problem document.
    let ctx = tp_api::test_support::ctx();
    let under_test = axum::Router::new()
        .route("/test/campaigns", post(create))
        .route("/test/conflict", post(always_conflicts))
        .layer(axum::middleware::from_fn(
            tp_api::middleware::request_id::middleware,
        ));
    tp_api::router(ctx, None).merge(under_test)
}

async fn post_json(path: &str, body: &str) -> (StatusCode, http::HeaderMap, serde_json::Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

const VALID: &str = r#"{"name":"Q3 agencies","daily_limit":50,
                        "schedule":{"days":["mon","tue"],"start":"09:00"}}"#;

#[tokio::test]
async fn a_valid_body_is_accepted() {
    let request = Request::builder()
        .method("POST")
        .uri("/test/campaigns")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(VALID))
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_business_rule_failure_is_a_complete_rfc_9457_document() {
    // THE definition-of-done case.
    let (status, headers, body) = post_json(
        "/test/campaigns",
        r#"{"name":"Q3 agencies","daily_limit":5000,
            "schedule":{"days":[],"start":"09:00"}}"#,
    )
    .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json; charset=utf-8"),
        "the media type is part of the contract"
    );
    assert_eq!(
        headers
            .get(header::CONTENT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
        Some("en")
    );

    // The four standard members.
    assert_eq!(body["type"], "/problems/validation_failed");
    assert_eq!(body["title"], "One or more fields failed validation");
    assert_eq!(body["status"], 422);
    assert_eq!(body["instance"], "/test/campaigns");

    // The three extension members, and only these three beyond the standard set.
    assert_eq!(body["code"], "validation_failed");
    let request_id = body["request_id"].as_str().expect("request_id is present");
    assert_eq!(
        headers.get("x-request-id").and_then(|v| v.to_str().ok()),
        Some(request_id),
        "the body and the header must name the same request"
    );

    // JSON-Pointer field errors, one per broken rule, with their bounds.
    let errors = body["errors"].as_array().expect("errors[] is present");
    assert_eq!(errors.len(), 2);

    let limit = errors
        .iter()
        .find(|entry| entry["pointer"] == "/daily_limit")
        .expect("the daily_limit failure is reported");
    assert_eq!(limit["code"], "max_value");
    assert_eq!(limit["max"], 1000);

    let days = errors
        .iter()
        .find(|entry| entry["pointer"] == "/schedule/days")
        .expect("the nested schedule failure is reported by its full pointer");
    assert_eq!(days["code"], "required");
}

#[tokio::test]
async fn a_missing_nested_field_is_reported_by_its_full_pointer() {
    // The case a prose message cannot express and a client cannot guess.
    let (status, _, body) = post_json(
        "/test/campaigns",
        r#"{"name":"x","daily_limit":50,"schedule":{"days":["mon"]}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["errors"][0]["pointer"], "/schedule/start");
    assert_eq!(body["errors"][0]["code"], "required");
}

#[tokio::test]
async fn a_wrong_type_inside_an_array_carries_its_index() {
    let (_, _, body) = post_json(
        "/test/campaigns",
        r#"{"name":"x","daily_limit":50,"schedule":{"days":["mon",7],"start":"09:00"}}"#,
    )
    .await;
    assert_eq!(body["errors"][0]["pointer"], "/schedule/days/1");
}

#[tokio::test]
async fn an_unknown_field_is_named_rather_than_silently_ignored() {
    // A silently ignored `stauts=active` is a data-loss bug: the caller believes
    // it set something.
    let (status, _, body) = post_json(
        "/test/campaigns",
        r#"{"name":"x","daily_limit":50,"stauts":"active",
            "schedule":{"days":["mon"],"start":"09:00"}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["errors"][0]["pointer"], "/stauts");
    assert_eq!(body["errors"][0]["code"], "unknown_field");
}

#[tokio::test]
async fn broken_json_is_a_400_not_a_422() {
    // "not JSON" and "JSON of the wrong shape" are different mistakes and get
    // different codes.
    let (status, _, body) = post_json("/test/campaigns", "{not json at all").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "malformed_json");
    assert!(body.get("errors").is_none());
    assert!(body["request_id"].as_str().is_some());
}

#[tokio::test]
async fn the_wrong_content_type_is_a_415() {
    let request = Request::builder()
        .method("POST")
        .uri("/test/campaigns")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("name=x"))
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .expect("the body reads");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
    assert_eq!(body["code"], "unsupported_media_type");
}

#[tokio::test]
async fn a_body_with_no_content_type_is_refused_rather_than_assumed() {
    // Assuming JSON is how a cross-origin form POST becomes an API call.
    let request = Request::builder()
        .method("POST")
        .uri("/test/campaigns")
        .body(Body::from(VALID))
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn a_conflict_keeps_its_detail_and_its_stable_code() {
    let (status, _, body) = post_json("/test/conflict", "{}").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "campaign_name_taken");
    assert_eq!(body["type"], "/problems/campaign_name_taken");
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("Q3 agencies")),
        "a 4xx detail may name user data — that is what makes it useful"
    );
}

#[tokio::test]
async fn a_404_is_a_problem_document_too() {
    // Deliberately a path no resource group mounts. This used to point at
    // `/api/v1/campaigns/{id}`, which was unrouted at the time; now that the
    // campaigns surface exists, that path matches a route and correctly answers
    // 401 for an unauthenticated caller. What this test is actually about is the
    // router's *fallback* — an unmatched path must still be problem+json, not an
    // empty body — so it needs a path that genuinely matches nothing.
    let request = Request::builder()
        .uri("/api/v1/no-such-resource-group")
        .body(Body::empty())
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json; charset=utf-8"),
    );
    let bytes = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .expect("the body reads");
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
    assert_eq!(body["code"], "not_found");
    assert!(body["request_id"].as_str().is_some());
}

#[tokio::test]
async fn every_type_uri_a_response_returns_resolves_on_this_instance() {
    // The claim that makes a relative `type` reference legitimate.
    let (_, _, body) = post_json(
        "/test/campaigns",
        r#"{"name":"","daily_limit":1,"schedule":{"days":["mon"],"start":"09:00"}}"#,
    )
    .await;
    let type_uri = body["type"].as_str().expect("a type member");
    assert!(type_uri.starts_with('/'), "{type_uri} must be relative");

    let request = Request::builder()
        .uri(type_uri)
        .body(Body::empty())
        .expect("a valid request");
    let response = app().oneshot(request).await.expect("infallible");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{type_uri} must be served by this instance"
    );
}

#[tokio::test]
async fn error_responses_are_never_cached() {
    // A proxy that remembers a 429 or a 503 turns a transient failure into a
    // lasting one.
    let (_, headers, _) = post_json("/test/campaigns", "{}").await;
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}
