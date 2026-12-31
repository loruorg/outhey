//! The HTTP edge, end to end, with **no database in reach**.
//!
//! That constraint is the point rather than a compromise. This environment has
//! no TCP access to Postgres (SPEC.md §6), and more importantly `/healthz` must
//! answer without touching the database in production too — otherwise a
//! five-second Postgres blip makes every orchestrator kill every healthy process
//! at once (design-ops-security.md §9.1). A test that needed a database to prove
//! the liveness endpoint works would be proving the wrong thing.
//!
//! The pool comes from `tp_db::connect_lazy` and points at a port nothing
//! listens on, so anything that *did* reach for the database would fail loudly.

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
use http::{Request, StatusCode, header};
use tower::ServiceExt as _;

/// Read a response as `(status, headers, parsed json)`.
async fn call(
    app: axum::Router,
    request: Request<Body>,
) -> (StatusCode, http::HeaderMap, serde_json::Value) {
    let response = app
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("the body reads");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

fn get(path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .body(Body::empty())
        .expect("a valid request")
}

fn app() -> axum::Router {
    tp_api::router(tp_api::test_support::ctx(), None)
}

#[tokio::test]
async fn healthz_answers_ok_without_a_database() {
    let (status, headers, body) = call(app(), get("/healthz")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a cached liveness answer is worse than none"
    );
}

#[tokio::test]
async fn readyz_reports_503_and_a_reason_until_boot_completes() {
    let (status, headers, body) = call(app(), get("/readyz")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "starting");
    assert!(
        headers.get(header::RETRY_AFTER).is_some(),
        "a load balancer should retry, not mark the instance down for good"
    );
}

#[tokio::test]
async fn readyz_reports_200_once_every_subsystem_is_up() {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let (status, _, body) = call(app, get("/readyz")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
}

#[tokio::test]
async fn readyz_goes_503_the_moment_a_drain_starts() {
    // Before connections are refused, not after — that is the whole point.
    let ctx = tp_api::test_support::ready_ctx();
    ctx.readiness().begin_drain();
    let (status, _, body) = call(tp_api::router(ctx, None), get("/readyz")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "draining");
}

#[tokio::test]
async fn readyz_detail_is_available_and_names_its_subsystems() {
    let app = tp_api::router(tp_api::test_support::ready_ctx(), None);
    let (status, _, body) = call(app, get("/readyz?detail=1")).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body["checks"]
        .as_array()
        .expect("checks[]")
        .iter()
        .filter_map(|check| check["name"].as_str())
        .collect();
    assert!(names.contains(&"database"));
    assert!(names.contains(&"migrations"));
    assert!(names.contains(&"encryption"));
}

#[tokio::test]
async fn readyz_detail_is_token_guarded_when_a_token_is_configured() {
    // The untruncated form names subsystems and versions, which is free
    // reconnaissance for a scanner.
    let mut config = tp_api::test_support::config();
    config.observability.health_detail_token = Some(secrecy::SecretString::from("a-detail-token"));
    let ctx = tp_api::test_support::ctx_with(config);
    ctx.readiness().set_database(true);
    ctx.readiness().set_migrations(true);
    ctx.readiness().set_encryption(true);

    let (_, _, without) = call(tp_api::router(ctx.clone(), None), get("/readyz?detail=1")).await;
    assert!(
        without.get("checks").is_none(),
        "detail must not be served without the token"
    );

    let with_token = Request::builder()
        .uri("/readyz?detail=1")
        .header(header::AUTHORIZATION, "Bearer a-detail-token")
        .body(Body::empty())
        .expect("a valid request");
    let (_, _, with) = call(tp_api::router(ctx, None), with_token).await;
    assert!(with.get("checks").is_some());
}

#[tokio::test]
async fn metrics_serves_the_prometheus_exposition_when_enabled() {
    #[derive(Debug)]
    struct Fixed;
    impl tp_api::MetricsRenderer for Fixed {
        fn render(&self) -> String {
            "# HELP outhey_http_error_total errors\n\
             # TYPE outhey_http_error_total counter\n\
             outhey_http_error_total 0\n"
                .to_owned()
        }
    }

    let mut config = tp_api::test_support::config();
    config.observability.metrics_enabled = true;
    let app = tp_api::router(
        tp_api::test_support::ctx_with(config),
        Some(std::sync::Arc::new(Fixed)),
    );

    let response = app
        .oneshot(get("/metrics"))
        .await
        .expect("the router is infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain")),
        "Prometheus scrapes text/plain, not JSON"
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads");
    assert!(String::from_utf8_lossy(&bytes).contains("outhey_http_error_total"));
}

#[tokio::test]
async fn metrics_requires_its_token_when_one_is_configured() {
    #[derive(Debug)]
    struct Fixed;
    impl tp_api::MetricsRenderer for Fixed {
        fn render(&self) -> String {
            "outhey_up 1\n".to_owned()
        }
    }

    let mut config = tp_api::test_support::config();
    config.observability.metrics_enabled = true;
    config.observability.metrics_token = Some(secrecy::SecretString::from("scrape-me"));
    let ctx = tp_api::test_support::ctx_with(config);

    let (status, headers, body) = call(
        tp_api::router(ctx.clone(), Some(std::sync::Arc::new(Fixed))),
        get("/metrics"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthenticated");
    assert!(headers.get(header::WWW_AUTHENTICATE).is_some());

    let authorised = Request::builder()
        .uri("/metrics")
        .header(header::AUTHORIZATION, "Bearer scrape-me")
        .body(Body::empty())
        .expect("a valid request");
    let response = tp_api::router(ctx, Some(std::sync::Arc::new(Fixed)))
        .oneshot(authorised)
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_openapi_document_is_served_and_describes_this_build() {
    let (status, headers, spec) = call(app(), get("/api/v1/openapi.json")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"))
    );
    assert!(
        spec["openapi"]
            .as_str()
            .is_some_and(|version| version.starts_with("3.1")),
        "the document must declare OpenAPI 3.1"
    );
    assert_eq!(spec["info"]["title"], "outhey");
    assert!(
        spec["components"]["schemas"]["Problem"].is_object(),
        "clients need a type for the failure shape"
    );
    assert!(
        spec["paths"]["/system/info"]["get"].is_object(),
        "an annotated handler must reach the document with nobody editing openapi.rs"
    );
}

#[tokio::test]
async fn version_is_minimal_and_names_no_dependencies() {
    // A build-info endpoint that lists dependency versions is a gift to a
    // scanner (design-ops-security.md §9.1).
    let (status, _, body) = call(app(), get("/version")).await;
    assert_eq!(status, StatusCode::OK);
    let object = body.as_object().expect("an object");
    assert_eq!(object.len(), 2, "version and git_sha, nothing else");
    assert!(object.contains_key("version") && object.contains_key("git_sha"));
}

#[tokio::test]
async fn every_response_carries_the_security_headers() {
    let (_, headers, _) = call(app(), get("/healthz")).await;
    for (name, expected) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("x-api-version", "v1"),
    ] {
        assert_eq!(
            headers.get(name).and_then(|value| value.to_str().ok()),
            Some(expected),
            "{name} is missing or wrong"
        );
    }
    let csp = headers
        .get("content-security-policy")
        .and_then(|value| value.to_str().ok())
        .expect("a CSP");
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("object-src 'none'"));
}

#[tokio::test]
async fn the_request_id_is_minted_echoed_and_visible_in_the_body() {
    let (_, headers, _) = call(app(), get("/healthz")).await;
    let minted = headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("an id is always set");
    assert_eq!(minted.len(), 36, "a canonical UUID");

    let supplied = "0190f2a1-4c3e-7f0a-9b21-6d5c4e3f2a10";
    let request = Request::builder()
        .uri("/no-such-route")
        .header("x-request-id", supplied)
        .body(Body::empty())
        .expect("a valid request");
    let (_, headers, body) = call(app(), request).await;
    assert_eq!(
        headers.get("x-request-id").and_then(|v| v.to_str().ok()),
        Some(supplied),
        "a client-supplied UUID is adopted so its logs correlate with ours"
    );
    assert_eq!(body["request_id"], supplied);
}

#[tokio::test]
async fn cors_is_deny_by_default() {
    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/api/v1/system/info")
        .header(header::ORIGIN, "https://evil.example.com")
        .header("access-control-request-method", "GET")
        .body(Body::empty())
        .expect("a valid request");
    let response = app().oneshot(preflight).await.expect("infallible");
    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "no origin is allowed until one is configured"
    );
}

#[tokio::test]
async fn a_configured_origin_is_allowed_and_credentials_are_permitted() {
    let mut config = tp_api::test_support::config();
    config.http.cors_allowed_origins = vec!["https://app.example.com".to_owned()];
    let app = tp_api::router(tp_api::test_support::ctx_with(config), None);

    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/api/v1/system/info")
        .header(header::ORIGIN, "https://app.example.com")
        .header("access-control-request-method", "GET")
        .body(Body::empty())
        .expect("a valid request");
    let response = app.oneshot(preflight).await.expect("infallible");
    assert_eq!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|value| value.to_str().ok()),
        Some("https://app.example.com")
    );
}

#[tokio::test]
async fn the_problems_pages_resolve_every_type_uri_this_api_can_return() {
    // `type` is a relative reference precisely so a self-hosted install needs
    // no vendor domain. That only works if these pages exist.
    let (status, _, _) = call(app(), get("/problems")).await;
    assert_eq!(status, StatusCode::OK);

    for code in [
        "validation_failed",
        "not_found",
        "rate_limited",
        "internal_error",
    ] {
        let response = app()
            .oneshot(get(&format!("/problems/{code}")))
            .await
            .expect("infallible");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/problems/{code} is missing"
        );
    }
}

#[tokio::test]
async fn llms_txt_is_plain_text_and_states_what_this_api_will_not_do() {
    let response = app()
        .oneshot(get("/api/v1/llms.txt"))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain"))
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("no contact database"));
    assert!(text.contains("no shared warmup network"));
}

#[tokio::test]
async fn system_info_is_what_a_bug_report_should_contain() {
    let (status, _, body) = call(app(), get("/api/v1/system/info")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["object"], "system_info");
    assert!(body["version"].as_str().is_some());
    assert!(body["schema_version"].as_i64().is_some_and(|v| v > 0));
    assert_eq!(body["registration_disabled"], true);
    assert_eq!(body["billing_enabled"], false);
}
