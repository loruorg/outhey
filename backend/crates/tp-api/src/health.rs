//! `/healthz`, `/readyz`, `/metrics`, `/version`.
//!
//! The distinction between the first two is the one that matters, and getting
//! it wrong causes an outage rather than preventing one:
//!
//! - **`/healthz` is liveness and touches nothing.** No database, no keyring,
//!   no lock. If it consulted Postgres, a five-second Postgres blip would make
//!   every orchestrator kill every healthy process at once, turning a recovered
//!   blip into a restart storm (design-ops-security.md §9.1).
//! - **`/readyz` is readiness and consults everything.** It also goes `503` the
//!   instant a drain begins, *before* connections start being refused, so a load
//!   balancer stops sending traffic while the process can still answer.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use secrecy::ExposeSecret as _;
use tp_app::AppCtx;

use crate::error::{ApiError, ErrorCode};

/// Renders the Prometheus exposition.
///
/// A trait because the recorder lives in the binary — `tp-api` has no reason to
/// depend on a metrics exporter, and the process that installs the recorder is
/// the one that owns it.
pub trait MetricsRenderer: Send + Sync + std::fmt::Debug + 'static {
    /// The current exposition, in Prometheus text format.
    fn render(&self) -> String;
}

/// Everything the health routes need beyond [`AppCtx`].
#[derive(Clone, Debug, Default)]
pub struct HealthState {
    /// `None` when this process installed no recorder.
    pub metrics: Option<Arc<dyn MetricsRenderer>>,
}

/// `GET /healthz` — liveness.
///
/// Constant work, constant answer, never cached.
pub async fn healthz() -> Response {
    (
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(serde_json::json!({ "status": "ok" })),
    )
        .into_response()
}

/// Query parameters for [`readyz`].
#[derive(Debug, Default, serde::Deserialize)]
pub struct ReadyzQuery {
    /// `1` asks for per-subsystem detail. Requires `TP_HEALTH_DETAIL_TOKEN`
    /// when one is configured — the untruncated form names subsystems and is
    /// otherwise free reconnaissance.
    pub detail: Option<String>,
}

/// `GET /readyz` — readiness.
pub async fn readyz(
    State(ctx): State<AppCtx>,
    Query(query): Query<ReadyzQuery>,
    headers: http::HeaderMap,
) -> Response {
    let readiness = ctx.readiness();
    let ready = readiness.is_ready();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let wants_detail = matches!(query.detail.as_deref(), Some("1" | "true"));
    let detail_allowed = match &ctx.config().observability.health_detail_token {
        None => true,
        Some(token) => bearer(&headers).is_some_and(|presented| {
            constant_time_eq(presented.as_bytes(), token.expose_secret().as_bytes())
        }),
    };

    let mut body = serde_json::Map::new();
    body.insert(
        "status".to_owned(),
        if ready {
            "ready".into()
        } else if readiness.is_draining() {
            "draining".into()
        } else {
            "starting".into()
        },
    );

    if wants_detail && detail_allowed {
        let expects_workers = ctx.config().mode.runs_workers();
        if let Ok(checks) = serde_json::to_value(readiness.checks(expects_workers)) {
            body.insert("checks".to_owned(), checks);
        }
        if let Some(age) = readiness.heartbeat_age_seconds(ctx.now()) {
            body.insert("worker_heartbeat_age_seconds".to_owned(), age.into());
        }
        body.insert("uptime_seconds".to_owned(), ctx.uptime_seconds().into());
    }

    let mut response = (
        status,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(serde_json::Value::Object(body)),
    )
        .into_response();

    // A load balancer should retry rather than mark the instance down for good.
    if !ready && let Ok(value) = HeaderValue::from_str("2") {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// `GET /version` — version and commit only.
///
/// Deliberately minimal. A build-info endpoint that lists dependency versions
/// is a gift to a scanner (design-ops-security.md §9.1).
pub async fn version(State(ctx): State<AppCtx>) -> Response {
    let build = ctx.build_info();
    Json(serde_json::json!({
        "version": build.version,
        "git_sha": build.git_sha,
    }))
    .into_response()
}

/// `GET /metrics` — Prometheus exposition.
///
/// Access control, in order:
///
/// 1. `TP_METRICS_TOKEN` set → a matching bearer token is required.
/// 2. Otherwise `TP_METRICS_ENABLED` must be true, or this returns `404` — an
///    endpoint that is switched off should not announce that it exists.
///
/// The **separate** listener on `TP_METRICS_BIND_ADDR` is the deployment this
/// is designed for; mounting it here as well is what makes `/metrics` usable on
/// a single-container install without publishing a second port.
pub async fn metrics(
    State((ctx, health)): State<(AppCtx, HealthState)>,
    headers: http::HeaderMap,
) -> Response {
    let observability = &ctx.config().observability;

    if let Some(token) = &observability.metrics_token {
        let authorized = bearer(&headers).is_some_and(|presented| {
            constant_time_eq(presented.as_bytes(), token.expose_secret().as_bytes())
        });
        if !authorized {
            return ApiError::new(ErrorCode::Unauthenticated)
                .with_header(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"metrics\""),
                )
                .into_response();
        }
    } else if !observability.metrics_enabled {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }

    let Some(renderer) = &health.metrics else {
        return ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "this process installed no metrics recorder",
        )
        .into_response();
    };

    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        renderer.render(),
    )
        .into_response()
}

/// The bearer token from an `Authorization` header.
fn bearer(headers: &http::HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

/// Compare two secrets without leaking their length relationship through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(subtle::ConstantTimeEq::ct_eq(a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn healthz_is_always_ok_and_never_cached() {
        let response = healthz().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[test]
    fn a_bearer_token_is_read_and_anything_else_is_not() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer s3cret"),
        );
        assert_eq!(bearer(&headers), Some("s3cret"));

        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer(&headers), None);

        assert_eq!(bearer(&http::HeaderMap::new()), None);
    }

    #[test]
    fn secret_comparison_rejects_a_prefix_and_a_different_length() {
        assert!(constant_time_eq(b"correct-token", b"correct-token"));
        assert!(!constant_time_eq(b"correct-token", b"correct"));
        assert!(!constant_time_eq(b"correct", b"correct-token"));
        assert!(!constant_time_eq(b"correct-token", b"correct-tokeN"));
    }
}
