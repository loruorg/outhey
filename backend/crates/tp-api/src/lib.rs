//! HTTP surface: axum routers, DTOs, OpenAPI, webhook dispatch, SSE.
//!
//! Nothing depends on this crate except the binary.
//!
//! # What WP-01 built here
//!
//! The whole edge, and the seams every later package attaches to:
//!
//! - [`error`] — [`ApiError`] and the code catalogue, rendered as RFC 9457
//!   `application/problem+json` with a stable `code`, a `request_id` and
//!   JSON-Pointer field errors.
//! - [`context`] — the per-request task-local that puts the request id on
//!   *every* response, including the ones no handler produced.
//! - [`router`] — the composition root and the middleware stack, in the order
//!   design-backend.md §15.1 fixes.
//! - [`extract`] — JSON with real pointers, keyset pagination with signed
//!   cursors, and the `Idempotency-Key` claim.
//! - [`health`] — `/healthz`, `/readyz`, `/metrics`, `/version`.
//! - [`problems`] — `/problems/{code}`, the target every `type` URI resolves to.
//! - [`openapi`] — the document root and `/api/v1/openapi.json`.
//! - [`v1`] and [`public`] — the route-group registration points, pre-written
//!   with every module so no later package edits a shared file.

#![forbid(unsafe_code)]
// Tests may `expect`, index and panic: an assertion that cannot fail loudly is
// not an assertion. The workspace denies all three in shipping code, which is
// where they matter (SPEC.md §6 / the workspace lint table).
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::float_cmp,
    )
)]

pub mod context;
pub mod error;
pub mod extract;
pub mod health;
pub mod middleware;
pub mod openapi;
pub mod problems;
pub mod router;
pub mod test_support;

// ── Route-group registration, owned by WP-01 forever ────────────────────────
pub mod public;
pub mod sse;
pub mod v1;

use axum::extract::FromRef;
use tp_app::AppCtx;

pub use error::{ApiError, ApiResult, ErrorCode};
pub use health::MetricsRenderer;
pub use openapi::ApiDoc;
pub use router::router;

/// The axum state every route shares.
///
/// One struct rather than four `Extension` layers, so a handler declares what
/// it needs in its signature (`State<AppCtx>`, `State<CursorKey>`) and gets a
/// compile error rather than a runtime `500` when a layer is missing.
#[derive(Clone, Debug)]
pub struct AppState {
    /// Pool, config, clock, readiness, event bus, job registry.
    pub ctx: AppCtx,
    /// The metrics renderer, when this process installed one.
    pub health: health::HealthState,
    /// The key that signs pagination cursors, derived once at startup.
    pub cursor_key: extract::CursorKey,
    /// The OpenAPI document, rendered once at startup.
    pub openapi: openapi::OpenApiDocument,
}

impl FromRef<AppState> for AppCtx {
    fn from_ref(state: &AppState) -> Self {
        state.ctx.clone()
    }
}

impl FromRef<AppState> for health::HealthState {
    fn from_ref(state: &AppState) -> Self {
        state.health.clone()
    }
}

impl FromRef<AppState> for extract::CursorKey {
    fn from_ref(state: &AppState) -> Self {
        state.cursor_key.clone()
    }
}

impl FromRef<AppState> for openapi::OpenApiDocument {
    fn from_ref(state: &AppState) -> Self {
        state.openapi.clone()
    }
}

impl FromRef<AppState> for (AppCtx, health::HealthState) {
    fn from_ref(state: &AppState) -> Self {
        (state.ctx.clone(), state.health.clone())
    }
}
