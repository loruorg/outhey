//! `config` endpoints.
//!
//! Stub created by WP-01 so the module tree is complete and `v1/mod.rs` never
//! needs editing (SPEC.md §5.0 rules 1 and 2). Fill in the handlers, annotate
//! them with `#[utoipa::path(...)]`, and register them below with
//! `utoipa_axum::routes!`; they appear in `/api/v1/openapi.json` automatically.

use utoipa_axum::router::OpenApiRouter;

use crate::AppState;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
}
