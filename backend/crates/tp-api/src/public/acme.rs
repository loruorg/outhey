//! `/.well-known/acme-challenge/*` for app-managed tracking-domain certificates.
//!
//! Stub created by WP-01 so the module tree is complete and `public/mod.rs`
//! never needs editing (SPEC.md §5.0 rules 1 and 2). Owned by WP-06.

use axum::Router;

use crate::AppState;

/// Routes for this public surface.
pub fn routes() -> Router<AppState> {
    Router::new()
}
