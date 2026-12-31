//! Request extractors.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2).
//!
//! Everything here rejects with an [`ApiError`], so a malformed request gets
//! the same RFC 9457 problem document as a failed business rule. axum's default
//! rejections are plain text with a different shape, and one endpoint answering
//! in two formats is what makes a client write two parsers.
//!
//! [`ApiError`]: crate::error::ApiError

pub mod idempotency;
pub mod json;
pub mod pagination;

// The workspace-scope extractor that WP-01 stubbed here as `extract::workspace`
// was built in `crate::middleware::tenancy` instead, as `Scoped` and
// `ScopedGuarded`. That is the better home: resolving a workspace requires the
// authenticated principal, so the extractor composes `middleware::auth`'s
// `Authenticated`/`Guarded`, and keeping the auth and tenancy extractors in one
// module is what makes "authenticate, then scope" readable as a single rule.
// The empty stub was deleted rather than left in place so nobody implements the
// same contract a second time.

pub use idempotency::{IdempotencyKey, RequestFingerprint};
pub use json::{Json, ValidJson};
pub use pagination::{Cursor, CursorKey, ListResponse, Order, Pagination, filter_fingerprint};
