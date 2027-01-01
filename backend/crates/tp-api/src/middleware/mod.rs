//! The middleware stack.
//!
//! Order is load-bearing. This is the exact stack, outermost first
//! (design-backend.md §15.1):
//!
//! ```text
//!  1. NormalizePath           strip a trailing slash before routing
//!  2. SetRequestId            adopt an inbound X-Request-Id or mint a UUIDv7
//!  3. TraceLayer              opens the http.request span; everything below is inside it
//!  4. CatchPanic              MUST be inside Trace, or the 500 has no request id
//!  5. Timeout                 global; long endpoints opt out individually
//!  6. RequestBodyLimit        1 MiB; larger on the documented upload routes
//!  7. Cors                    deny by default; allow-list from TP_CORS_ALLOWED_ORIGINS
//!  8. SetResponseHeaders      security headers (§15.4)
//!  9. Compression             after the headers, so Content-Encoding is not overwritten
//! 10. RateLimit               before auth for anonymous routes, after it for keyed limits
//! 11. Auth                    per-route, not a global layer
//! 12. Tenancy                 per-route
//! 13. Idempotency             per-route, mutating methods only
//! ```
//!
//! Item 4's position is the one people get wrong. `CatchPanic` outside
//! `TraceLayer` produces a 500 with no request id — which is precisely the 500
//! you most want to trace.
//!
//! The composition itself lives in [`crate::router`]; this module holds the
//! pieces.

pub mod body_limit;
pub mod request_id;
pub mod security_headers;

// ── Stubs owned by later packages ───────────────────────────────────────────
pub mod auth;
pub mod cloudflare;
pub mod csrf;
pub mod rate_limit;
pub mod tenancy;
