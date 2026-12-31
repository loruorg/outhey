//! Pure domain logic: no I/O, no database, no HTTP, no async runtime.
//!
//! This crate deliberately cannot name `sqlx`, `reqwest`, `tokio` or `hickory`.
//! That is the point: a scheduling or classification decision that quietly does
//! I/O in the middle of an algorithm is the most damaging bug class in this
//! product, and a crate boundary makes it impossible to write.
//!
//! Everything here compiles and tests without a runtime, which keeps
//! `cargo test -p tp-domain` a few-second loop.
//!
//! # What WP-01 built here
//!
//! Three modules, and they are the ones every other package depends on:
//!
//! - [`ids`] — a newtype per concept, each a UUIDv7 minted in Rust so an id
//!   exists before its row is inserted (SPEC.md §7.26).
//! - [`clock`] — the [`Clock`] trait, so the scheduler's "when" is testable.
//! - [`error`] — [`DomainError`] and the JSON-Pointer field errors that travel
//!   from a pure validation rule to the RFC 9457 problem document unchanged.
//!
//! Every other module in the tree is a stub created by WP-01 so that the later
//! packages that own them edit files which already exist, and no two agents
//! ever race on a module-registration file (SPEC.md §5.0 rules 1 and 2).
//!
//! # The `sqlx` feature
//!
//! Off by default. When `tp-db` turns it on, the id newtypes gain
//! `sqlx::Type`/`Encode`/`Decode` so they bind directly into a query. The rule
//! from design-backend.md §2.4 holds: **the feature may only add derives.** A
//! `#[cfg(feature = "sqlx")]` block containing logic means the layering has
//! been broken.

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

pub mod clock;
pub mod error;
pub mod ids;

// ── Stubs owned by later packages ───────────────────────────────────────────
// Declared here, up front and once, so a later package adds its code to a file
// that is already in the module tree rather than editing this file.
pub mod auth;
pub mod backoff;
pub mod bounce;
pub mod capacity;
pub mod deliverability;
pub mod mailbox;
pub mod plan;
pub mod reply;
pub mod rotation;
pub mod schedule;
pub mod sequence;
pub mod smtp;
pub mod suppression;
pub mod validate;
pub mod warmup;

pub use clock::{Clock, SystemClock, TestClock};
pub use error::{DomainError, FieldError, Validate, ValidationErrors};
pub use ids::{RequestId, WorkspaceId};

/// A `Result` whose error is always a pure domain error.
pub type Result<T, E = DomainError> = core::result::Result<T, E>;
