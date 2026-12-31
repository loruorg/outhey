//! Use cases: orchestrates `tp-db` and `tp-mail` into the product's services.
//!
//! This is the only layer allowed to combine persistence with mail transport.
//! A repository that opened an SMTP connection, or an SMTP driver that wrote a
//! row, would put the two failure domains that matter most in this product —
//! "did it reach the database" and "did it reach the recipient" — into one
//! function where neither can be reasoned about (design-backend.md §9.4).
//!
//! # What WP-01 built here
//!
//! - [`config`] — [`AppConfig`], the resolved configuration as a value. It
//!   lives here because `tp-api` and `tp-app` both read it and neither may
//!   depend on the binary.
//! - [`ctx`] — [`AppCtx`], the shared context every handler, job and service is
//!   handed, plus [`ctx::Readiness`] behind `/readyz` and [`ctx::BuildInfo`].
//! - [`events`] — the broker-free event bus behind SSE and webhook dispatch.
//! - [`jobs::registry`] — the seam every job handler attaches to, so adding a
//!   job kind never means editing a file another package owns.
//! - [`entitlement`] — the inert, unlimited half of plan gating, which is the
//!   half a self-hosted install runs.
//!
//! Everything else is a stub for a later package.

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

pub mod config;
pub mod ctx;
pub mod entitlement;
pub mod events;
mod workflow_traces;

// ── Registration files, owned by WP-01 forever ──────────────────────────────
pub mod jobs;
pub mod scheduler;
pub mod services;

pub use config::{AppConfig, LogFormat, RunMode};
pub use ctx::{AppCtx, BuildInfo, CtxParts, Readiness};
pub use entitlement::{Allowance, Entitlements};
pub use events::{Bus, EventNotice};
pub use jobs::{JobEnvelope, JobError, JobHandler, JobRegistry};
