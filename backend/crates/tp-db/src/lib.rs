//! Persistence: sqlx repositories, the job queue, encryption at rest, migrations.
//!
//! Layering rule: this crate does NOT depend on `tp-mail`. It talks to
//! Postgres and returns values; anything that needs both a database and a mail
//! server is a use case and belongs in `tp-app`.
//!
//! sqlx is used **without** its compile-time-checked macros — runtime
//! `query_as::<_, T>(…)` with `.bind()`, never `query!`/`query_as!` — so
//! `docker build` never needs a live database (design-backend.md §6.1).
//!
//! # What WP-01 built here
//!
//! - [`pool`] — the connection pool, the computed connection budget, and the
//!   `after_connect`/`after_release` hooks that clear the tenancy settings.
//! - [`tx`] — [`WorkspaceScope`], the transaction helpers, and the retry on
//!   serialization failure.
//! - [`migrate`] — the embedded migrations, the advisory-locked runner, and the
//!   startup schema gate.
//! - [`error`] — [`DbError`], with the SQLSTATE classification callers branch on.
//!
//! Everything else in the tree is a stub for a later package.
//!
//! # Tenant isolation, in one paragraph
//!
//! The schema forces row-level security on every workspace-scoped table against
//! a `nobypassrls` application role, and every policy reads
//! `tp_current_workspace()`, which reads the `app.workspace_id` session setting.
//! [`WorkspaceScope`] is the only thing that sets it, [`pool`] clears it on
//! connect and on release, and a connection with no scope applied sees **no**
//! tenant rows because `workspace_id = NULL` is never true. The type-level half
//! of the same boundary is that repository functions take a [`WorkspaceId`] as
//! their first argument after the executor, so a handler cannot fabricate one
//! from user input (design-backend.md §6.5).
//!
//! [`WorkspaceId`]: tp_domain::WorkspaceId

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

pub mod error;
pub mod migrate;
pub mod pool;
pub mod tx;

// ── Stubs owned by later packages ───────────────────────────────────────────
pub mod counters;
pub mod crypto;
pub mod listen;
pub mod queue;
pub mod repo;
pub mod tenancy;

pub use error::{DbError, MigrationError};
pub use migrate::{MigrationReport, assert_compatible};
pub use pool::{
    ConnectionBudget, DatabaseConfig, Roles, budget_for, connect, connect_lazy, size_for,
};
pub use tx::{Actor, WorkspaceScope, scoped_transaction, transaction};

/// A `Result` whose error is always a persistence error.
pub type Result<T, E = DbError> = core::result::Result<T, E>;
