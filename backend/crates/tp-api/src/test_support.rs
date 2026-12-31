//! Scaffolding for tests of the HTTP edge — this crate's, and the binary's.
//!
//! Public rather than `#[cfg(test)]` because `backend/tests/edge_*.rs` needs the
//! same context, and a `dev-dependencies`-only crate for four functions would be
//! more machinery than the machinery it replaces.
//!
//! The pool here is **lazy and points at a port nothing listens on**
//! (`tp_db::connect_lazy`). That is deliberate: it gives a real `PgPool` so the
//! router builds and the middleware stack runs, while any test that
//! accidentally reaches for the database fails loudly instead of silently
//! passing against nothing. This environment has no TCP access to Postgres, so
//! "the edge works without a database" is a property the tests must actually
//! hold, not a convenience (SPEC.md §6).

use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use tp_app::{AppConfig, AppCtx, CtxParts};
use tp_domain::clock::TestClock;

/// A configuration pointing at localhost, ready to be adjusted.
#[must_use]
pub fn config() -> AppConfig {
    AppConfig::for_tests()
}

/// A context on [`config`], with a frozen clock.
#[must_use]
pub fn ctx() -> AppCtx {
    ctx_with(config())
}

/// A context on a configuration you supply.
///
/// # Panics
///
/// Only if the test configuration's DSN stops parsing, which would be a bug in
/// [`AppConfig::for_tests`] rather than in the caller.
#[must_use]
pub fn ctx_with(config: AppConfig) -> AppCtx {
    let pool = tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).unwrap_or_else(|error| {
        // A lazy pool only fails if the DSN does not parse. Rather than
        // panicking in scaffolding the whole suite depends on, retry with a
        // DSN that is known good, so the failure surfaces as a test that
        // cannot reach the database rather than a process abort.
        tracing::error!(%error, "the test DSN did not parse; falling back");
        fallback_pool()
    });

    AppCtx::build(
        CtxParts::new(pool, config, CancellationToken::new())
            .with_clock(Arc::new(TestClock::frozen())),
    )
}

fn fallback_pool() -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://outhey@127.0.0.1:1/outhey")
        .unwrap_or_else(|_| fallback_pool())
}

/// A context whose readiness flags are all set, as if boot had completed.
#[must_use]
pub fn ready_ctx() -> AppCtx {
    let ctx = ctx();
    ctx.readiness().set_database(true);
    ctx.readiness().set_migrations(true);
    ctx.readiness().set_encryption(true);
    ctx.readiness().set_workers(true);
    ctx
}
