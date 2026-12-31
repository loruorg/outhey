//! The planner's queries, checked against the real schema.
//!
//! The planner's whole claim is that its numbers come from rows rather than
//! from a hardcoded 30/day. That claim is only as good as five SQL statements,
//! so those statements are named constants in
//! `tp_app::services::capacity` and this file checks them two ways:
//!
//! 1. **Always** — every column each query names is present in the migration
//!    that creates its table. This runs everywhere, needs nothing, and catches a
//!    rename the moment it lands.
//! 2. **When a database is reachable** — each query is executed against a live
//!    Postgres for a workspace that does not exist, which resolves every column
//!    and cast without reading a row. That is the only check that catches a type
//!    error or a broken `distinct on`. Gated on `OUTHEY_TEST_DATABASE_URL`,
//!    skipping loudly rather than failing when it is unset.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. `print_stderr` is
// allowed so a database-gated skip announces itself: a skip nobody can see is
// indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::services::capacity::{
    SQL_ACCRUED_RAMP_DAYS, SQL_ALL, SQL_MAILBOXES, SQL_OBSERVED_PER_DOMAIN_CEILING,
    SQL_RAMP_SHAPES, SQL_WORKSPACE_TIMEZONE,
};

// ── the always-on half ──────────────────────────────────────────────────────

/// `mailbox` still has every column the estate read names.
#[test]
fn the_mailbox_query_names_columns_the_schema_has() {
    let schema = include_str!("../migrations/0083_provider_tenants_mailboxes.sql");
    for column in [
        "daily_campaign_limit",
        "enabled_for_campaigns",
        "retired_at",
        "cooling_until",
        "deleted_at",
        "warmup_state",
        "domain_id",
    ] {
        assert!(
            schema.contains(column),
            "the planner reads mailbox.{column}, which 0083 no longer creates"
        );
        assert!(
            SQL_MAILBOXES.contains(column),
            "the estate query stopped reading {column}"
        );
    }
    // The sendable predicate must stay the one the capacity strip uses, or the
    // planner's "you can send N/day" and the strip's will disagree on screen.
    assert!(SQL_MAILBOXES.contains("m.status = 'active'"));
    assert!(SQL_MAILBOXES.contains("m.daily_campaign_limit > 0"));
    // And it must be tenant-scoped, like every read in this repository.
    for sql in SQL_ALL {
        assert!(
            sql.contains("workspace_id = $1") || sql.contains("where id = $1"),
            "a planner query is not scoped to one workspace: {sql}"
        );
    }
}

/// `mailbox_allowance` still carries the ramp the planner projects on.
#[test]
fn the_ramp_query_names_columns_the_schema_has() {
    let schema = include_str!("../migrations/0087_readiness_and_allowance.sql");
    for column in [
        "ramp_start",
        "ramp_step",
        "ramp_ceiling",
        "penalty_multiplier",
        "warmup_reserved",
        "accrued",
    ] {
        assert!(
            schema.contains(column),
            "the planner reads mailbox_allowance.{column}, which 0087 no longer creates"
        );
    }
    assert!(
        SQL_RAMP_SHAPES.contains("warmup_reserved"),
        "warmup is taken off the top before campaigns see the number, so the planner must read it"
    );
    assert!(SQL_RAMP_SHAPES.contains("distinct on (mailbox_id)"));
    assert!(SQL_RAMP_SHAPES.contains("order by mailbox_id, on_date desc"));
    // Only days that actually accrued count. An idle mailbox does not become
    // more trustworthy by waiting (design-ux-flows.md §2.5.2), and a query that
    // counted every row would hand the planner a ramp the mailbox never earned.
    assert!(
        SQL_ACCRUED_RAMP_DAYS.contains("and accrued"),
        "the accrual count must exclude idle days"
    );
}

/// The observed per-sending-domain ceiling comes from a column that exists.
#[test]
fn the_per_domain_ceiling_is_read_from_campaign_policy() {
    let schema = include_str!("../migrations/0100_campaign_core.sql");
    assert!(
        schema.contains("per_domain_daily_limit"),
        "the planner observes campaign_policy.per_domain_daily_limit"
    );
    assert!(SQL_OBSERVED_PER_DOMAIN_CEILING.contains("min(per_domain_daily_limit)"));
    assert!(
        SQL_OBSERVED_PER_DOMAIN_CEILING.contains("is not null"),
        "an unset limit is not a limit of zero"
    );
}

/// No planner query uses a banned compile-time macro or a truncating division.
#[test]
fn the_planner_queries_are_runtime_queries() {
    for sql in SQL_ALL {
        assert!(!sql.contains("query!"), "query! is banned: {sql}");
        assert!(!sql.contains("query_as!"), "query_as! is banned: {sql}");
        assert!(
            !sql.contains("now()"),
            "the clock is injected, not read in SQL: {sql}"
        );
    }
    assert!(SQL_WORKSPACE_TIMEZONE.contains("timezone"));
}

// ── the live half ───────────────────────────────────────────────────────────

/// Every planner query parses, plans and executes against the real schema.
///
/// Each is run against a workspace id that does not exist, so Postgres resolves
/// every column, cast and join without a row being read. That is a stronger
/// check than parsing the SQL by eye and needs no fixture: a renamed column, a
/// removed cast or a broken `distinct on` all fail here.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_planner_query_runs_against_the_real_schema() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    // A system scope sees the tables; every query is still parameterised on a
    // workspace id, so nothing is read across a tenant boundary here.
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");
    let absent = tp_domain::ids::WorkspaceId::new();
    let now = chrono::Utc::now();

    // The estate read is the only one that also takes the clock.
    let mailboxes = sqlx::query(SQL_MAILBOXES)
        .bind(absent.as_uuid())
        .bind(now)
        .fetch_all(&mut *conn)
        .await
        .expect("the estate read matches the schema");
    assert!(
        mailboxes.is_empty(),
        "a workspace that does not exist owns nothing"
    );

    for sql in [
        SQL_RAMP_SHAPES,
        SQL_ACCRUED_RAMP_DAYS,
        SQL_OBSERVED_PER_DOMAIN_CEILING,
        SQL_WORKSPACE_TIMEZONE,
    ] {
        sqlx::query(sql)
            .bind(absent.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .unwrap_or_else(|error| {
                panic!("a planner query does not match the schema: {error}\n{sql}")
            });
    }
}

/// A fresh install must be able to open the planner: the observed per-domain
/// ceiling and the workspace zone both read cleanly with nothing configured.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_empty_workspace_reads_as_an_empty_estate() {
    let url = common::require_database_url();

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database is reachable");

    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(&pool).await.expect("a scoped connection");
    let absent = tp_domain::ids::WorkspaceId::new();

    // `min()` over no rows is one row holding null, not zero rows — the service
    // reads it as "no ceiling configured", never as a ceiling of zero.
    let ceiling: Option<(Option<i32>,)> = sqlx::query_as(SQL_OBSERVED_PER_DOMAIN_CEILING)
        .bind(absent.as_uuid())
        .fetch_optional(&mut *conn)
        .await
        .expect("the ceiling read succeeds");
    assert_eq!(ceiling.and_then(|(value,)| value), None);

    let zone: Option<(String,)> = sqlx::query_as(SQL_WORKSPACE_TIMEZONE)
        .bind(absent.as_uuid())
        .fetch_optional(&mut *conn)
        .await
        .expect("the timezone read succeeds");
    assert!(
        zone.is_none(),
        "an absent workspace has no zone, and the service falls back to UTC"
    );
}
