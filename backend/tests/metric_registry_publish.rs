//! The metric registry reaches the database, and `GET /reports/definitions` serves it.
//!
//! # The defect this closes
//!
//! `metric` is the published definition of every number this product reports —
//! one row per metric, each carrying a `definition_hash` over its numerator,
//! denominator, window rule, unit and sample floor. `GET /reports/definitions`
//! serves it under a preamble that reads "these are the exact definitions every
//! number in this workspace is computed from ... every export embeds that hash,
//! so two reports that disagree can be shown to be measuring different things
//! rather than argued about."
//!
//! No migration seeds it, and its only writer —
//! `AnalyticsService::publish_registry` — had no production caller, so on every
//! instance that has ever existed `select count(*) from metric` returned 0 and
//! the endpoint answered with an empty list under that preamble.
//!
//! # Why this file exists next to `analytics_rollup.rs`
//!
//! That file already had `the_metric_registry_publishes_against_the_real_schema`,
//! and it passed throughout — because it calls `repo::upsert_metric` directly.
//! A test that reaches past the unwired layer cannot see that the layer is
//! unwired. This one goes through `TickHandler::run`, the thing the scheduler
//! actually calls, on a scratch database that has only ever been migrated —
//! which is exactly the state in which the registry was empty.
//!
//! Needs a live database and `create database` rights, and is gated on
//! `OUTHEY_TEST_DATABASE_URL`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{Connection as _, PgConnection, Row as _};
use tp_app::scheduler::TickHandler as _;

/// A database created for this test and dropped after it.
struct Scratch {
    /// A DSN pointing at the server, but at the database the caller was given.
    admin_dsn: String,
    /// The scratch database's name.
    name: String,
    /// A DSN pointing at the scratch database.
    dsn: String,
}

impl Scratch {
    /// Create an empty database on the same server, and migrate it.
    async fn create(base: &str) -> Self {
        let (before_query, query) = match base.split_once('?') {
            Some((before, query)) => (before, format!("?{query}")),
            None => (base, String::new()),
        };
        let (prefix, _dbname) = before_query
            .rsplit_once('/')
            .expect("a Postgres DSN carries a database path");
        // A UUIDv7 in simple form: 32 characters, `[0-9a-f]` only, so the name
        // is an identifier by construction.
        let name = format!("tp_metric_{}", common::unique_token());
        let dsn = format!("{prefix}/{name}{query}");

        let mut admin = PgConnection::connect(base)
            .await
            .expect("the test database accepts a connection");
        // AUDIT (`AssertSqlSafe`): one interpolated fragment, `name`, and
        // `CREATE DATABASE` admits no bind parameter for its target, so there
        // is no non-interpolating form of this statement. `name` is the
        // compile-time literal `"tp_metric_"` concatenated with 32 hex
        // characters from `uuid`; no caller supplies any part of it and no
        // input reaches it. Widen this note if the name ever becomes a
        // parameter.
        sqlx::query(sqlx::AssertSqlSafe(format!(r#"create database "{name}""#)))
            .execute(&mut admin)
            .await
            .expect("the test role may create a database; this test needs CREATEDB");
        admin.close().await.ok();

        let scratch = Self {
            admin_dsn: base.to_owned(),
            name,
            dsn,
        };

        let report = tp_db::migrate::run(&secrecy::SecretString::from(scratch.dsn.clone()), None)
            .await
            .expect("every embedded migration applies to an empty database");
        assert!(
            report.applied_now.len() >= tp_db::migrate::embedded_count(),
            "the scratch database was not fully migrated: applied {} of {}",
            report.applied_now.len(),
            tp_db::migrate::embedded_count()
        );

        scratch
    }

    /// Drop it. Best effort: a leaked scratch database is untidy, a panic here
    /// would mask the assertion that actually failed.
    async fn drop_now(self) {
        let Ok(mut admin) = PgConnection::connect(&self.admin_dsn).await else {
            return;
        };
        // AUDIT (`AssertSqlSafe`): same single fragment, same provenance, as
        // the `create database` above.
        let name = &self.name;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"drop database if exists "{name}" with (force)"#
        )))
        .execute(&mut admin)
        .await;
        admin.close().await.ok();
    }
}

/// `select count(*) from metric`, on a connection of its own.
async fn metric_count(dsn: &str) -> i64 {
    let mut conn = PgConnection::connect(dsn)
        .await
        .expect("the scratch database accepts a connection");
    let row = sqlx::query("select count(*) from metric")
        .fetch_one(&mut conn)
        .await
        .expect("counting metric");
    let count = row.get::<i64, _>(0);
    conn.close().await.ok();
    count
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_rollup_tick_publishes_the_registry_a_migration_never_seeds() {
    let scratch = Scratch::create(&common::require_database_url()).await;

    assert_eq!(
        metric_count(&scratch.dsn).await,
        0,
        "no migration seeds `metric`, and this test is worthless if one starts to — \
         seed it there and delete this file rather than relaxing this line"
    );

    let ctx = common::TestCtx::on(scratch.dsn.clone()).build();
    let report = tp_app::jobs::analytics_rollup::AnalyticsRollupTick::default()
        .run(&ctx)
        .await
        .expect("the rollup tick runs against a migrated database")
        .expect("the tick reports what it did");

    let expected = u64::try_from(tp_app::services::analytics::METRICS.len())
        .expect("the compiled metric count fits a u64");
    assert_eq!(
        report["metrics_published"].as_u64(),
        Some(expected),
        "the tick must say how many definitions it published, so a permanently empty \
         registry is visible from `scheduler_tick.last_result`: {report}"
    );

    let published = metric_count(&scratch.dsn).await;
    assert_eq!(
        u64::try_from(published).expect("a count is not negative"),
        expected,
        "every compiled metric must reach the table `GET /reports/definitions` reads"
    );

    // Idempotent: the scheduler runs this every thirty seconds on every node.
    tp_app::jobs::analytics_rollup::AnalyticsRollupTick::default()
        .run(&ctx)
        .await
        .expect("a second tick runs");
    assert_eq!(
        metric_count(&scratch.dsn).await,
        published,
        "publishing is an upsert of a constant; a second tick must not duplicate a row"
    );

    ctx.pool().close().await;
    scratch.drop_now().await;
}
