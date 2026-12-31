//! Four inferences about what a failing partition sweep does to its *callers*,
//! converted into observations made through the real types.
//!
//! # Why this file exists
//!
//! Two earlier workflows measured partition-maintenance failure modes at the
//! SQL level and both flagged the same hole in their own work: **nobody drove
//! the real application pool.** Every measurement reached
//! `tp_maintain_partitions` through `psql` or a bare `PgConnection` with the
//! three settings from `crates/tp-db/src/pool.rs` replicated by hand. Every
//! statement below about a *caller* — which `DbError` variant it sees, how many
//! attempts it makes, what it writes down — was read from source and never run.
//!
//! This codebase has form for exactly that gap: 93 unreachable functions, a CI
//! gate that never fired, ~299 database-gated tests that passed without
//! executing. "Read from source" is what each of those looked like until
//! somebody ran them.
//!
//! So: four legs, all through `PgPool`s built by `tp_db::pool`'s own code, all
//! through `AppCtx`, `Scheduler` and `RetentionService` rather than around them.
//!
//! | leg | the inference | what running it showed |
//! |---|---|---|
//! | 1 | the pool sets 30 s / 5 s / 15 s | confirmed, and the first is config-driven |
//! | 2 | `57014` is `DbError::Sql` and is **not** retried | confirmed, one attempt |
//! | 3 | the scheduler records the failure usefully | counter yes, text no — **fixed, and this file now pins the fix** |
//! | 4 | `record_run` writes `retention_run.error` on the failed path | no row was written at all — **fixed, and this file now pins the fix** |
//!
//! # Leg 3 and leg 4 were the divergences. They are now the regression tests
//!
//! This file was written as a *record*, and the record has two halves: what was
//! measured, and what was done about it. Both halves are below, because a file
//! that keeps only the second one loses the reason the first was worth writing.
//!
//! **Leg 3, as measured.** `TickError::from(DbError)` is
//! `TickError::new("database_error", error.to_string())`, and `DbError::Sql`'s
//! `Display` was the fixed string `"database error"` — the `sqlx::Error` is a
//! `#[source]`, and `to_string()` does not walk a source chain. So the
//! `scheduler_tick.last_error` an operator read after a swept statement timeout
//! was `{"code":"database_error","message":"database error"}`: no SQLSTATE, no
//! "timeout", nothing distinguishing it from a server shutdown or a function
//! this schema does not have. The counter moved and the reset worked; the text
//! did not survive.
//!
//! **Leg 3, as fixed.** `DbError::Sql`'s `Display` now carries the SQLSTATE —
//! `database error (SQLSTATE 57014)` — and nothing else from the server. The
//! fix is in the `Display`, not in `TickError::from`, because `TickError::from`
//! is one of at least three sinks that were all rendering the same shadowed
//! string: `job.last_error` through the job handlers' mappers and
//! `retention_run.error` through the retention service are the others, and the
//! retention tick reaches `TickError` through `to_tick_error` rather than
//! through `From` at all — so fixing only the `From` impl would have left the
//! very tick leg 4 is about still recording five useless bytes. `db.message()`
//! is deliberately not included: a SQLSTATE is five characters from a published
//! appendix, whereas server message text carries row values (`Failing row
//! contains (…)`) and this string reaches operator-facing tables from a dozen
//! call sites. The equality assertion below is now on the *improved* string,
//! and is still an equality precisely so that a later edit which widened it to
//! include server text would fail here.
//!
//! **Leg 4, as measured.** `services::retention::record_run` derives `status`
//! from `report.skipped.is_some()` and could only ever write `'succeeded'` or
//! `'skipped'`; `ClassReport` carries no error at all. And in
//! `jobs::retention::sweep`, `drop_expired_partitions(...).await?` propagated
//! before `record_run` was reached. So a hard failure in the partition pass
//! wrote **no `retention_run` row whatsoever** — the `'failed'` status that
//! `0144_retention.sql` permits had no producer in this tree. An operator
//! reading `retention_run` the next morning saw the class's last *successful*
//! run and no evidence that the pass since then blew up.
//!
//! **Leg 4, as fixed.** `RetentionService::record_failure` writes the
//! `'failed'` row, and `sweep` calls it before propagating. The error still
//! reaches the caller unchanged — a `40001` that stopped escaping to the retry
//! loop would be a worse defect than the one being fixed — and the recording
//! runs in its own transaction on a fresh pooled connection, because the
//! failure being recorded has usually just aborted the caller's transaction and
//! a write on that connection would die of `25P02`. The test below asserts the
//! row *and* the still-propagating error *and* both negative controls: a class
//! that succeeds must still write exactly one `'succeeded'` row with a null
//! `error`, and a class that is skipped must still write `'skipped'` with its
//! reason.
//!
//! # Severity, stated once so nobody re-derives it as an outage
//!
//! Neither divergence was an outage. At production settings `lock_timeout`
//! (5 s) is below `statement_timeout` (30 s), so a single contended table
//! raises `55P03`, which `tp_maintain_partitions` contains as a per-table
//! `failed` row — recorded, visible, and the call *succeeds*. Reaching the
//! silent paths above needs a `57014`, which needs enough stacked contended
//! tables to exhaust 30 s, which needs concurrent sweeps, which needs two or
//! more app processes, because the scheduler runs due ticks strictly
//! sequentially. This was a diagnostics gap, and it is fixed as one.
//!
//! # The one place production timing is deliberately not reproduced
//!
//! Production is `statement_timeout` 30 s and `lock_timeout` 5 s, and 5 < 30, so
//! a sweep blocked on **one** table hits `55P03` first — which
//! `tp_maintain_partitions` contains as a per-table `failed` row, so the call
//! *succeeds*. Reaching `57014` at production settings needs the cumulative
//! path an earlier workflow measured (six lock-contended registered tables in
//! one pass, 30 s of held locks on a shared database), which is not something to
//! do to a database ~130 other binaries use.
//!
//! These tests instead configure `DATABASE_STATEMENT_TIMEOUT` **below** the
//! pool's hard-coded 5 s `lock_timeout`, so one blocked probe produces `57014`
//! in about four seconds. The setting is the real one, applied by the real
//! `pool_options` `after_connect` hook, and the error arrives at the real
//! caller by the real route; only the number is smaller. Leg 1 pins the
//! production numbers separately, on a pool with the default configuration, so
//! nothing here is claiming 3 s is what an instance runs with.
//!
//! # Probe tables, never a real retention target
//!
//! Every table this file creates is a throwaway registered probe, dropped before
//! any assertion runs. Leg 3 snapshots `scheduler_tick` in full and restores it,
//! because driving the scheduler is the only way to reach the private
//! `run_one`/`finish` pair and that necessarily writes to the shared row.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. A test may panic:
// an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, PgPool, Row as _};
use tokio_util::sync::CancellationToken;
use tp_app::AppCtx;
use tp_app::scheduler::tick::{PartitionMaintenanceTick, Scheduler, TickRegistry};
use tp_app::services::retention::{FloorBasis, InstanceFloor, RetentionClass, RetentionService};
use tp_db::{DbError, WorkspaceScope};

// AUDIT (`AssertSqlSafe`): every identifier interpolated into SQL in this file
// is one of the `const &'static str` probe names below. Nothing reaching a
// `format!` here comes from a database row, an environment variable or a test
// argument, so there is no string an injection could travel in on. Those names
// are also the only tables this file creates or drops.

/// Leg 2's blocked probe. `_a_` sorts it early in the registry walk.
const MP_BLOCKED: &str = "tpobs_mp_a_blocked";
/// Leg 2's canary, sorting after [`MP_BLOCKED`].
const MP_CANARY: &str = "tpobs_mp_z_canary";
/// Leg 3's blocked probe.
const TICK_BLOCKED: &str = "tpobs_tick_a_blocked";
/// Leg 4's blocked probe.
const RET_BLOCKED: &str = "tpobs_ret_a_blocked";
/// Leg 4's throwaway catalogue row.
///
/// `retention_run.class` is a foreign key onto `retention_class(key)`
/// (`0144_retention.sql`:52), so a run cannot be recorded for a class that is
/// not in the catalogue — which means the *absence* of a row is only evidence
/// if a present catalogue row could have produced one. The `aa_` prefix is
/// load-bearing: `load_classes` is `order by key`, so this sorts before
/// `analytics_fine` and is therefore the **first** `partition_drop` class
/// `sweep` reaches. When it fails, no real class has been touched yet.
const RET_CLASS: &str = "aa_tpobs_ret_probe";

/// A table name deliberately absent from `partition_registry`, for the skipped
/// negative control.
///
/// Never created. `drop_expired_partitions` looks the name up in
/// `partition_registry` and returns "nothing to do, and here is why" before it
/// would touch the table, so the skip is reached without any DDL — which also
/// means this name can never collide with a real target.
const RET_UNREGISTERED: &str = "tpobs_ret_never_registered";

/// The scheduler tick under observation.
const TICK: &str = "partition_maintenance";

/// The statement timeout the failure legs configure, as
/// `DATABASE_STATEMENT_TIMEOUT` would.
///
/// Below the pool's hard-coded 5 s `lock_timeout` so that one blocked probe
/// yields `57014` rather than a contained `55P03`; see the module header. Above
/// the measured cost of a whole-registry sweep — 25 ms on a quiet box, and
/// **3.04 s once at load average 33**, which is why the negative control below
/// is retried rather than taken on trust and why this is 4 s rather than the
/// 3 s it started at. There is no room to go higher: at 5 s the two timeouts
/// tie and the outcome stops being decidable.
const SHORT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(4);

/// Backstop for the blocking session, in case a test panics before releasing.
///
/// Must outlast [`SHORT_STATEMENT_TIMEOUT`]; otherwise kept short, because
/// every other binary's `tp_maintain_partitions` blocks behind this lock for as
/// long as it is held.
const HOLD: Duration = Duration::from_secs(20);

// ─────────────────────────────────────────────────────────────────────────────
// Metrics
// ─────────────────────────────────────────────────────────────────────────────

/// The process-wide Prometheus recorder, installed at most once.
///
/// `outhey_db_tx_retry_total` is the only honest way to count `tx.rs`'s
/// attempts from outside the crate: `MAX_ATTEMPTS` is private, the loop has no
/// other output, and the closure `maintain_partitions` passes is not ours to
/// instrument. Reading the counter is reading the thing `tx.rs` itself
/// increments, once per retry.
fn recorder() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .install_recorder()
            .expect("the test binary installs its Prometheus recorder once")
    })
}

/// The current value of an unlabelled counter, or 0 if it has never moved.
///
/// A counter that was never incremented does not appear in the exposition at
/// all, which is indistinguishable from zero and is treated as zero. **That is
/// exactly why leg 2 runs [`assert_the_retry_counter_can_move`] first**: an
/// unmoved counter and a recorder that was never installed both read 0 here,
/// and only one of them is evidence.
///
/// Parsed as an integer rather than a float on purpose: the Prometheus exporter
/// renders a counter as a whole number, and going through `f64` would need a
/// truncating cast to get back — a cast that would silently turn an
/// unrecognised rendering into a plausible-looking number. If the format ever
/// changes, `parse` fails, this returns 0, and
/// [`assert_the_retry_counter_can_move`] fails loudly on the next line.
fn counter_value(handle: &PrometheusHandle, name: &str) -> u64 {
    handle
        .render()
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == name).then_some(value)
        })
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Prove, before measuring a zero, that a non-zero could have been seen.
///
/// The load-bearing assertion in leg 2 is that
/// `outhey_db_tx_retry_total` does **not** move. A recorder that failed to
/// install, a counter renamed in `tx.rs`, or an exposition line this file's
/// parser does not understand would each produce the same reassuring 0 — the
/// "`ok. 0 passed; 0 filtered out`" failure mode, in metric form.
///
/// So: run a transaction that is retryable every time and therefore *must*
/// exhaust the loop, and check the counter moved by 2 (three attempts, two
/// retries). Nothing touches a table; the closure fails before issuing a
/// statement, so the three transactions are `BEGIN`/`ROLLBACK` pairs.
///
/// Returns the counter's value afterwards, which is leg 2's baseline.
async fn assert_the_retry_counter_can_move(pool: &PgPool, handle: &PrometheusHandle) -> u64 {
    let before = counter_value(handle, "outhey_db_tx_retry_total");
    let outcome: Result<(), DbError> = tp_db::transaction(pool, move |_conn| {
        Box::pin(async move {
            Err(DbError::Serialization {
                sqlstate: "40001".to_owned(),
            })
        })
    })
    .await;
    let after = counter_value(handle, "outhey_db_tx_retry_total");
    assert!(
        outcome.is_err(),
        "a closure that always fails cannot commit"
    );
    assert_eq!(
        after - before,
        2,
        "positive control for the instrument itself: three attempts must be \
         visible as two retries on `outhey_db_tx_retry_total`. If this is 0 \
         the recorder is not installed, the counter has been renamed, or \
         `counter_value` cannot parse the exposition — and leg 2's assertion \
         that the counter did not move would be measuring nothing"
    );
    after
}

// ─────────────────────────────────────────────────────────────────────────────
// Probe fixtures
// ─────────────────────────────────────────────────────────────────────────────

async fn register_probe(pool: &PgPool, table: &str) {
    // `create_ahead` is 1 — the registry's own CHECK requires at least 1 — and
    // `create_behind` is 0, so the first `create table … partition of` the loop
    // reaches for this parent is the one that blocks.
    //
    // No PRIMARY KEY: PostgreSQL requires a unique constraint on a partitioned
    // table to include every partitioning column, and `id` alone does not.
    sqlx::query(AssertSqlSafe(format!(
        "create table {table} (id uuid not null, at timestamptz not null) \
         partition by range (at)"
    )))
    .execute(pool)
    .await
    .expect("the probe parent is created");

    sqlx::query(
        "insert into partition_registry \
             (table_name, key_column, key_type, interval_kind, create_ahead, create_behind) \
         values ($1, 'at', 'timestamptz', 'month', 1, 0)",
    )
    .bind(table)
    .execute(pool)
    .await
    .expect("the probe is registered");
}

async fn drop_probe(pool: &PgPool, table: &str) {
    let _ = sqlx::query("delete from partition_registry where table_name = $1")
        .bind(table)
        .execute(pool)
        .await;
    let _ = sqlx::query(AssertSqlSafe(format!(
        "drop table if exists {table} cascade"
    )))
    .execute(pool)
    .await;
}

/// How many partitions a parent has.
///
/// State, not narration: true regardless of which process's pass created them.
async fn partition_count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(
        "select count(*) from pg_inherits inh \
           join pg_class c on c.oid = inh.inhrelid \
          where inh.inhparent = to_regclass($1)",
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .expect("the partition count reads")
}

/// A session holding `access exclusive` on a probe parent.
///
/// [`Blocker::release`] is not optional politeness: cleanup runs `drop table`,
/// which needs the same lock. `release` waits for the rollback and the close to
/// have actually happened, so a merely-dropped task cannot leave a registered
/// table locked on a shared database.
struct Blocker {
    release: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
}

impl Blocker {
    async fn release(self) {
        let _ = self.release.send(());
        let _ = self.handle.await;
    }
}

/// Open a session holding `access exclusive` on `table`, returning once the
/// lock is genuinely held so the caller cannot race it.
async fn hold_access_exclusive(url: &str, table: &'static str) -> Blocker {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let url = url.to_owned();

    let handle = tokio::spawn(async move {
        let mut conn = PgConnection::connect(&url)
            .await
            .expect("the blocking session connects");
        conn.execute("begin").await.expect("the blocker opens a tx");
        conn.execute(AssertSqlSafe(format!(
            "lock table {table} in access exclusive mode"
        )))
        .await
        .expect("the blocker takes the lock");
        let _ = ready_tx.send(());
        let _ = tokio::time::timeout(HOLD, release_rx).await;
        let _ = conn.execute("rollback").await;
        let _ = conn.close().await;
    });

    ready_rx.await.expect("the blocking session takes its lock");
    Blocker {
        release: release_tx,
        handle,
    }
}

/// The SQLSTATE inside a `DbError`, when it wrapped a database error.
///
/// Reaches through `#[source]`, which is the only place `DbError::Sql` keeps it
/// — and the fact that it is only there rather than in the `Display` is itself
/// one of this file's findings.
fn sqlstate_of(error: &DbError) -> Option<String> {
    let DbError::Sql(inner) = error else {
        return None;
    };
    inner
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned)
}

/// A context on the real database with the app's own pool code and a chosen
/// statement timeout.
fn ctx_with_statement_timeout(url: &str, timeout: Duration) -> AppCtx {
    common::TestCtx::on(url.to_owned())
        .with_system_clock()
        .with_config(|config| config.database.statement_timeout = timeout)
        .build()
}

// ═════════════════════════════════════════════════════════════════════════════
// Leg 1 — the pool's three settings, read off a pooled connection
// ═════════════════════════════════════════════════════════════════════════════

/// Everyone has been replicating `pool.rs`'s three settings by hand. Read them
/// off a connection the app's own pool built.
///
/// Both legs matter. The default-configuration leg pins the production numbers
/// (30 s / 5 s / 15 s) that every timing conclusion on the board rests on. The
/// second leg changes `DATABASE_STATEMENT_TIMEOUT` and shows the connection
/// follows it — which is what makes the 3 s used by the failure tests in this
/// file the *same mechanism* as production rather than a different one, and
/// which a test that only checked the defaults could not distinguish from three
/// hard-coded literals.
#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_pooled_connection_carries_the_three_documented_timeouts() {
    let url = common::require_database_url();

    // The harness's default context: `AppConfig::for_tests` leaves
    // `statement_timeout` at 30 s, the same value `src/config/args.rs`'s
    // `DATABASE_STATEMENT_TIMEOUT` defaults to.
    let ctx = common::TestCtx::on(url.clone()).with_system_clock().build();
    let configured = ctx.config().database.statement_timeout;

    let scope = WorkspaceScope::system();
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .expect("the app pool hands out a connection");
    let statement: String = sqlx::query_scalar("show statement_timeout")
        .fetch_one(&mut *conn)
        .await
        .expect("statement_timeout reads");
    let lock: String = sqlx::query_scalar("show lock_timeout")
        .fetch_one(&mut *conn)
        .await
        .expect("lock_timeout reads");
    let idle: String = sqlx::query_scalar("show idle_in_transaction_session_timeout")
        .fetch_one(&mut *conn)
        .await
        .expect("idle_in_transaction_session_timeout reads");
    drop(conn);

    // The control: the same pool code, one setting different.
    let short_ctx = ctx_with_statement_timeout(&url, SHORT_STATEMENT_TIMEOUT);
    let mut short_conn = scope
        .acquire(short_ctx.pool())
        .await
        .expect("the short-timeout pool hands out a connection");
    let short_statement: String = sqlx::query_scalar("show statement_timeout")
        .fetch_one(&mut *short_conn)
        .await
        .expect("statement_timeout reads on the short pool");
    let short_lock: String = sqlx::query_scalar("show lock_timeout")
        .fetch_one(&mut *short_conn)
        .await
        .expect("lock_timeout reads on the short pool");
    drop(short_conn);

    // ── assertions ──────────────────────────────────────────────────────────

    assert_eq!(
        configured,
        Duration::from_secs(30),
        "the fixture must be pinning the production default. `src/config/args.rs` \
         gives DATABASE_STATEMENT_TIMEOUT `default_value = \"30s\"`; if this \
         differs, the assertion below is measuring the harness rather than the \
         product"
    );
    assert_eq!(
        (statement.as_str(), lock.as_str(), idle.as_str()),
        ("30s", "5s", "15s"),
        "a connection from a pool built by `tp_db::pool` must carry the three \
         settings `pool_options`'s `after_connect` hook sets. Every timing \
         conclusion recorded about partition maintenance assumes exactly these \
         numbers and every one of them replicated the settings by hand; if this \
         line fails, all of them need revisiting"
    );
    // Derived from the constant, not spelled out, so that retuning the failure
    // legs' budget cannot leave this leg asserting a number nothing uses.
    let expected_short = format!("{}s", SHORT_STATEMENT_TIMEOUT.as_secs());
    assert_eq!(
        short_statement, expected_short,
        "`statement_timeout` must follow `DatabaseConfig::statement_timeout` \
         rather than being a literal in the hook. Without this, the \
         {SHORT_STATEMENT_TIMEOUT:?} used by the failure legs in this file would \
         be a different mechanism from the 30 s production runs on"
    );
    assert_eq!(
        short_lock, "5s",
        "`lock_timeout` is hard-coded at 5 s in `pool_options` and must not move \
         with the statement timeout — the ordering of those two numbers is what \
         decides whether a blocked sweep is contained (55P03) or escapes (57014)"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Leg 2 — 57014 through `maintain_partitions` on a real pool
// ═════════════════════════════════════════════════════════════════════════════

/// `57014` reaches `queue::maintain_partitions` as `DbError::Sql`, and
/// `scoped_transaction` makes exactly one attempt.
///
/// The variant matters because it is what every classifier downstream keys on:
/// `is_retryable_serialization` is false, so the transaction is not re-run;
/// `is_unavailable` is false, so the HTTP edge would render 500 rather than
/// 503. All of that was inferred from `error.rs:323`'s `_ => Self::Sql(error)`
/// arm and none of it had been executed.
///
/// The attempt count is the load-bearing half. `maintain_partitions` moved
/// inside `scoped_transaction` for `40001`/`40P01`, and a sweep costs a full
/// registry pass per attempt; if `57014` were ever classified as retryable, one
/// timed-out tick would silently become three, each burning the whole
/// statement budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_swept_statement_timeout_reaches_maintain_partitions_as_sql_and_is_not_retried() {
    let url = common::require_database_url();
    let fixture = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = ctx_with_statement_timeout(&url, SHORT_STATEMENT_TIMEOUT);
    let handle = recorder();

    // NEGATIVE CONTROL, unblocked, through the same pool at the same budget.
    // If an unblocked sweep cannot finish inside the budget then the blocked
    // run below proves nothing about locks — it would only mean the sweep is
    // too slow on this box.
    //
    // Retried up to three times because this database is shared with ~130 other
    // binaries and the box it runs on reaches load average 40. One slow pass is
    // the neighbours; three consecutive slow passes mean the measurement is not
    // available right now, and the test says so instead of reporting a number
    // it cannot stand behind.
    //
    // Re-planted before every attempt: a successful pass creates both probes'
    // partitions, and `tp_maintain_partitions` skips a parent with nothing
    // outstanding *without touching it* — so a second attempt against
    // already-maintained probes would neither block nor be representative.
    let mut control_attempts: Vec<String> = Vec::new();
    let mut control_ok = false;
    for _ in 0..3_u32 {
        drop_probe(&fixture, MP_BLOCKED).await;
        drop_probe(&fixture, MP_CANARY).await;
        register_probe(&fixture, MP_BLOCKED).await;
        register_probe(&fixture, MP_CANARY).await;

        let began = std::time::Instant::now();
        let outcome = tp_db::queue::maintain_partitions(ctx.pool(), ctx.now()).await;
        let took = began.elapsed();
        control_ok = outcome.is_ok();
        control_attempts.push(format!("{took:?} ok={control_ok}"));
        if control_ok {
            break;
        }
    }

    // Re-plant once more, so the blocked run below has work outstanding.
    drop_probe(&fixture, MP_BLOCKED).await;
    drop_probe(&fixture, MP_CANARY).await;
    register_probe(&fixture, MP_BLOCKED).await;
    register_probe(&fixture, MP_CANARY).await;

    let blocker = hold_access_exclusive(&url, MP_BLOCKED).await;

    let retries_before = assert_the_retry_counter_can_move(ctx.pool(), handle).await;
    let began = std::time::Instant::now();
    let blocked = tp_db::queue::maintain_partitions(ctx.pool(), ctx.now()).await;
    let elapsed = began.elapsed();
    let retries_after = counter_value(handle, "outhey_db_tx_retry_total");

    let sqlstate = blocked.as_ref().err().and_then(sqlstate_of);
    let variant = format!("{:?}", blocked.as_ref().err());
    let display = blocked.as_ref().err().map(std::string::ToString::to_string);
    let retryable = blocked
        .as_ref()
        .err()
        .is_some_and(DbError::is_retryable_serialization);
    let lock_timeout = blocked.as_ref().err().is_some_and(DbError::is_lock_timeout);
    let unavailable = blocked.as_ref().err().is_some_and(DbError::is_unavailable);
    let is_sql = matches!(blocked.as_ref().err(), Some(DbError::Sql(_)));

    let left_behind = partition_count(&fixture, MP_BLOCKED).await;

    blocker.release().await;
    drop_probe(&fixture, MP_BLOCKED).await;
    drop_probe(&fixture, MP_CANARY).await;

    // ── assertions, after cleanup ───────────────────────────────────────────

    assert!(
        control_ok,
        "negative control: with nothing blocking it the sweep must finish inside \
         {SHORT_STATEMENT_TIMEOUT:?} through the real pool at least once in three \
         tries, or the blocked run is measuring box speed rather than the lock. \
         Attempts: {control_attempts:?}"
    );

    assert_eq!(
        sqlstate.as_deref(),
        Some("57014"),
        "the blocked sweep must have timed out rather than failed some other \
         way. Error was {variant}"
    );

    // The sharp discriminator, and the reason the control above is allowed to
    // be a best-of-three. PostgreSQL puts the failing statement in the error's
    // `WHERE` context, so a timeout that fired while the sweep was blocked on
    // *this probe's* `create table … partition of` is distinguishable from a
    // timeout that fired because the box was slow somewhere else in the
    // registry walk. Only the first one is evidence about locks.
    assert!(
        variant.contains(MP_BLOCKED),
        "the timeout must have fired on the blocked probe, not somewhere else in \
         the registry walk; PostgreSQL names the statement in the error's WHERE \
         context. Error was {variant}"
    );

    assert!(
        is_sql,
        "`57014` has no arm in `DbError::from(sqlx::Error)` and must fall to \
         `_ => Self::Sql(error)` (error.rs:323). Got {variant}"
    );
    assert!(
        !retryable,
        "`DbError::Sql` must not classify as retryable serialization — if it \
         did, `scoped_transaction` would re-run a whole registry sweep three \
         times for a timeout that will recur identically"
    );
    assert!(
        !lock_timeout && !unavailable,
        "a statement timeout is neither `LockTimeout` (55P03, which the sweep \
         contains) nor an unavailable database; misclassifying it as the latter \
         would turn a 500 into a 503 with a Retry-After. Got {variant}"
    );

    assert_eq!(
        retries_after - retries_before,
        0,
        "`outhey_db_tx_retry_total` must not move: the retry arm in \
         `tx::scoped_transaction` is guarded by \
         `error.is_retryable_serialization()`, so a `Sql` error takes the plain \
         `Err` arm on the first attempt. A delta of 2 would mean three sweeps \
         were attempted"
    );
    assert!(
        elapsed < SHORT_STATEMENT_TIMEOUT * 2,
        "an independent read of the same fact: one attempt costs about one \
         statement budget ({SHORT_STATEMENT_TIMEOUT:?}); three would cost about \
         three. The call took {elapsed:?}"
    );

    // Was `Some("database error")`, pinned as the divergence. `DbError::Sql`'s
    // `Display` now reaches through the `#[source]` for the SQLSTATE, which is
    // the whole of leg 3's fix. Still an equality, and still the tripwire it
    // always was — only now it fires on text getting *longer* than a SQLSTATE,
    // which is the direction that leaks: `db.message()` puts row values
    // (`Failing row contains (…)`) into a string that a dozen call sites write
    // into operator-facing tables.
    assert_eq!(
        display.as_deref(),
        Some("database error (SQLSTATE 57014)"),
        "the operator-facing text must name the SQLSTATE and must consist of \
         nothing but the SQLSTATE. If this fails with a longer string, check \
         what was added: a five-character code from the PostgreSQL appendix is \
         safe to record anywhere, and server-supplied message or detail text is \
         not"
    );

    assert_eq!(
        left_behind, 0,
        "the timed-out pass must leave nothing behind: the error aborts the \
         transaction, so the DDL of every table the sweep had already finished \
         is rolled back with it. Got {left_behind} partitions on {MP_BLOCKED}"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Leg 3 — the `partition_maintenance` tick itself
// ═════════════════════════════════════════════════════════════════════════════

/// Every column of one `scheduler_tick` row, so the shared table can be put
/// back exactly as it was found.
#[derive(Debug, Clone, sqlx::FromRow)]
struct TickRow {
    name: String,
    enabled: bool,
    next_run_at: DateTime<Utc>,
    last_started_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    last_duration_ms: Option<i32>,
    consecutive_failures: i32,
    last_error: Option<serde_json::Value>,
    updated_at: DateTime<Utc>,
}

async fn snapshot_ticks(pool: &PgPool) -> Vec<TickRow> {
    sqlx::query_as::<_, TickRow>(
        "select name, enabled, next_run_at, last_started_at, last_success_at, \
                last_duration_ms, consecutive_failures, last_error, updated_at \
           from scheduler_tick order by name",
    )
    .fetch_all(pool)
    .await
    .expect("scheduler_tick reads")
}

async fn restore_ticks(pool: &PgPool, rows: &[TickRow]) {
    for row in rows {
        let _ = sqlx::query(
            "update scheduler_tick \
                set enabled = $2, next_run_at = $3, last_started_at = $4, \
                    last_success_at = $5, last_duration_ms = $6, \
                    consecutive_failures = $7, last_error = $8, updated_at = $9 \
              where name = $1",
        )
        .bind(&row.name)
        .bind(row.enabled)
        .bind(row.next_run_at)
        .bind(row.last_started_at)
        .bind(row.last_success_at)
        .bind(row.last_duration_ms)
        .bind(row.consecutive_failures)
        .bind(&row.last_error)
        .bind(row.updated_at)
        .execute(pool)
        .await;
    }
}

async fn read_tick(pool: &PgPool) -> TickRow {
    sqlx::query_as::<_, TickRow>(
        "select name, enabled, next_run_at, last_started_at, last_success_at, \
                last_duration_ms, consecutive_failures, last_error, updated_at \
           from scheduler_tick where name = $1",
    )
    .bind(TICK)
    .fetch_one(pool)
    .await
    .expect("the partition_maintenance row reads")
}

/// Park every tick but ours an hour into the future, and make ours due now.
///
/// The scheduler's `due_ticks` reads **every** enabled, due row, and a registry
/// with one handler `postpone`s the rest — a write to eighteen shared rows per
/// scan. Parking them means the loop under test finds exactly one row and
/// touches exactly one row.
async fn arm_only_our_tick(pool: &PgPool) {
    sqlx::query(
        "update scheduler_tick \
            set next_run_at = now() + interval '1 hour' where name <> $1",
    )
    .bind(TICK)
    .execute(pool)
    .await
    .expect("the other ticks are parked");
}

/// Make our tick due and give it a known, non-zero failure baseline.
///
/// The baseline is 4 rather than 0 on purpose: `consecutive_failures = case
/// when $3 then 0 else consecutive_failures + 1 end` and a hypothetical
/// `consecutive_failures = 1` are indistinguishable from a zero baseline, and
/// only the first of them tells an operator how long something has been broken.
async fn arm_failure_baseline(pool: &PgPool) {
    sqlx::query(
        "update scheduler_tick \
            set next_run_at = now() - interval '1 second', consecutive_failures = 4, \
                last_error = null, last_started_at = null, last_success_at = null, \
                last_duration_ms = null \
          where name = $1",
    )
    .bind(TICK)
    .execute(pool)
    .await
    .expect("the tick is armed");
}

async fn make_due(pool: &PgPool) {
    sqlx::query(
        "update scheduler_tick set next_run_at = now() - interval '1 second' where name = $1",
    )
    .bind(TICK)
    .execute(pool)
    .await
    .expect("the tick is made due");
}

/// Run the scheduler with only [`PartitionMaintenanceTick`] registered until
/// `done` says the row reached the state we are waiting for, then stop it.
///
/// This drives `Scheduler::run` — the real loop, the real advisory lock, the
/// real re-check on the locked session, the real `finish` — because `run_one`
/// and `finish` are private and reaching them any other way would be testing a
/// copy of the scheduler rather than the scheduler.
async fn run_tick_until(pool: &PgPool, ctx: &AppCtx, done: impl Fn(&TickRow) -> bool) -> TickRow {
    let shutdown = CancellationToken::new();
    let registry = TickRegistry::new()
        .with(Arc::new(PartitionMaintenanceTick))
        .expect("one handler cannot collide");
    let scheduler = Scheduler::new(ctx.clone(), registry, shutdown.clone());
    let task = tokio::spawn(async move { scheduler.run().await });

    let deadline = std::time::Instant::now() + Duration::from_mins(1);
    let observed = loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let row = read_tick(pool).await;
        if done(&row) {
            break row;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the `{TICK}` tick did not reach the expected state within a minute; last \
             row was {row:?}"
        );
    };

    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(20), task).await;
    observed
}

/// The scheduler records a failed sweep, and a later success clears it.
///
/// Three separate claims, all previously read from `scheduler/tick.rs:404` and
/// never run: that `consecutive_failures` *increments* rather than being set,
/// that `last_error` is written, and that the `case when $3 then 0` reset
/// actually fires on a subsequent success.
///
/// The first and third held. The second held only in the weakest possible
/// sense — the recorded message was the fixed string `"database error"` for
/// every possible database failure — and the assertion below now pins the fix
/// for that: the message carries the SQLSTATE and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_partition_maintenance_tick_records_a_failure_and_a_later_success_resets_it() {
    let url = common::require_database_url();
    let fixture = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    let original = snapshot_ticks(&fixture).await;
    assert!(
        original.iter().any(|row| row.name == TICK),
        "`{TICK}` must be seeded in scheduler_tick (0061); without the row the \
         scheduler never runs the handler and this test would pass vacuously"
    );

    drop_probe(&fixture, TICK_BLOCKED).await;
    register_probe(&fixture, TICK_BLOCKED).await;

    arm_only_our_tick(&fixture).await;
    arm_failure_baseline(&fixture).await;

    let blocker = hold_access_exclusive(&url, TICK_BLOCKED).await;

    // ── the failing tick ────────────────────────────────────────────────────
    let failing_ctx = ctx_with_statement_timeout(&url, SHORT_STATEMENT_TIMEOUT);
    let failed = run_tick_until(&fixture, &failing_ctx, |row| row.consecutive_failures != 4).await;

    // ── the recovering tick ─────────────────────────────────────────────────
    blocker.release().await;
    drop_probe(&fixture, TICK_BLOCKED).await;
    arm_only_our_tick(&fixture).await;
    make_due(&fixture).await;

    // A fresh context, so the successful pass runs at the production statement
    // timeout rather than the 3 s the failure needed.
    let healthy_ctx = common::TestCtx::on(url.clone()).with_system_clock().build();
    let recovered =
        run_tick_until(&fixture, &healthy_ctx, |row| row.last_success_at.is_some()).await;

    // ── put the shared table back ───────────────────────────────────────────
    restore_ticks(&fixture, &original).await;
    let restored = read_tick(&fixture).await;
    drop_probe(&fixture, TICK_BLOCKED).await;

    // ── assertions, after cleanup ───────────────────────────────────────────

    assert_eq!(
        failed.consecutive_failures, 5,
        "a failed tick must *increment* the counter (baseline 4 -> 5), not set \
         it to 1. `consecutive_failures` is how an operator tells a blip from an \
         outage. Row was {failed:?}"
    );
    assert!(
        failed.last_started_at.is_some() && failed.last_duration_ms.is_some(),
        "`finish` must record that the run happened at all. Row was {failed:?}"
    );
    assert!(
        failed.last_success_at.is_none(),
        "the fixture cleared `last_success_at` and a failing run must not set \
         it. Row was {failed:?}"
    );

    // The only corroboration available from the row that the failure was *this*
    // failure — and the fact that a duration is the best available evidence is
    // the point of the assertion two blocks down. `last_duration_ms` should be
    // one statement budget: the tick spent the whole 3 s blocked on the probe's
    // `access exclusive` lock and was then cancelled. A healthy pass of the same
    // registry is single-digit to low-double-digit milliseconds.
    let duration = failed.last_duration_ms.unwrap_or(0);
    let budget = i32::try_from(SHORT_STATEMENT_TIMEOUT.as_millis()).unwrap_or(i32::MAX);
    assert!(
        (budget - 200..budget * 2).contains(&duration),
        "the recorded duration must be about one statement budget ({budget} ms), \
         which is the only thing in the row that says the tick died of the \
         timeout rather than of something else — the message certainly does \
         not. Got {duration} ms; row was {failed:?}"
    );

    let error = failed.last_error.clone().expect(
        "a failed tick must write `last_error`; a silent failure counter \
                 tells an operator that something is broken and nothing about what",
    );
    let code = error.get("code").and_then(serde_json::Value::as_str);
    let message = error.get("message").and_then(serde_json::Value::as_str);
    assert_eq!(
        code,
        Some("database_error"),
        "`TickError::from(DbError)` stamps this code. Got {error}"
    );

    // ── THE DIVERGENCE, now the regression test ─────────────────────────────
    //
    // As measured, this was the literal "database error": `DbError::Sql`'s
    // `#[error(...)]` was that fixed string and the `sqlx::Error` hung off it as
    // a `#[source]`, which `to_string()` does not walk. Every distinct database
    // failure a tick can suffer — statement timeout, server shutdown under a
    // running statement, a function this schema does not have — arrived here as
    // the same five bytes, and the row's only clue was that `last_duration_ms`
    // happened to equal the statement budget.
    //
    // Now the SQLSTATE is in the `Display`, so this row says `57014` and an
    // operator can tell a timeout from a broken function without a log search.
    // Still an equality rather than a `contains`, in both directions: a
    // regression to the bare string fails it, and so does an "improvement" that
    // appends `db.message()`, which is the version that would put row values
    // into a table.
    assert_eq!(
        message,
        Some("database error (SQLSTATE 57014)"),
        "the operator-facing text for a failed `{TICK}` tick must name the \
         SQLSTATE the statement actually failed with, and must contain nothing \
         else from the server. A bare \"database error\" here is the original \
         divergence returning — `DbError::Sql`'s Display shadowing its own \
         `#[source]` — and anything longer needs checking against the rule that \
         a SQLSTATE is safe to record and message text is not. Got {error}"
    );

    assert_eq!(
        recovered.consecutive_failures, 0,
        "the `case when $3 then 0 else consecutive_failures + 1 end` reset had \
         also only ever been read. A success must clear the counter. Row was \
         {recovered:?}"
    );
    assert!(
        recovered.last_error.is_none(),
        "a success must clear `last_error` too, or a recovered tick keeps \
         showing yesterday's failure. Row was {recovered:?}"
    );
    assert!(
        recovered.last_success_at.is_some(),
        "a success must stamp `last_success_at`. Row was {recovered:?}"
    );

    assert_eq!(
        (restored.consecutive_failures, restored.last_error.is_some()),
        (
            original
                .iter()
                .find(|row| row.name == TICK)
                .map_or(-1, |row| row.consecutive_failures),
            original
                .iter()
                .find(|row| row.name == TICK)
                .is_some_and(|row| row.last_error.is_some())
        ),
        "this test writes to a row the whole instance shares; it must put it \
         back. Restored row was {restored:?}"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Leg 4 — what the retention path records when the sweep hard-fails
// ═════════════════════════════════════════════════════════════════════════════

async fn install_probe_class(pool: &PgPool) {
    let _ = sqlx::query("delete from retention_run where class = $1")
        .bind(RET_CLASS)
        .execute(pool)
        .await;
    let _ = sqlx::query("delete from retention_class where key = $1")
        .bind(RET_CLASS)
        .execute(pool)
        .await;
    sqlx::query(
        "insert into retention_class \
             (key, description, default_days, target_table, method, min_days, tenant_editable) \
         values ($1, 'observation probe; deleted by the test that made it', 365, $2, \
                 'partition_drop', 1, false)",
    )
    .bind(RET_CLASS)
    .bind(RET_BLOCKED)
    .execute(pool)
    .await
    .expect("the probe catalogue row is inserted");
}

async fn remove_probe_class(pool: &PgPool) {
    let _ = sqlx::query("delete from retention_run where class = $1")
        .bind(RET_CLASS)
        .execute(pool)
        .await;
    let _ = sqlx::query("delete from retention_class where key = $1")
        .bind(RET_CLASS)
        .execute(pool)
        .await;
}

/// One `retention_run` row for the probe class, as an operator would read it:
/// the status, and the code and message out of the `error` blob.
///
/// `error` is selected as two `->>` extractions rather than as the whole blob
/// so that a null `error` and an `error` containing nulls are distinguishable —
/// the succeeded control asserts the column is null, not merely unhelpful.
type RunRow = (String, Option<String>, Option<String>);

async fn runs_for_probe_class(pool: &PgPool) -> Vec<RunRow> {
    sqlx::query(
        "select status, error->>'code' as code, error->>'message' as message \
           from retention_run where class = $1 order by started_at",
    )
    .bind(RET_CLASS)
    .fetch_all(pool)
    .await
    .expect("retention_run reads")
    .into_iter()
    .map(|row| (row.get("status"), row.get("code"), row.get("message")))
    .collect()
}

/// How many `retention_run` rows the probe class has at `status` with a **SQL
/// null** `error` column — which `->>` alone cannot tell from a JSON null.
///
/// The succeeded path's promise is that the column is null, not that it is
/// unhelpfully populated, so the distinction is worth a second query.
async fn probe_rows_with_null_error(pool: &PgPool, status: &str) -> i64 {
    sqlx::query_scalar(
        "select count(*) from retention_run \
          where class = $1 and status = $2 and error is null",
    )
    .bind(RET_CLASS)
    .bind(status)
    .fetch_one(pool)
    .await
    .expect("retention_run reads")
}

/// A hard failure in the partition pass writes a `'failed'` `retention_run`
/// row, names the class and the SQLSTATE in it, and still propagates the error.
///
/// # What this measured before the fix
///
/// **No row at all.** `sweep` returned `Err` and `select … from retention_run
/// where class = …` returned `[]`, with the positive control below producing
/// exactly one `("succeeded", None)` row from the same class through the same
/// service. The mechanism was three-part:
///
/// * `jobs::retention::sweep` called `service.drop_expired_partitions(class,
///   floor).await?` — the `?` returned from `sweep` before the `record_run`
///   seven lines below it was reached;
/// * `record_run` derives `status` from `report.skipped.is_some()` and has only
///   two outcomes, `'succeeded'` and `'skipped'`. `ClassReport` has no error
///   field to carry a failure in;
/// * so the `'failed'` value that `0144_retention.sql`'s CHECK admits had no
///   producer anywhere in this tree.
///
/// The consequence for an operator was that `retention_run` for a class whose
/// pass had been blowing up showed its last *successful* run and nothing else.
/// The `skipped` route — a contained per-table `55P03` or a wedged DEFAULT
/// partition — did record, and `retention_wedged_default_partition.rs` already
/// executes it; that is exactly why this hole was easy to miss.
///
/// # What it asserts now
///
/// Four things, and the last two are what stop the fix from being a regression
/// dressed as a feature:
///
/// 1. the failing sweep writes exactly one row, `status = 'failed'`, whose
///    `error` names the class's own SQLSTATE — which is also leg 3's fix
///    arriving at a second sink, since the message comes from `DbError`'s
///    `Display` by the same route;
/// 2. `sweep` still returns the `57014` to its caller. A recorded failure that
///    stopped propagating would break the retry loop 0210 exists for;
/// 3. **negative control, succeeded:** the same class, unblocked, through the
///    same service, still writes exactly one `'succeeded'` row with a null
///    `error`;
/// 4. **negative control, skipped:** a class with no `partition_registry` row
///    still writes `'skipped'` carrying its reason. `record_failure` must not
///    have captured the path where nothing was wrong.
///
/// The ordering claim is load-bearing and is tested rather than reasoned about:
/// the `57014` aborts the caller's transaction, so a recording write issued on
/// that connection before rollback would fail with `25P02` and leave exactly
/// the emptiness this test used to assert. A `'failed'` row appearing at all is
/// the evidence that the write went out on a fresh connection.
///
/// # A failure this test had once, unresolved, written down rather than buried
///
/// On the run that introduced it, this test failed **once** — in a whole-file
/// `--test-threads=1` pass that took 290 s on a box at load ~30, against 106 s
/// for the same pass minutes earlier. The panic message was lost to the log
/// filter of the harness that ran it, so *which* assertion fired is not known.
/// It did not reproduce: eight consecutive whole-file passes afterwards were
/// green, six of them under deliberately induced load of 41-49, and the test
/// alone on a quiet box takes 4.1 s.
///
/// So it is not "flaky, rerun it" and it is not diagnosed either. There are two
/// candidates, not one, and the second was missed when this was written:
///
/// * `record_failure`'s own insert being cancelled by the deliberately tiny
///   `statement_timeout` this fixture uses — meaning (b) at the assertion
///   below, which prints the elapsed sweep time so the next occurrence is
///   evidence instead of a mystery;
/// * the sweep dying at `classes()` or `estate()` *before* reaching this
///   class — meaning (c). On a loaded box those two reads are the first things
///   a 4 s budget kills, and the 290 s run was on a box at load ~30. This one
///   surfaces as the `sweep_error.contains(RET_BLOCKED)` assertion failing
///   rather than as the empty-vec assertion, which is a distinguishing
///   fingerprint the lost panic message would have carried.
///
/// Neither is confirmed. Both are written down so the next occurrence is
/// classified in one reading instead of re-derived.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_hard_sweep_failure_records_a_failed_retention_run_row_and_still_propagates() {
    let url = common::require_database_url();
    let fixture = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    drop_probe(&fixture, RET_BLOCKED).await;
    remove_probe_class(&fixture).await;
    register_probe(&fixture, RET_BLOCKED).await;
    install_probe_class(&fixture).await;

    let ctx = ctx_with_statement_timeout(&url, SHORT_STATEMENT_TIMEOUT);
    let blocker = hold_access_exclusive(&url, RET_BLOCKED).await;

    let sweep_started = std::time::Instant::now();
    let swept = tp_app::jobs::retention::sweep(&ctx).await;
    let sweep_elapsed = sweep_started.elapsed();
    let after_failure = runs_for_probe_class(&fixture).await;

    let sweep_sqlstate = match swept.as_ref().err() {
        Some(tp_app::services::retention::RetentionError::Db(inner)) => sqlstate_of(inner),
        _ => None,
    };
    let sweep_error = format!("{:?}", swept.as_ref().err());

    // ── negative control 1: a class that SUCCEEDS ───────────────────────────
    //
    // Unblock, and take the identical class through the identical service call
    // with nothing in its way. Before the fix this was what made the emptiness
    // above evidence about `sweep`'s control flow rather than about the
    // fixture; it stays, unchanged in what it does, because the fix must not
    // have turned a successful pass into a recorded failure.
    blocker.release().await;
    let healthy = common::TestCtx::on(url.clone()).with_system_clock().build();
    let service = RetentionService::new(healthy.clone());
    let class = RetentionClass {
        key: RET_CLASS.to_owned(),
        description: String::new(),
        default_days: Some(365),
        target_table: RET_BLOCKED.to_owned(),
        method: "partition_drop".to_owned(),
        min_days: 1,
        tenant_editable: false,
        payload_column: None,
        time_column: Some("at".to_owned()),
        purged_at_column: None,
        pin_column: None,
    };
    let floor = InstanceFloor {
        days: Some(365),
        workspaces: 0,
        basis: FloorBasis::EmptyEstate,
    };
    let started_at = healthy.now();
    let control_report = service.drop_expired_partitions(&class, floor).await;
    let control_recorded = match control_report.as_ref() {
        Ok(report) => Some(
            service
                .record_run(None, report, started_at, started_at)
                .await,
        ),
        Err(_) => None,
    };
    let succeeded_nulls = probe_rows_with_null_error(&fixture, "succeeded").await;

    // ── negative control 2: a class that is SKIPPED ─────────────────────────
    //
    // Same class key — `retention_run.class` is a foreign key, so it has to be
    // — pointed at a table with no `partition_registry` row, which is the
    // service's own "nothing to do here, and here is why" path. It must still
    // record `'skipped'` with its reason, because a fix that routed every
    // non-success through `record_failure` would satisfy every assertion about
    // the failed row above while destroying this one.
    let unregistered = RetentionClass {
        target_table: RET_UNREGISTERED.to_owned(),
        ..class.clone()
    };
    let skip_started_at = started_at + chrono::Duration::seconds(1);
    let skip_report = service.drop_expired_partitions(&unregistered, floor).await;
    let skip_recorded = match skip_report.as_ref() {
        Ok(report) => Some(
            service
                .record_run(None, report, skip_started_at, skip_started_at)
                .await,
        ),
        Err(_) => None,
    };
    let after_controls = runs_for_probe_class(&fixture).await;

    // ── cleanup before assertions ───────────────────────────────────────────
    remove_probe_class(&fixture).await;
    drop_probe(&fixture, RET_BLOCKED).await;

    // ── assertions ──────────────────────────────────────────────────────────

    assert_eq!(
        sweep_sqlstate.as_deref(),
        Some("57014"),
        "the sweep must have failed with the statement timeout, or this test is \
         about some other failure. `{RET_CLASS}` sorts first in `order by key`, \
         so it is the first partition_drop class the pass reaches and no real \
         class was touched. Got {sweep_error}"
    );
    assert!(
        sweep_error.contains(RET_BLOCKED),
        "and it must have fired on this class's own blocked probe rather than \
         somewhere else in the registry walk — PostgreSQL names the statement in \
         the error's WHERE context. Got {sweep_error}"
    );

    // The error must STILL reach the caller. The two assertions above are that
    // assertion: they read the `Err` `sweep` returned. A fix that recorded the
    // failure and then returned `Ok` would have made `sweep_sqlstate` `None`
    // and failed here — which matters because `40001`/`40P01` have to keep
    // escaping to the retry loop `0210` exists for.

    // ── the divergence, now the fix ─────────────────────────────────────────
    assert_eq!(
        after_failure.len(),
        1,
        "a hard failure in the partition pass must record exactly one \
         `retention_run` row. It used to record none: `sweep` propagated \
         `drop_expired_partitions`'s error with `?` before reaching any writer, \
         and `record_run` could only ever write 'succeeded' or 'skipped'.\n\
         \n\
         AN EMPTY VEC HAS THREE POSSIBLE MEANINGS AND THEY ARE NOT THE SAME \
         BUG. Either (a) the hole reopened — `sweep` stopped calling \
         `record_failure` before propagating — or (b) `record_failure` was \
         called and its own insert failed, which it is allowed to do: it is \
         best-effort by design, so that a bookkeeping write cannot replace the \
         error the caller must propagate. (b) is a live possibility *in this \
         fixture specifically*, because `record_failure` runs on the same pool \
         as the pass, and this test deliberately sets that pool's \
         `statement_timeout` to {SHORT_STATEMENT_TIMEOUT:?} — a fifth of \
         production's 30 s — so on a very loaded box even the small insert can \
         be cancelled. Production gives the recorder the full budget. To tell \
         (a) from (b), run this test alone on a quiet box: (b) goes away and (a) \
         does not.\n\
         \n\
         Or (c) THE SWEEP DIED BEFORE IT REACHED ANY CLASS, which writes nothing \
         BY DESIGN and is not a bug at all. `sweep` has eight instance-level \
         `?`s — `classes()`, `estate()`, `record_run`, both `scope.acquire`s, \
         `next_page`, `commit_through`, and `effective()` in `prune_workspace` — \
         and none of them can write a `retention_run` row, because \
         `retention_run.class` is a NOT-NULL FK and an instance-level failure \
         has no class to name. That boundary is documented on `sweep` itself; \
         those failures land in `scheduler_tick.last_error` instead. On a loaded \
         box `classes()` and `estate()` are exactly what a \
         {SHORT_STATEMENT_TIMEOUT:?} budget kills first, so (c) is at least as \
         likely here as (b). YOU WILL NOT NORMALLY SEE (c) AS THIS ASSERTION: it \
         fails the `sweep_error.contains(RET_BLOCKED)` assertion above first, \
         because the error came from somewhere other than this class's probe. If \
         you reached this line, (c) is already ruled out — which is why that \
         assertion runs before this one and must stay there.\n\
         \n\
         More than one row means the failure is being recorded twice, most \
         likely by both `record_failure` and a `record_run` that should not have \
         been reached.\n\
         \n\
         Rows: {after_failure:?}. The sweep itself took {sweep_elapsed:?} \
         against a {SHORT_STATEMENT_TIMEOUT:?} budget; markedly more than one \
         budget is evidence for (b). Sweep error: {sweep_error}"
    );
    let (status, code, message) = after_failure.first().cloned().unwrap_or_default();
    assert_eq!(
        status, "failed",
        "and its status must be the 'failed' that `0144_retention.sql`'s CHECK \
         has always permitted and nothing in the tree used to produce. Got \
         {after_failure:?}"
    );
    assert_eq!(
        code.as_deref(),
        Some("database_error"),
        "the recorded code must classify the failure the same way `job.last_error` \
         and `scheduler_tick.last_error` do, or the three sinks cannot be read \
         together. Got {after_failure:?}"
    );
    assert_eq!(
        message.as_deref(),
        Some("database error (SQLSTATE 57014)"),
        "and the recorded message must name the SQLSTATE — this is leg 3's fix \
         arriving at a second sink, by the same route: the text comes from \
         `DbError`'s Display. A bare \"database error\" here means \
         `RetentionError::Db`'s own Display is shadowing the `DbError` inside \
         it again. Anything longer needs checking for server-supplied message \
         text, which carries row values and must not reach this column. Got \
         {after_failure:?}"
    );

    // ── the negative controls ───────────────────────────────────────────────

    control_recorded
        .expect("the control's own pass must succeed once the lock is released")
        .expect("recording a successful run must succeed");
    skip_recorded
        .expect("a class with no partition_registry row is a skip, not an error")
        .expect("recording a skipped run must succeed");

    assert_eq!(
        after_controls.len(),
        3,
        "one failed row, then one succeeded row, then one skipped row, in \
         `started_at` order. Got {after_controls:?}"
    );
    assert_eq!(
        after_controls.get(1).map(|(status, ..)| status.as_str()),
        Some("succeeded"),
        "NEGATIVE CONTROL: a class that succeeds must still record exactly one \
         'succeeded' row. Got {after_controls:?}"
    );
    assert_eq!(
        after_controls
            .get(1)
            .and_then(|(_, code, message)| code.as_ref().or(message.as_ref())),
        None,
        "and its `error` must stay empty — a successful run that acquired an \
         error blob would make 'is anything broken' unanswerable by a query on \
         this column. Got {after_controls:?}"
    );
    assert_eq!(
        succeeded_nulls, 1,
        "and empty must mean a SQL NULL rather than a JSON null, which `->>` \
         cannot tell apart. Got {succeeded_nulls} succeeded rows with a null \
         error column"
    );

    let skipped = after_controls.get(2).cloned().unwrap_or_default();
    assert_eq!(
        skipped.0, "skipped",
        "NEGATIVE CONTROL: a class that is skipped must still record 'skipped', \
         not 'failed'. Got {after_controls:?}"
    );
    assert_eq!(
        skipped.1.as_deref(),
        Some("retention_skipped"),
        "with the code the skip path has always written. Got {after_controls:?}"
    );
    assert_eq!(
        skipped.2.as_deref(),
        Some(&*format!("`{RET_CLASS}` has no partition_registry row")),
        "and carrying its *reason*. `message_raw` was never pruned for months \
         because a catalogue row pointed at a table that did not exist and \
         nothing said so; this column is the fix for that and must not be \
         collateral damage of the failed-path fix. Got {after_controls:?}"
    );
}
