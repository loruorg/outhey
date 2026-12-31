//! What `tp_maintain_partitions` does when it runs into one of the pool's own
//! timeouts — and why the two timeouts it can hit behave differently on purpose.
//!
//! # The question (board item 8)
//!
//! `tp_db::pool` sets three limits on every pooled connection, together, in one
//! statement (`pool.rs:360-362`):
//!
//! ```text
//!   statement_timeout                     30s   (DATABASE_STATEMENT_TIMEOUT, src/config/args.rs:161)
//!   idle_in_transaction_session_timeout   15s
//!   lock_timeout                           5s
//! ```
//!
//! The hourly partition sweep walks the whole registry and issues DDL under
//! those limits. So: can it hit its own statement timeout, and if it does, is
//! the result a contained per-table `failed` like a wedged DEFAULT partition
//! (0209), or does it escape like a `40001` (0210)?
//!
//! The answer is **neither of the things the handler list suggests**, and it is
//! not decided by this schema at all. It is decided by PostgreSQL.
//!
//! # `when others` does not mean "everything that is left"
//!
//! 0210's handler chain reads:
//!
//! ```text
//!   when serialization_failure or deadlock_detected then raise;
//!   when others then  -- contain: report action = 'failed', carry on
//! ```
//!
//! and 0210's header describes the second arm as keeping "everything that is
//! left". That is not what PL/pgSQL's `OTHERS` means. From `pl_exec.c`,
//! `exception_matches_conditions`:
//!
//! ```text
//!   /*
//!    * OTHERS matches everything *except* query-canceled and
//!    * assert-failure.  If you're foolish enough, you can match those
//!    * explicitly.
//!    */
//! ```
//!
//! `statement_timeout` raises `57014 query_canceled`. So a statement timeout
//! inside the sweep is **not** contained: it unwinds every per-table block,
//! leaves the function, aborts the transaction, and reaches the caller. Measured
//! on a migrator-built database at schema 211, PostgreSQL 17.10:
//!
//! ```text
//!   ERROR:  57014: canceling statement due to statement timeout
//!   CONTEXT:  SQL statement "create table if not exists tp212_lk_006_p202608
//!             partition of tp212_lk_006 for values from (…) to (…)"
//!             PL/pgSQL function tp_maintain_partitions(timestamp with time zone)
//!             line 54 at EXECUTE
//! ```
//!
//! `lock_timeout` raises `55P03`, which is an ordinary condition and *is*
//! caught. Same fixture, same function, one setting different:
//!
//! ```text
//!   WARNING:  partition maintenance failed for tp212_lock_a
//!             (partition tp212_lock_a_p202608):
//!             canceling statement due to lock timeout [55P03]
//!    parent       | action  | partition_name
//!   --------------+---------+----------------------
//!    tp212_lock_a | failed  | tp212_lock_a_p202608
//!    tp212_lock_b | created | tp212_lock_b_p202608   <- loop continued
//! ```
//!
//! Two timeouts, both transient, opposite outcomes. Nothing in `migrations/`
//! says so, which is why it is asserted here.
//!
//! # Why the split is right, and must not be "tidied up"
//!
//! The tempting tidy-up is to make the two agree by adding `when query_canceled`
//! next to `when others`, so a statement timeout is contained per table like
//! everything else. **That would remove the only bound on the rest of the
//! sweep.** `statement_timeout` is a one-shot timer: once it has fired it is not
//! re-armed for the remainder of that statement. Measured, on this database:
//!
//! ```text
//!   set statement_timeout = '1s';
//!   -- block 1: pg_sleep(30), caught by `when query_canceled`  -> t1=timed-out
//!   -- block 2: pg_sleep(8),  same handler                     -> t2=slept-8s-UNBOUNDED
//!   Time: 9008.687 ms (00:09.009)
//! ```
//!
//! Nine seconds of work completed under a one-second limit, because catching the
//! cancel spent the timer. A contained `57014` would therefore convert the first
//! slow table into a licence for every later table to run unbounded — which is
//! precisely the runaway-query hold on a pooled connection that
//! `DATABASE_STATEMENT_TIMEOUT` exists to prevent. Escaping is the correct
//! behaviour, and it is correct for the ordinary reason too: a timeout is a
//! statement-wide condition about the whole pass, not damage attributable to the
//! table that happened to be current when the clock ran out.
//!
//! # How the ceiling is actually reached — it is not the DDL
//!
//! Measured on the real 16-row registry (965 partition relations), each figure
//! the delta of one hourly tick, its predecessor swept an hour earlier. Range
//! over four runs, box load 9-11:
//!
//! ```text
//!   ordinary hour (nothing crosses)     1.7 -   4.4 ms     0 DDL
//!   day boundary                       16.1 -  51.5 ms     3 creates
//!   month boundary                     73.6 - 133.9 ms    13 creates
//!   year boundary (worst in the year)  77.8 -  94.2 ms    15 creates
//! ```
//!
//! Under 0.5% of the 30 s ceiling on the worst tick of the calendar, and the
//! cost is linear in registry size — measured over 16 -> 400 registered probe
//! tables, median of six runs each, the per-table cost is flat: 0.76-0.94 ms per
//! created partition for a plain parent and 0.93-1.03 ms for a workspace-scoped
//! one, which additionally gets `alter table` twice and a `create policy` from
//! `tp_apply_tenant_rls`. (Those probe parents are bare; the ~5-10 ms per create
//! on the real registry above is the honest per-create figure, because a real
//! parent's partitioned indexes have to be created on each new child.) At
//! 10 ms/create the registry would need on the order of 3 000 registered tables,
//! all crossing a boundary in the same tick, before DDL volume alone approached
//! 30 s. It has 16.
//!
//! What does reach the ceiling is **lock waits, stacked**. Each table that loses
//! a lock race burns up to the full 5 s `lock_timeout` and is then contained —
//! and containment does not stop the *statement* clock, so the per-table budgets
//! add up inside one 30 s statement. Measured, with both pool settings at their
//! real values:
//!
//! ```text
//!   3 blocked registered tables ->  15003.834 ms, three contained `failed` rows, Ok
//!   8 blocked registered tables ->  30000.142 ms, ERROR 57014 inside table 6
//! ```
//!
//! Six lock-contended registered tables in one pass is the whole sweep. Note the
//! coupling: containing `55P03` is what *builds* the path to `57014`, and when it
//! arrives it discards the five contained failures along with everything else.
//!
//! # What is deliberately not asserted here
//!
//! The 30 s arithmetic above is not reproduced as a test. Holding six registered
//! tables locked for half a minute on a database ~130 other test binaries share
//! would strand them in exactly the state this file is about. These tests use
//! **one** blocked probe and a statement timeout short enough to be cheap; the
//! property they pin is which handler claims the error, which is the part a
//! future edit can break.
//!
//! # Probe tables, not real retention targets
//!
//! Everything is done to throwaway registered tables, dropped before any
//! assertion runs so a red test does not also poison the database.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. A test may panic:
// an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use sqlx::{AssertSqlSafe, Connection as _, Executor as _, PgConnection, Row as _};

// AUDIT (`AssertSqlSafe`): every identifier interpolated into SQL in this file
// is one of the `const &'static str` probe names below. Nothing reaching a
// `format!` here comes from a database row, an environment variable or a test
// argument, so there is no string an injection could travel in on. Those names
// are also the only tables this file creates or drops.

// The `_a_` / `_z_` infixes are load-bearing in the containment test:
// `tp_maintain_partitions` iterates `order by table_name`, so the canary must
// sort *after* the blocked probe or "the loop continued" is not what was shown.
// Each test owns its own pair — libtest runs them concurrently.

/// Statement-timeout test: the parent held under `access exclusive` so the
/// sweep blocks inside `create table … partition of`.
const ST_BLOCKED: &str = "tp8_st_a_blocked";
/// Statement-timeout test: sorts after [`ST_BLOCKED`]. Nothing should reach it.
const ST_CANARY: &str = "tp8_st_z_canary";
/// Lock-timeout test: the parent held under `access exclusive`.
const LT_BLOCKED: &str = "tp8_lt_a_blocked";
/// Lock-timeout test: sorts after [`LT_BLOCKED`]. The loop must reach it.
const LT_CANARY: &str = "tp8_lt_z_canary";

/// Backstop for how long the blocking session holds `access exclusive`.
///
/// Not the normal path: [`Blocker::release`] ends the hold as soon as the sweep
/// under test has returned, which is a few seconds. This bound only matters if
/// the test panics before reaching its `release` call. It has to outlast
/// [`SWEEP_STATEMENT_TIMEOUT`], and it is otherwise kept short because every
/// other test binary's `tp_maintain_partitions` call blocks behind this lock for
/// as long as it is held.
const HOLD: std::time::Duration = std::time::Duration::from_secs(12);

/// The sweep's statement timeout in these tests.
///
/// Not the production 30 s: the point is which handler claims a `57014`, not how
/// long a real sweep takes, and the sweep is blocked on a lock that will not
/// clear so the wait is bounded by this value alone. Generous enough that a
/// loaded box walking the ~16 real registry rows first (measured at 4 ms quiet,
/// but seconds under load) still reaches the probe before the clock runs out.
const SWEEP_STATEMENT_TIMEOUT: &str = "4s";

/// The sweep's lock timeout in the containment test. Anything well under
/// [`SWEEP_STATEMENT_TIMEOUT`] so that `55P03` is what fires.
const SWEEP_LOCK_TIMEOUT: &str = "1s";

async fn register_probe(conn: &mut PgConnection, table: &str) {
    // `create_ahead` is 1 — the registry's own CHECK requires at least 1 — and
    // `create_behind` is 0, so the first `create table … partition of` the loop
    // reaches for this parent is the one that blocks.
    //
    // No PRIMARY KEY: PostgreSQL requires a unique constraint on a partitioned
    // table to include every partitioning column, and `id` alone does not.
    conn.execute(AssertSqlSafe(format!(
        "create table {table} (id uuid not null, at timestamptz not null) \
         partition by range (at)"
    )))
    .await
    .expect("the probe parent is created");

    sqlx::query(
        "insert into partition_registry \
             (table_name, key_column, key_type, interval_kind, create_ahead, create_behind) \
         values ($1, 'at', 'timestamptz', 'month', 1, 0)",
    )
    .bind(table)
    .execute(&mut *conn)
    .await
    .expect("the probe is registered");
}

async fn drop_probe(conn: &mut PgConnection, table: &str) {
    let _ = sqlx::query("delete from partition_registry where table_name = $1")
        .bind(table)
        .execute(&mut *conn)
        .await;
    let _ = conn
        .execute(AssertSqlSafe(format!(
            "drop table if exists {table} cascade"
        )))
        .await;
}

/// How many partitions a parent has. State, not narration: true regardless of
/// which process's maintenance pass created them, which is what makes it safe to
/// assert on while other test binaries sweep the same database.
async fn partition_count(conn: &mut PgConnection, table: &str) -> i64 {
    sqlx::query_scalar(
        "select count(*) from pg_inherits inh \
           join pg_class c on c.oid = inh.inhrelid \
          where inh.inhparent = to_regclass($1)",
    )
    .bind(table)
    .fetch_one(&mut *conn)
    .await
    .expect("the partition count reads")
}

/// A session holding `access exclusive` on a probe parent.
///
/// [`Blocker::release`] is not optional politeness. Cleanup runs `drop table`,
/// which needs the same lock, and these tests deliberately run with
/// `lock_timeout = 0` — so a blocker that is merely *asked* to stop (dropping
/// the task, closing the socket and hoping the backend notices) leaves the drop
/// waiting on a lock with nothing to time it out. That is a hung test binary
/// holding a registered table, on a database ~130 other binaries share.
/// `release` waits for the rollback and the close to have actually happened.
struct Blocker {
    release: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
}

impl Blocker {
    /// Drop the lock and wait until it is genuinely gone.
    async fn release(self) {
        let _ = self.release.send(());
        let _ = self.handle.await;
    }
}

/// Open a session that holds `access exclusive` on `table` and keeps holding it.
///
/// Returns once the lock is actually held, so the caller cannot race it.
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

        // Only now is the lock genuinely held.
        let _ = ready_tx.send(());

        // Normally the test releases. [`HOLD`] is the backstop for the case
        // where it panicked between here and its `release` call: without it the
        // lock would outlive the assertion and strand the cleanup.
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

#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_statement_timeout_inside_the_sweep_is_not_contained_but_propagates() {
    let url = common::require_database_url();
    let mut conn = PgConnection::connect(&url)
        .await
        .expect("the test database is reachable");

    drop_probe(&mut conn, ST_BLOCKED).await;
    drop_probe(&mut conn, ST_CANARY).await;
    register_probe(&mut conn, ST_BLOCKED).await;
    register_probe(&mut conn, ST_CANARY).await;

    // NEGATIVE CONTROL, first and unblocked: the same sweep, on the same
    // connection, at the same statement timeout, with nothing in its way. If
    // this does not succeed then the timeout below proves nothing about locks —
    // it would only mean the sweep is too slow for the budget on this box.
    conn.execute(AssertSqlSafe(format!(
        "set statement_timeout = '{SWEEP_STATEMENT_TIMEOUT}'"
    )))
    .await
    .expect("the statement timeout is set");
    conn.execute("set lock_timeout = 0")
        .await
        .expect("the lock timeout is cleared");

    let unblocked = sqlx::query("select parent, action from tp_maintain_partitions(now())")
        .fetch_all(&mut conn)
        .await;

    // Re-plant. The control sweep just created both probes' partitions, and
    // `tp_maintain_partitions` skips a parent whose partitions all exist —
    // without ever touching the parent, so it would not block on the lock and
    // the run below would sail through in milliseconds. (It did, the first time
    // this test was written: `Ok`, zero rows, 1.08 s.) A parent with work
    // outstanding is the whole fixture.
    drop_probe(&mut conn, ST_BLOCKED).await;
    drop_probe(&mut conn, ST_CANARY).await;
    register_probe(&mut conn, ST_BLOCKED).await;
    register_probe(&mut conn, ST_CANARY).await;

    // Now block one registered table and sweep again. `lock_timeout` is 0, so
    // the only clock running is `statement_timeout`.
    let holder = hold_access_exclusive(&url, ST_BLOCKED).await;

    let blocked = sqlx::query("select parent, action from tp_maintain_partitions(now())")
        .fetch_all(&mut conn)
        .await;

    let sqlstate = blocked
        .as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error)
        .and_then(sqlx::error::DatabaseError::code)
        .map(std::borrow::Cow::into_owned);

    // The transaction the error aborted is this connection's implicit one, so
    // the connection is usable again immediately; re-read state through it.
    let blocked_partitions = partition_count(&mut conn, ST_BLOCKED).await;

    holder.release().await;
    let _ = conn.execute("set statement_timeout = 0").await;
    drop_probe(&mut conn, ST_BLOCKED).await;
    drop_probe(&mut conn, ST_CANARY).await;

    // ── assertions, after cleanup ───────────────────────────────────────────

    assert!(
        unblocked.is_ok(),
        "negative control: with nothing blocking it the sweep must finish inside \
         {SWEEP_STATEMENT_TIMEOUT}, or the blocked run below is measuring box \
         speed rather than the lock. Got {:?}",
        unblocked.err()
    );

    assert_eq!(
        sqlstate.as_deref(),
        Some("57014"),
        "a statement timeout inside tp_maintain_partitions must reach the caller. \
         PL/pgSQL's `OTHERS` deliberately does not match query_canceled \
         (pl_exec.c, exception_matches_conditions), so 0209's containment does \
         not apply to it and must not be extended to it: statement_timeout is a \
         one-shot timer, so a contained 57014 would leave every later table in \
         the pass running with no limit at all. Got {:?} / rows {:?}",
        sqlstate,
        blocked.as_ref().map(Vec::len)
    );

    assert_eq!(
        blocked_partitions, 0,
        "the timed-out pass must leave nothing behind: the error aborts the \
         transaction, so the DDL of every table the sweep had already finished \
         is rolled back with it. Got {blocked_partitions} partitions on \
         {ST_BLOCKED}"
    );
}

#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_lock_timeout_inside_the_sweep_is_contained_as_a_per_table_failure() {
    let url = common::require_database_url();
    let mut conn = PgConnection::connect(&url)
        .await
        .expect("the test database is reachable");

    drop_probe(&mut conn, LT_BLOCKED).await;
    drop_probe(&mut conn, LT_CANARY).await;
    register_probe(&mut conn, LT_BLOCKED).await;
    register_probe(&mut conn, LT_CANARY).await;

    let holder = hold_access_exclusive(&url, LT_BLOCKED).await;

    // The other ordering of the same two settings: `lock_timeout` fires first,
    // and 55P03 is an ordinary condition that `when others` does catch.
    conn.execute(AssertSqlSafe(format!(
        "set lock_timeout = '{SWEEP_LOCK_TIMEOUT}'"
    )))
    .await
    .expect("the lock timeout is set");
    conn.execute(AssertSqlSafe(format!(
        "set statement_timeout = '{SWEEP_STATEMENT_TIMEOUT}'"
    )))
    .await
    .expect("the statement timeout is set");

    let pass = sqlx::query(
        "select parent, action from tp_maintain_partitions(now()) where parent = any($1)",
    )
    .bind(vec![LT_BLOCKED.to_owned(), LT_CANARY.to_owned()])
    .fetch_all(&mut conn)
    .await;

    let rows: Vec<(String, String)> = pass
        .as_ref()
        .map(|rows| {
            rows.iter()
                .map(|row| (row.get("parent"), row.get("action")))
                .collect()
        })
        .unwrap_or_default();

    holder.release().await;
    let _ = conn.execute("set lock_timeout = 0").await;
    let _ = conn.execute("set statement_timeout = 0").await;

    // Read the canary's state before cleanup removes it.
    let canary_partitions = partition_count(&mut conn, LT_CANARY).await;

    drop_probe(&mut conn, LT_BLOCKED).await;
    drop_probe(&mut conn, LT_CANARY).await;

    // ── assertions, after cleanup ───────────────────────────────────────────

    assert!(
        pass.is_ok(),
        "a lock timeout must NOT escape the function — that is the containment \
         0209 exists for, and it is the difference from the statement-timeout \
         case in this same file. Got {:?}",
        pass.as_ref().err()
    );

    assert!(
        rows.iter()
            .any(|(parent, action)| parent == LT_BLOCKED && action == "failed"),
        "the blocked table must come back as a contained per-table failure; got \
         {rows:?}"
    );

    assert!(
        canary_partitions > 0,
        "the canary sorts after the blocked table in `order by table_name`, so \
         this is what shows the loop carried on past the contained 55P03 rather \
         than aborting. Got {canary_partitions} partitions"
    );
}
