//! What the retention sweep does when partition maintenance hits contention —
//! and how that differs from what it does when a table is actually broken.
//!
//! # The trade this file exists to hold still (task #85, 0210)
//!
//! 0209 contained every per-table failure in `tp_maintain_partitions` with
//! `exception when others`, so one wedged DEFAULT partition could not abort
//! maintenance for the whole registry. `others` also caught `40001`
//! (`serialization_failure`) and `40P01` (`deadlock_detected`) — the two conditions
//! `tp_db::tx::{transaction, scoped_transaction}` exist to retry. Caught, they
//! never reached the retry loop; a transient conflict was filed as a permanent
//! `action = 'failed'` and written into `retention_run.error` for a table that
//! was never broken. 0210 re-raises those two above the `when others` handler.
//!
//! That fix has a consequence nothing asserted until this file:
//!
//! > Under contention that does not clear,
//! > `RetentionService::drop_expired_partitions` now returns **`Err`** after
//! > `MAX_ATTEMPTS = 3` (tx.rs) where it used to return `Ok` with a contained
//! > `action = 'failed'`.
//!
//! That is the intended trade — a retryable error must reach the loop that
//! retries — but it is a real change in sweep behaviour, and an unasserted
//! change is one somebody rediscovers as a regression and "fixes" by widening
//! the handler back to `when others`. Both halves of the trade are therefore
//! asserted here, in one place:
//!
//! * contention that **exhausts** the retries is an `Err` the caller can see
//!   and classify as retryable, and
//! * a **wedged default partition** — damage, not contention — is still a
//!   contained per-table failure reported through `ClassReport::skipped`.
//!
//! and, separately, that contention which **clears** is retried and then
//! succeeds, which is the whole point of letting the error out.
//!
//! # How genuine contention is produced, without simulating anything
//!
//! `drop_expired_partitions` runs at the default `READ COMMITTED`, where a
//! blocked `UPDATE` waits and then proceeds rather than raising `40001`. The
//! retryable condition that does arise at that isolation level is `40P01`, and
//! `tp_maintain_partitions` offers a clean way to reach it: it updates
//! `partition_registry.last_maintained_at` for **every** registered table as it
//! walks the registry, while `drop_expired_partitions` has already updated the
//! registry row of the class's own target table before calling it.
//!
//! So two probe tables and one extra session make a real cycle:
//!
//! ```text
//!   sweep session                        blocker session
//!   ─────────────                        ───────────────
//!   update registry[TARGET]   (holds)
//!                                        update registry[VICTIM]  (holds)
//!   tp_maintain_partitions():
//!     … update registry[VICTIM] ──waits──▶ held by blocker
//!                                        update registry[TARGET] ──waits──▶ held by sweep
//!                                        ── deadlock ──
//! ```
//!
//! Measured through psql on a migrator-built database at schema 210 before this
//! file was written, which is also where the error site comes from:
//!
//! ```text
//! ERROR:  40P01: deadlock detected
//! DETAIL:  Process 242 waits for ShareLock on transaction 999; blocked by process 235.
//!          Process 235 waits for ShareLock on transaction 1000; blocked by process 242.
//! CONTEXT: while updating tuple (0,29) in relation "partition_registry"
//!          SQL statement "update partition_registry set last_maintained_at = p_now
//!                         where table_name = r.table_name"
//!          PL/pgSQL function tp_maintain_partitions(timestamp with time zone)
//!          line 96 at SQL statement
//! ```
//!
//! The conflict is **inside** the function, at the statement 0210's handler
//! ordering is about.
//!
//! And measured the other way, by installing 0209's function under this exact
//! fixture and running these tests against it: the deadlock is swallowed by
//! `when others`, `drop_expired_partitions` returns
//! `Ok(ClassReport { …, skipped: None })`, and `outhey_db_tx_retry_total`
//! does not move. Not even a `failed` row survives to the caller — that row is
//! reported for `VICTIM`, and this class only asks about `TARGET` — so under
//! 0209 a sweep that deadlocked three times is indistinguishable, to everything
//! downstream of it, from a sweep that had nothing to do.
//!
//! ## Which session PostgreSQL kills, and why that is arranged rather than hoped
//!
//! The blocker raises its own `deadlock_timeout` to 30 s, leaving the sweep's
//! connections at the 1 s default. The blocker also records whether *it* was
//! the victim, so a failure here can say which way the cycle broke.
//!
//! **What that `set` actually buys was measured, and it is less than this
//! comment used to claim.** The original text said the raised timeout is *why*
//! the sweep is the side PostgreSQL kills. That is not demonstrated:
//!
//! * With the `set` changed to `'1s'` — both sides on the same timeout — these
//!   tests still pass **12 runs out of 12**, `won_after_waiting` still 1. So the
//!   30 s is not what selects the victim here.
//! * In a psql fixture with the *opposite* geometry (the blocker takes its row
//!   first and the sweep is a single autocommit
//!   `select … tp_maintain_partitions(now())`), the session holding the **30 s**
//!   timeout was the one killed, **6 runs out of 6** — with `rolsuper` true and
//!   `show deadlock_timeout` confirming `30s` had taken effect.
//!
//! What appears to do the work is *order*: the sweep takes `TARGET`'s registry
//! row and is already waiting on `VICTIM` before the blocker starts waiting at
//! all. The raised timeout is kept because it is harmless and may help on a
//! loaded box, not because it is the mechanism. `deadlock_timeout` is a
//! superuser setting; when the `set` is refused the fixture keeps going and
//! reports `timeout_raised: false` in its failure text rather than silently
//! measuring something else — and on the evidence above, a refused `set` is
//! much less consequential than it was thought to be.
//!
//! # Probe tables, not real retention targets
//!
//! Everything is done to two throwaway registered tables. Wedging or
//! deadlocking `event` on the shared database would strand the ~130 other test
//! binaries in exactly the state these tests are about. The registry rows are
//! deleted and the tables dropped before any assertion runs, so a red test does
//! not also poison the database for whatever runs next.
//!
//! # RUNNER CONSTRAINT: this file is not safe to run concurrently with itself
//!
//! The tests below are serialised with `#[serial_test::serial]`, which is a
//! **process-local** mutex. Under `cargo test` that is enough, because one test
//! binary runs at a time and its tests share a process. Under `cargo-nextest`
//! it is not: nextest runs each test in its own process, so `serial_test` no
//! longer excludes anything and two of these tests can execute at once.
//!
//! Making the probe names unique per process — the obvious repair — would
//! **not** fix this, and it is worth saying why so nobody spends the
//! afternoon on it. The object these tests contend on is not the probe rows;
//! it is `partition_registry` as a whole. `tp_maintain_partitions` iterates
//! `select * from partition_registry order by table_name` and updates
//! `last_maintained_at` for *every* registered table, so two concurrent
//! invocations take row locks on all ~16 real registry rows whatever the probes
//! are called. Both tests assert on *which* session lost a lock race; a second
//! copy of this file blocking on those shared rows can change that answer.
//! Per-process names would remove the name collision and leave the race, which
//! is worse than the current state because it would look fixed.
//!
//! So: keep running this file under `cargo test`, or, if this repository ever
//! adopts nextest, exclude these tests from parallel execution properly —
//! nextest's `test-groups` with `max-threads = 1` over this binary, or replace
//! `serial_test` with a Postgres session advisory lock taken for the duration
//! of each test, which is the only mechanism here that crosses process
//! boundaries. What must not happen is adopting nextest and assuming these two
//! stayed honest.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use sqlx::{AssertSqlSafe, Connection as _, PgConnection, PgPool};
use tp_app::services::retention::{
    FloorBasis, InstanceFloor, RetentionClass, RetentionError, RetentionService,
};

// AUDIT (`AssertSqlSafe`): the only identifiers interpolated into SQL in this
// file are the three `const &'static str` probe names below. Nothing that
// reaches a `format!` here comes from a database row, an environment variable
// or a test argument, so there is no string an injection could arrive on. Those
// names are also the only tables this file creates or drops.

/// The class's target table. `drop_expired_partitions` updates this registry
/// row itself, before calling maintenance — which is what the blocker waits on.
const TARGET: &str = "tp211_ded_a_target";
/// The registry row the blocker holds, so maintenance walks into it from
/// *inside* `tp_maintain_partitions`.
const VICTIM: &str = "tp211_ded_b_victim";
/// The wedged-default control, kept apart from the contention probes so its
/// partitions cannot already exist by the time the wedge is planted.
const WEDGED: &str = "tp211_ded_c_wedged";

/// How long the blocker holds `VICTIM` before reaching for `TARGET`.
///
/// Only has to exceed the time the sweep needs to take `TARGET`'s row lock
/// after an attempt starts — two statements on a local connection, and at most
/// a 20 ms retry backoff before them. Longer is harmless: while `VICTIM` is
/// held the sweep is blocked, not proceeding.
const ARM_FOR: Duration = Duration::from_millis(75);

/// Ceiling on blocker rounds, so a fixture that never manages to form a cycle
/// ends rather than spins.
const MAX_ROUNDS: u32 = 12;

/// What one blocker did, so a failure can say which way the cycle broke.
#[derive(Debug, Clone, Copy, Default)]
struct BlockerReport {
    /// Rounds attempted.
    rounds: u32,
    /// Rounds where the blocker waited for `TARGET` and then got it — meaning
    /// the *other* side of the cycle was the one PostgreSQL killed.
    won_after_waiting: u32,
    /// Rounds where the blocker itself was the deadlock victim.
    lost: u32,
    /// Whether `set deadlock_timeout = '30s'` was permitted.
    timeout_raised: bool,
}

async fn register_probe(pool: &PgPool, table: &str) {
    // Same shape as `tests/retention_wedged_default_partition.rs`: month
    // intervals, `create_ahead` 1 (the registry's CHECK demands at least 1),
    // `create_behind` 0, a DEFAULT partition to catch an out-of-window row, and
    // no PRIMARY KEY (a unique constraint on a partitioned table must contain
    // every partitioning column, and `id` alone does not).
    sqlx::query(AssertSqlSafe(format!(
        "create table {table} (id uuid not null, at timestamptz not null) \
         partition by range (at)"
    )))
    .execute(pool)
    .await
    .expect("the probe parent is created");

    sqlx::query(AssertSqlSafe(format!(
        "create table {table}_default partition of {table} default"
    )))
    .execute(pool)
    .await
    .expect("the probe default partition is created");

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

/// A `partition_drop` class pointed at a probe table.
fn probe_class(table: &str) -> RetentionClass {
    RetentionClass {
        key: "tp211_probe_class".to_owned(),
        description: String::new(),
        default_days: Some(365),
        target_table: table.to_owned(),
        method: "partition_drop".to_owned(),
        min_days: 1,
        tenant_editable: false,
        payload_column: None,
        time_column: Some("at".to_owned()),
        purged_at_column: None,
        pin_column: None,
    }
}

const FLOOR: InstanceFloor = InstanceFloor {
    days: Some(365),
    workspaces: 0,
    basis: FloorBasis::EmptyEstate,
};

/// Hold `VICTIM`'s registry row, then reach for `TARGET`'s, repeatedly.
///
/// Each round is one chance at the cycle drawn in the module header. `stop`
/// ends the loop; `one_shot` ends it as soon as a cycle has actually broken in
/// the sweep's direction, which is how "contention that clears" is produced.
async fn run_blocker(
    url: String,
    stop: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
    one_shot: bool,
) -> BlockerReport {
    let mut conn = PgConnection::connect(&url)
        .await
        .expect("the blocker session connects");

    // The victim of a deadlock is whoever detects it first. Pushing this side's
    // detector out to 30 s makes the sweep — still at the 1 s default — the one
    // that dies, which is the direction this fixture is about.
    let timeout_raised = sqlx::query("set deadlock_timeout = '30s'")
        .execute(&mut conn)
        .await
        .is_ok();

    let mut report = BlockerReport {
        timeout_raised,
        ..BlockerReport::default()
    };

    while !stop.load(Ordering::Relaxed) && report.rounds < MAX_ROUNDS {
        report.rounds += 1;

        if sqlx::query("begin").execute(&mut conn).await.is_err() {
            break;
        }
        let held = sqlx::query(
            "update partition_registry set last_maintained_at = now() where table_name = $1",
        )
        .bind(VICTIM)
        .execute(&mut conn)
        .await
        .is_ok();
        if !held {
            let _ = sqlx::query("rollback").execute(&mut conn).await;
            continue;
        }
        // The sweep may start now: the row it must collide with is held.
        armed.store(true, Ordering::Relaxed);

        // Let the sweep take `TARGET` and walk into `VICTIM`.
        tokio::time::sleep(ARM_FOR).await;
        if stop.load(Ordering::Relaxed) {
            let _ = sqlx::query("rollback").execute(&mut conn).await;
            break;
        }

        let started = Instant::now();
        let outcome = sqlx::query(
            "update partition_registry set last_maintained_at = now() where table_name = $1",
        )
        .bind(TARGET)
        .execute(&mut conn)
        .await;
        let waited = started.elapsed();

        match outcome {
            // Waited on `TARGET` and then got it: something was holding that
            // row and has just released it. Normally that something is the
            // sweep's transaction being rolled back as the deadlock victim,
            // which is what this counts — but it is *evidence*, not proof: a
            // retention sweep in any other test binary walks the whole registry
            // too and could have held the same row. That is exactly why the
            // retry counter, which only this process can move, is a separate
            // leg of the observation in the test below.
            Ok(_) if waited >= Duration::from_millis(50) => report.won_after_waiting += 1,
            Ok(_) => {}
            Err(error) => {
                if tp_db::DbError::from(error).is_retryable_serialization() {
                    report.lost += 1;
                }
            }
        }
        let _ = sqlx::query("rollback").execute(&mut conn).await;

        if one_shot && report.won_after_waiting > 0 {
            break;
        }
    }

    let _ = conn.close().await;
    report
}

/// Block until the blocker holds `VICTIM`, or give up.
///
/// Without this the fixture is a race it usually loses on a fast database: the
/// sweep is two statements and a registry walk, while the blocker still has a
/// `PgConnection::connect` and a SCRAM handshake ahead of it. Measured while
/// breaking this file — the sweep ran to completion before the blocker had
/// armed anything, and the test failed reporting `won_after_waiting: 0` for a
/// perfectly good product. A green obtained by winning a race is not a green.
async fn armed_or_gave_up(armed: &AtomicBool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !armed.load(Ordering::Relaxed) {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    true
}

/// The process-wide metrics recorder, installed once.
///
/// `tx::{transaction, scoped_transaction}` increment
/// `outhey_db_tx_retry_total` on the retry branch and nowhere else, so a
/// delta across one call is direct evidence that the loop retried — the thing
/// task #85's second gap says has never been observed. `metrics::counter!` is a
/// no-op until a recorder exists, so without this the counter would read zero
/// however many retries happened, which is the shape of a green that measures
/// nothing.
fn retry_counter() -> Option<&'static metrics_exporter_prometheus::PrometheusHandle> {
    static HANDLE: OnceLock<Option<metrics_exporter_prometheus::PrometheusHandle>> =
        OnceLock::new();
    HANDLE
        .get_or_init(|| {
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .install_recorder()
                .ok()
        })
        .as_ref()
}

/// The current value of `outhey_db_tx_retry_total`.
///
/// `None` means there is no recorder at all — the counter cannot be read, and a
/// zero would be a measurement of nothing. `Some(0)` means the recorder is
/// there and the counter has not been touched yet, which is the normal state
/// before the first retry: a Prometheus render omits a counter that has never
/// been incremented, and reading that absence as "unreadable" is how the first
/// version of this fixture failed.
fn retries_so_far() -> Option<u64> {
    let rendered = retry_counter()?.render();
    let mut total = 0_u64;
    for line in rendered.lines() {
        if line.starts_with('#') || !line.starts_with("outhey_db_tx_retry_total") {
            continue;
        }
        if let Some(value) = line.rsplit(' ').next().and_then(|v| v.parse::<f64>().ok()) {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a Prometheus counter renders an integral f64; this is a test-only read"
            )]
            {
                total += value as u64;
            }
        }
    }
    Some(total)
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. The behaviour change 0210 made, and the one it kept
// ─────────────────────────────────────────────────────────────────────────────

/// Contention that exhausts the retries is an `Err`; damage is still contained.
///
/// Both directions in one test on purpose. They are the two halves of one
/// decision, and the decision is only legible when they are read together:
///
/// | what happened                  | condition   | who owns it   | what the sweep does      |
/// |--------------------------------|-------------|---------------|--------------------------|
/// | another session was in the way | 40001/40P01 | the retry loop| `Err`, after 3 attempts  |
/// | this table's default is wedged | 23514       | this function | `Ok` + `skipped`, per table |
///
/// Widening the handler back to `when others` — the "fix" this test exists to
/// forbid — turns row one into row two, which is 0210's defect restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp211_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn sustained_contention_is_an_error_while_a_wedged_default_stays_contained() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url.clone()).with_system_clock().build();
    let service = RetentionService::new(ctx);

    // ── phase 1: contention that never clears ──────────────────────────────
    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;
    register_probe(&pool, TARGET).await;
    register_probe(&pool, VICTIM).await;

    let stop = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let blocker = tokio::spawn(run_blocker(
        url.clone(),
        Arc::clone(&stop),
        Arc::clone(&armed),
        false,
    ));
    let ready = armed_or_gave_up(&armed).await;

    let contended = service
        .drop_expired_partitions(&probe_class(TARGET), FLOOR)
        .await;

    stop.store(true, Ordering::Relaxed);
    let blocked = blocker.await.expect("the blocker session finishes");

    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;

    // ── phase 2: the same call, against damage instead of contention ───────
    drop_probe(&pool, WEDGED).await;
    register_probe(&pool, WEDGED).await;
    sqlx::query(AssertSqlSafe(format!(
        "insert into {WEDGED} (id, at) values (gen_random_uuid(), now())"
    )))
    .execute(&pool)
    .await
    .expect("the wedging row inserts");
    let landed: String = sqlx::query_scalar(AssertSqlSafe(format!(
        "select tableoid::regclass::text from {WEDGED} limit 1"
    )))
    .fetch_one(&pool)
    .await
    .expect("the wedging row reads back");

    let wedged = service
        .drop_expired_partitions(&probe_class(WEDGED), FLOOR)
        .await;

    drop_probe(&pool, WEDGED).await;

    // ── assertions, after cleanup ──────────────────────────────────────────
    assert!(
        ready,
        "the blocker never took `{VICTIM}`'s registry row, so the sweep below \
         ran against no contention at all and everything it reports is about \
         some other question. Blocker: {blocked:?}"
    );
    assert_eq!(
        landed,
        format!("{WEDGED}_default"),
        "phase 2's fixture must actually park a row in the default partition, or \
         there is no wedge and the containment half of this test is vacuous"
    );

    let error = match contended {
        Ok(report) => panic!(
            "sustained contention must reach the caller as an `Err`.\n\
             \n\
             `drop_expired_partitions` returned `Ok({report:?})` instead. Since \
             0210, a 40001/40P01 raised inside `tp_maintain_partitions` is \
             re-raised past the `when others` handler, so after \
             `MAX_ATTEMPTS = 3` conflicting attempts `scoped_transaction` gives \
             the error to its caller. An `Ok` here means the conflict was \
             swallowed again — most likely by a handler widened back to `when \
             others`, which is 0209's defect: a transient conflict filed as a \
             permanent `action = 'failed'` and written into \
             `retention_run.error` for a table that is not broken.\n\
             \n\
             Blocker: {blocked:?}. `won_after_waiting = 0` there means no cycle \
             ever broke in the sweep's direction, so this run may not have \
             produced the contention it set out to produce; \
             `set deadlock_timeout` permitted: {raised} — when false, the \
             blocker may have been the deadlock victim instead of the sweep.",
            raised = blocked.timeout_raised
        ),
        Err(error) => error,
    };

    let RetentionError::Db(db) = &error else {
        panic!(
            "contention must surface as a database error the caller can \
             classify, not as {error:?}"
        );
    };
    assert!(
        db.is_retryable_serialization(),
        "the sweep did fail, but not as something a caller can recognise as \
         contention. `tx::scoped_transaction` retries exactly what \
         `DbError::is_retryable_serialization` accepts — 40001 and 40P01 — and \
         an operator reading `retention_run.error` needs the same distinction: \
         `try again` and `this table is broken` are different incidents. Got \
         {db:?}, blocker: {blocked:?}. A `LockTimeout` here means the fixture \
         produced a lock wait that never became a cycle (5 s `lock_timeout` \
         from the pool's `after_connect`), not a deadlock."
    );

    let report = wedged.expect(
        "a wedged default partition is damage, not contention: it must stay a \
         contained per-table failure the sweep reports through `ClassReport`. An \
         `Err` here means the containment 0209 added has been lost — which is \
         how narrowing the `when others` handler goes wrong in the other \
         direction, and why both halves are asserted together",
    );
    let reason = report.skipped.clone().unwrap_or_default();
    assert!(
        reason.contains(WEDGED),
        "the contained failure must name the table that is not being pruned, so \
         `retention_run.error` says which one is growing. Got {report:?}"
    );
    assert_eq!(
        report.partitions_dropped, 0,
        "a table whose maintenance failed dropped nothing; counting a drop here \
         would put a deletion into `retention_run.partitions_dropped` that never \
         happened. Got {report:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Retry-then-success, end to end
// ─────────────────────────────────────────────────────────────────────────────

/// Contention that clears is retried, and the sweep then completes.
///
/// The two halves of this were already measured separately — the function
/// raises 40P01, and `DbError::from` maps it to `Serialization`, which is
/// exactly what `is_retryable_serialization` matches — and the loop in
/// `tx::scoped_transaction` was read. Two proven halves are not a proven whole:
/// nobody had watched a retry happen and then succeed through
/// `services::retention`.
///
/// The observation has three independent legs, because "it returned `Ok`" alone
/// is also what a sweep that never hit contention returns:
///
/// 1. the blocker waited for `TARGET` and then got it, so a cycle formed and
///    the sweep's transaction was the side PostgreSQL rolled back;
/// 2. `outhey_db_tx_retry_total` — incremented only on the retry branch of
///    `tx::{transaction, scoped_transaction}` — went up during the call;
/// 3. the call returned `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp211_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn contention_that_clears_is_retried_and_the_sweep_then_succeeds() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url.clone()).with_system_clock().build();
    let service = RetentionService::new(ctx);

    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;
    register_probe(&pool, TARGET).await;
    register_probe(&pool, VICTIM).await;

    let before = retries_so_far();

    // `one_shot`: the blocker stops the moment one cycle has broken in the
    // sweep's direction. That is what makes this contention that *clears* —
    // attempt 2 finds nothing in its way.
    let stop = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let blocker = tokio::spawn(run_blocker(
        url.clone(),
        Arc::clone(&stop),
        Arc::clone(&armed),
        true,
    ));
    let ready = armed_or_gave_up(&armed).await;

    let outcome = service
        .drop_expired_partitions(&probe_class(TARGET), FLOOR)
        .await;

    stop.store(true, Ordering::Relaxed);
    let blocked = blocker.await.expect("the blocker session finishes");
    let after = retries_so_far();

    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;

    // ── assertions, after cleanup ──────────────────────────────────────────
    assert!(
        ready,
        "the blocker never took `{VICTIM}`'s registry row before the sweep \
         started, so this run measured a sweep with nothing in its way. \
         Blocker: {blocked:?}"
    );
    assert!(
        blocked.won_after_waiting > 0,
        "the fixture did not produce the contention it is about: no round ever \
         waited for `{TARGET}`'s registry row and then took it, so no deadlock \
         cycle broke in the sweep's direction and nothing below can be \
         evidence of a retry. Blocker: {blocked:?}"
    );

    let report = outcome.unwrap_or_else(|error| {
        panic!(
            "contention that clears must be retried and then succeed.\n\
             \n\
             The blocker formed a cycle, PostgreSQL rolled the sweep's \
             transaction back with 40P01, and the blocker then released \
             everything — so attempt 2 had a clear field. \
             `tx::scoped_transaction` retries `is_retryable_serialization` \
             errors up to `MAX_ATTEMPTS = 3`, so this call should have \
             completed on that attempt. It returned {error:?} instead, which \
             means the re-raise 0210 added is reaching the caller but the retry \
             it exists to enable is not happening — the loop is being left with \
             an error it cannot use. Blocker: {blocked:?}"
        )
    });

    let (Some(before), Some(after)) = (before, after) else {
        panic!(
            "the metrics recorder could not be installed, so the retry counter \
             reads nothing and this test cannot tell a retry from a call that \
             never met contention. Blocker: {blocked:?}, report: {report:?}"
        );
    };
    assert!(
        after > before,
        "the sweep succeeded, but `outhey_db_tx_retry_total` did not move \
         ({before} -> {after}), so this is not the retry-then-success this test \
         claims to observe — it is a call that met no contention, or one whose \
         conflict was swallowed inside `tp_maintain_partitions` and never \
         reached the loop. That counter is incremented on exactly one branch: \
         the `is_retryable_serialization` arm of `tx::{{transaction, \
         scoped_transaction}}`. Blocker: {blocked:?}"
    );
    assert_eq!(
        report.skipped, None,
        "the retried attempt must be a clean pass, not a contained failure. A \
         `skipped` reason here would mean the sweep recorded a per-table \
         problem for a table whose only problem was a conflict that has since \
         cleared — exactly the false alarm 0210 removed. Got {report:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 2b. The *other* caller — the one 0210 forgot
// ─────────────────────────────────────────────────────────────────────────────

/// `queue::maintain_partitions` retries contention too, instead of failing the
/// tick.
///
/// 0210's re-raise was justified everywhere — including in 0210's own header —
/// as "so `tx::transaction` can retry". That was true of one of the function's
/// two callers. `services::retention::drop_expired_partitions` goes through
/// `scoped_transaction`; `queue::maintain_partitions` was a bare autocommit
/// `select` on a pooled connection, and it is the one the hourly
/// `partition_maintenance` tick (0061, advisory objid 4) calls. On that path
/// the re-raise did not enable a retry, because there was no loop to reach —
/// it converted a contained `action = 'failed'` into a hard `TickError`, which
/// `scheduler::tick::finish` records as `consecutive_failures + 1` and a
/// `last_error`. Transient contention moved an operator-facing failure counter
/// on the exact path 0210 set out to stop false-alarming on.
///
/// **The cycle is structural, and was measured before this test was written.**
/// `drop_expired_partitions` takes its class target's `partition_registry` row
/// first (`update … set retain_intervals`), then calls the sweep, which walks
/// the whole registry in `table_name` order taking every other row. The tick
/// path only ever walks. Every `partition_drop` class targets a table sorting
/// after `audit_log_entry`, so the two orders are opposed; on a migrator-built
/// database at schema 211 that geometry produced `ERROR: 40P01 deadlock
/// detected` out of the tick path 9 runs out of 9, while the retention path
/// committed cleanly every time. Same fixture against 0209's bare
/// `when others` produced no client-visible error at all — a contained
/// `failed` row — which is what identifies 0210 as the change that made it
/// escape.
///
/// This asserts the repair on the same three legs as the test above, because
/// `Ok` on its own is also what a sweep that met no contention returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial(tp211_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_partition_maintenance_tick_retries_contention_instead_of_failing() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url.clone()).with_system_clock().build();

    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;
    register_probe(&pool, TARGET).await;
    register_probe(&pool, VICTIM).await;

    let before = retries_so_far();

    // Same geometry as the retention test: the blocker holds `VICTIM` (which
    // sorts second) and then reaches for `TARGET` (first), while the sweep
    // walks them in registry order. The blocker's `deadlock_timeout` is 30 s
    // and the sweep's is the 1 s default, so the sweep is the side PostgreSQL
    // rolls back. `one_shot` makes it contention that *clears*, so a working
    // retry has a clear field on attempt 2.
    let stop = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let blocker = tokio::spawn(run_blocker(
        url.clone(),
        Arc::clone(&stop),
        Arc::clone(&armed),
        true,
    ));
    let ready = armed_or_gave_up(&armed).await;

    let outcome = tp_db::queue::maintain_partitions(ctx.pool(), ctx.now()).await;

    stop.store(true, Ordering::Relaxed);
    let blocked = blocker.await.expect("the blocker session finishes");
    let after = retries_so_far();

    drop_probe(&pool, TARGET).await;
    drop_probe(&pool, VICTIM).await;

    // ── assertions, after cleanup ──────────────────────────────────────────
    assert!(
        ready,
        "the blocker never took `{VICTIM}`'s registry row before the tick's \
         sweep started, so this run measured a sweep with nothing in its way. \
         Blocker: {blocked:?}"
    );
    assert!(
        blocked.won_after_waiting > 0,
        "the fixture did not produce the contention it is about: no round ever \
         waited for `{TARGET}`'s registry row and then took it, so no deadlock \
         cycle broke in the sweep's direction and nothing below can be \
         evidence of a retry. Blocker: {blocked:?}"
    );

    let actions = outcome.unwrap_or_else(|error| {
        panic!(
            "the `partition_maintenance` tick must retry contention, not fail \
             on it.\n\
             \n\
             The blocker formed a cycle and PostgreSQL rolled this sweep's \
             transaction back with 40P01; the blocker then released \
             everything, so a second attempt had a clear field. This returned \
             {error:?} instead. That is 0210's re-raise arriving at a caller \
             with no retry loop behind it: `scheduler::tick` turns this `Err` \
             into `consecutive_failures + 1` and a `last_error` for a registry \
             that is in perfect health. Blocker: {blocked:?}"
        )
    });

    let (Some(before), Some(after)) = (before, after) else {
        panic!(
            "the metrics recorder could not be installed, so the retry counter \
             reads nothing and this test cannot tell a retry from a call that \
             never met contention. Blocker: {blocked:?}, actions: {actions:?}"
        );
    };
    assert!(
        after > before,
        "the tick's sweep returned `Ok`, but `outhey_db_tx_retry_total` did \
         not move ({before} -> {after}), so this is not the retry-then-success \
         this test claims to observe. That counter moves on exactly one branch: \
         the `is_retryable_serialization` arm of `tx::{{transaction, \
         scoped_transaction}}`. If it did not move while the blocker reports a \
         broken cycle, `queue::maintain_partitions` is back on a bare \
         connection and the conflict was never retried. Blocker: {blocked:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. The keyword 0211 changed
// ─────────────────────────────────────────────────────────────────────────────

/// The `create table` in maintenance is `if not exists`.
///
/// **This is a source assertion, and deliberately so.** The branch it guards is
/// only reachable when a second pass commits the same partition between this
/// pass's `to_regclass` check and its `create` — a window this suite cannot
/// open on demand, because the guard and the create are two statements inside
/// one PL/pgSQL function with no injection point between them. A behavioural
/// test would have to win a race to observe anything, and a test that usually
/// observes nothing is a green that proves nothing.
///
/// What the keyword does was measured directly instead, on PostgreSQL 17.10,
/// and is written up in
/// `0211_partition_create_tolerates_a_concurrent_creator.sql`: an
/// already-committed creator turns the loser's `create` into
/// `NOTICE: relation "…" already exists, skipping` (`parse_utilcmd.c:207`), while
/// two passes creating the same name *simultaneously* still leave one with
/// `42P07` (`heap_create_with_catalog`, `heap.c:1174`). The keyword narrows the
/// window; it does not close it, and the migration says so.
///
/// So what is worth pinning here is the one thing a future edit can silently
/// take away: that the keyword is still in the installed function, together
/// with the handler order 0210 depends on.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_installed_maintenance_function_still_carries_0210_and_0211() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    let installed: String =
        sqlx::query_scalar("select prosrc from pg_proc where proname = 'tp_maintain_partitions'")
            .fetch_one(&pool)
            .await
            .expect("the maintenance function is installed");

    // Comments out, before anything is looked for. The function's own comments
    // quote both handlers by name — "which is what 0209's bare `when others`
    // did", "must stay ABOVE `when others`" — so a naive search finds the
    // prose, not the code, and the ordering assertion below fails against a
    // perfectly correct function. That is exactly what the first run of this
    // test did.
    let source: String = installed
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        source.contains("create table if not exists %I partition of %I"),
        "0211 made partition creation tolerate a creator that has already \
         committed. Without `if not exists`, the loser of that race gets 42P07 \
         and loses its whole table's maintenance pass to a partition that now \
         exists anyway — reported as a `failed` row and, through \
         `services::retention`, as a `retention_run.error` about a healthy \
         table. Two scheduled ticks reach this function under *different* \
         advisory locks (`partition_maintenance` objid 4 and `retention_prune` \
         objid 8, 0061), so they do not exclude each other."
    );

    let reraise = source
        .find("when serialization_failure or deadlock_detected then")
        .expect(
            "0210's contention handler is gone. Without it, `when others` \
             catches 40001/40P01 again and the retry loop never sees them",
        );
    let contain = source.find("when others then").expect(
        "0209's containment handler is gone. Without it, one wedged default \
         partition aborts maintenance for every table that sorts after it",
    );
    assert!(
        reraise < contain,
        "PL/pgSQL takes the first matching handler, so \
         `when serialization_failure or deadlock_detected` must stay ABOVE \
         `when others`. Below it, it is dead code and 0210 is silently undone \
         while still looking present in the source."
    );
}
