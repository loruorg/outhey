//! One table with a blocked default partition may not stop partition
//! maintenance — or the retention sweep — for the whole instance.
//!
//! # The defect (task #83)
//!
//! `tests/sweep_rotation.rs` failed with
//! `the retention sweep runs: Db(Check { constraint: "unknown" })`, but only on
//! a database the suite had already run against. On a freshly migrated one it
//! passed. Both were true; the difference was data, and the data was one row.
//!
//! A registered partitioned table gets partitions for
//! `[now - create_behind, now + create_ahead]`. A row outside that window does
//! not fail — it lands in `<table>_default`, which exists so that an
//! out-of-window insert is not an outage. But once a row sits there, PostgreSQL
//! refuses to create the partition that would have to contain it:
//!
//! ```text
//! ERROR:  23514: updated partition constraint for default partition
//!         "event_default" would be violated by some row
//! LOCATION: check_default_partition_contents, partbounds.c:3385
//! ```
//!
//! That is 23514 with **no constraint name** — hence `constraint: "unknown"`,
//! and hence why this looked for weeks like a check constraint nobody could
//! find. It is not a constraint at all.
//!
//! **The guard is right; the sweep was wrong.** PostgreSQL is refusing to move
//! a committed row between relations behind the caller's back. What was wrong
//! was the blast radius: `tp_maintain_partitions()` had no exception handling,
//! so the first wedged table aborted the entire registry loop — every table
//! after it went unmaintained, and `drop_expired_partitions` (and with it the
//! whole hourly retention sweep) failed. `message*` have no default partition,
//! so once maintenance stops running ahead of the clock, inserts there
//! eventually fail outright. One stray future-dated row was on a timer to
//! become a write outage.
//!
//! # Why this test uses probe tables instead of `event`
//!
//! Wedging a real registered table would leave the shared database — ~130 other
//! binaries — in exactly the broken state this file is about. Two throwaway
//! tables are registered instead, named so that the wedged one sorts *before*
//! the clean one in the registry's `order by table_name`. That ordering is the
//! whole experiment: if maintenance continues past a failure, the second table
//! gets its partition; if it aborts, it does not.
//!
//! Every assertion runs *after* cleanup, so a red test does not also poison the
//! database for everything that runs next.
//!
//! # The residual (task #85), and why both directions are here
//!
//! 0209 bought its containment with `exception when others`, which also caught
//! `40001` and `40P01` — the two conditions `tp_db::tx::transaction` exists to
//! retry. 0210 re-raises those above the `when others` handler. A change like
//! that has two ways to be wrong and only one of them is the one being fixed,
//! so both are asserted at the bottom of this file:
//!
//! * a real serialization failure raised *inside* maintenance must reach the
//!   caller instead of being filed as `action = 'failed'`, and
//! * a wedged default must still be contained, reported per table, and named
//!   in the `ClassReport` the retention sweep records.
//!
//! The second is not padding. It is the behaviour 0209 exists for; narrowing
//! the handler is exactly the kind of edit that could take it away.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use sqlx::{AssertSqlSafe, Connection as _, PgConnection, PgPool, Row as _};
use tp_app::services::retention::{FloorBasis, InstanceFloor, RetentionClass, RetentionService};

// AUDIT (`AssertSqlSafe`): every identifier interpolated into SQL in this file
// is one of the `const &'static str` probe names below. Nothing reaching a
// `format!` here comes from a database row, an environment variable or a test
// argument, so there is no string an injection could travel in on. Those names
// are also the only tables this file creates or drops.

// Each test owns its own probe tables. libtest runs the two tests in this
// binary concurrently, and they both create, wedge and drop registry rows; one
// shared pair of names had them racing over the same `create table`.
//
// Within a test the `_a_` / `_z_` infixes are load-bearing: `tp_maintain_partitions`
// iterates `order by table_name`, so the canary must sort *after* the wedged one.

/// Sorts first: this one gets a row parked in its default partition.
const EST_WEDGED: &str = "tp83_est_a_wedged";
/// Sorts second: only reached if the loop survived `EST_WEDGED`.
const EST_CANARY: &str = "tp83_est_z_canary";
/// The sweep test's own wedge, so it cannot collide with the estate test's.
const SWEEP_WEDGED: &str = "tp83_sweep_a_wedged";
/// Task #85's probe: the table whose registry row is updated under a
/// conflicting snapshot to produce a genuine `40001`.
const SER_PROBE: &str = "tp85_ser_probe";
/// Task #85's probe for the Rust-side reporting branch.
const REPORT_WEDGED: &str = "tp85_report_a_wedged";
/// The probe for the last link in the chain: `ClassReport::skipped` reaching
/// `retention_run.error`, where an operator can actually read it.
const RUN_WEDGED: &str = "tp85_run_a_wedged";
/// A throwaway `retention_class` row. `retention_run.class` has a foreign key
/// to the catalogue (0144:52), so recording a run for a probe table needs one.
/// Must satisfy the catalogue's own `key ~ '^[a-z][a-z0-9_]*$'`.
const RUN_CLASS: &str = "tp85_run_probe_class";

async fn register_probe(pool: &PgPool, table: &str) {
    // `create_ahead` is 1 — the registry's own CHECK requires at least 1 — and
    // `create_behind` is 0, so the wanted set is {this month, next month}. The
    // wedging row goes in *this* month, which is the first interval the loop
    // reaches, so the failure happens on the first `create table`.
    //
    // No PRIMARY KEY: PostgreSQL requires a unique constraint on a partitioned
    // table to include every partitioning column, and `id` alone does not.
    // Nothing here needs one.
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

/// One maintenance pass, returning `(parent, action, partition_name)` for the
/// tables asked about.
///
/// **One call, several tables, on purpose.** `tp_maintain_partitions` maintains
/// the entire registry on every invocation, so asking about the wedged table and
/// then the canary in two separate calls would have the *first* call create the
/// canary's partitions and the second find nothing left to do — an empty result
/// that looks exactly like the abort this test exists to detect. The experiment
/// is only meaningful within a single pass.
async fn maintain(pool: &PgPool, tables: &[&str]) -> Vec<(String, String, String)> {
    sqlx::query(
        "select parent, action, partition_name from tp_maintain_partitions(now()) \
          where parent = any($1)",
    )
    .bind(tables.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>())
    .fetch_all(pool)
    .await
    .expect("tp_maintain_partitions returns instead of aborting")
    .into_iter()
    .map(|row| {
        (
            row.get("parent"),
            row.get("action"),
            row.get("partition_name"),
        )
    })
    .collect()
}

/// The `(action, partition_name)` pairs for one parent out of a pass.
fn rows_for<'a>(pass: &'a [(String, String, String)], table: &str) -> Vec<(&'a str, &'a str)> {
    pass.iter()
        .filter(|(parent, _, _)| parent == table)
        .map(|(_, action, name)| (action.as_str(), name.as_str()))
        .collect()
}

/// How many partitions a parent has that are **not** its default.
///
/// State, not narration: this is true regardless of which process's maintenance
/// pass created them, which is what makes it safe to assert on while ~130 other
/// test binaries may be running sweeps against the same database.
async fn real_partitions(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(
        "select count(*) from pg_inherits inh \
           join pg_class c on c.oid = inh.inhrelid \
          where inh.inhparent = to_regclass($1) and c.relname <> $2",
    )
    .bind(table)
    .bind(format!("{table}_default"))
    .fetch_one(pool)
    .await
    .expect("the partition count reads")
}

#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_wedged_default_partition_does_not_stop_maintenance_for_the_rest_of_the_estate() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    drop_probe(&pool, EST_WEDGED).await;
    drop_probe(&pool, EST_CANARY).await;
    register_probe(&pool, EST_WEDGED).await;
    register_probe(&pool, EST_CANARY).await;

    // The wedge: a row at *now*, in a table whose current-interval partition
    // does not exist yet. It lands in the default partition, and creating the
    // partition that should hold it becomes impossible from here on.
    sqlx::query(AssertSqlSafe(format!(
        "insert into {EST_WEDGED} (id, at) values (gen_random_uuid(), now())"
    )))
    .execute(&pool)
    .await
    .expect("the wedging row inserts");

    let landed: String = sqlx::query_scalar(AssertSqlSafe(format!(
        "select tableoid::regclass::text from {EST_WEDGED} limit 1"
    )))
    .fetch_one(&pool)
    .await
    .expect("the wedging row reads back");

    // Run the real thing, exactly as `drop_expired_partitions` does — one pass,
    // both tables.
    let pass = maintain(&pool, &[EST_WEDGED, EST_CANARY]).await;
    let wedged_actions = rows_for(&pass, EST_WEDGED)
        .iter()
        .map(|(a, n)| ((*a).to_owned(), (*n).to_owned()))
        .collect::<Vec<_>>();

    // The canary is checked by *state*, not by who reported it.
    //
    // Any retention sweep in any other test binary also runs
    // `tp_maintain_partitions` over the whole registry, so "did *our* call emit
    // `created` for the canary" is a race — a concurrent pass may have created
    // it a millisecond earlier and our pass then has nothing to report. The
    // durable claim is the one that matters anyway: while the wedge is in place,
    // does the canary have a real partition at all? Before the fix no pass from
    // any process could get past the wedged table to make one.
    let canary_partitions = real_partitions(&pool, EST_CANARY).await;

    // Un-wedge: proves `failed` was caused by the parked row and not by the
    // probe table being malformed in some way of its own.
    sqlx::query(AssertSqlSafe(format!("delete from {EST_WEDGED}")))
        .execute(&pool)
        .await
        .expect("the wedging row is removed");
    maintain(&pool, &[EST_WEDGED]).await;
    let wedged_partitions_after = real_partitions(&pool, EST_WEDGED).await;

    drop_probe(&pool, EST_WEDGED).await;
    drop_probe(&pool, EST_CANARY).await;

    // ── assertions, after cleanup ───────────────────────────────────────────
    assert_eq!(
        landed,
        format!("{EST_WEDGED}_default"),
        "the fixture must actually park a row in the default partition, or there \
         is no wedge and everything below is vacuous"
    );

    // Positive control: the wedge is real, and it is reported rather than thrown.
    assert!(
        wedged_actions.iter().any(|(action, _)| action == "failed"),
        "maintenance of a table whose default partition blocks its next \
         partition must report `failed`; got {wedged_actions:?}"
    );

    // The fix: the loop continued past the failure and reached the next table.
    assert!(
        canary_partitions > 0,
        "the canary sorts after the wedged table in `order by table_name`, so \
         this is the whole point: before task #83's fix the first failure \
         aborted `tp_maintain_partitions` and every later table went \
         unmaintained, so the canary would still have nothing but its default \
         partition. Got {canary_partitions} real partitions"
    );

    // Negative control: with the row gone, the same table maintains cleanly.
    assert!(
        wedged_partitions_after > 0,
        "once the parked row is gone the partition must create normally — \
         otherwise `failed` above was not caused by the wedge. Got \
         {wedged_partitions_after} real partitions"
    );
}

/// The symptom exactly as `sweep_rotation` reported it: the sweep must survive.
#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_retention_sweep_survives_a_wedged_default_partition() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url).with_system_clock().build();

    drop_probe(&pool, SWEEP_WEDGED).await;
    register_probe(&pool, SWEEP_WEDGED).await;
    sqlx::query(AssertSqlSafe(format!(
        "insert into {SWEEP_WEDGED} (id, at) values (gen_random_uuid(), now())"
    )))
    .execute(&pool)
    .await
    .expect("the wedging row inserts");

    // `drop_expired_partitions` runs `tp_maintain_partitions` over the whole
    // registry on every `partition_drop` class, so a wedge on *any* registered
    // table used to take the entire sweep down with it — which is how this
    // arrived: as a retention failure naming no constraint.
    let outcome = tp_app::jobs::retention::sweep(&ctx).await;

    drop_probe(&pool, SWEEP_WEDGED).await;

    if let Err(error) = outcome {
        panic!(
            "the retention sweep must survive a wedged default partition. This is \
             the exact failure task #83 reported as \
             `Db(Check {{ constraint: \"unknown\" }})` — 23514 with no constraint \
             name, because `no partition … would be violated by some row` is not \
             a constraint violation at all. Got: {error:?}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Task #85 — 0209's containment must not swallow the errors the retry loop owns
// ─────────────────────────────────────────────────────────────────────────────

/// A transient conflict inside maintenance must reach the caller that retries.
///
/// 0209 bought its containment with `exception when others`, and `others`
/// includes `40001` and `40P01`. Measured against 0209 on a migrator-built
/// database at schema 209, driving this fixture from psql (the probe was named
/// `tp210_ser_probe` there; the shape is the one built below):
///
/// ```text
/// WARNING:  partition maintenance failed for tp210_ser_probe (partition -):
///           could not serialize access due to concurrent update [40001]
///      parent      | action | partition_name
/// -----------------+--------+-----------------
///  tp210_ser_probe | failed | tp210_ser_probe
/// === sqlstate seen by the client: 00000 ===
/// ```
///
/// SQLSTATE **00000** — a *successful* call reporting a permanent failure. A
/// contention event that would have succeeded on the next attempt was recorded
/// as `action = 'failed'`, `tp_db::tx::{transaction, scoped_transaction}` never
/// saw anything retryable, and `retention_run.error` gained a line about a table
/// that was never broken. 0210 re-raises the two contention conditions instead.
///
/// # How a real `40001` is produced here
///
/// Not simulated: `tp_maintain_partitions` ends each table's block with
/// `update partition_registry set last_maintained_at = p_now`. Under REPEATABLE
/// READ, updating a row another transaction has committed since the snapshot
/// *is* `could not serialize access due to concurrent update`. So one session
/// takes a snapshot, a second commits an update to the probe's registry row,
/// and the first then runs maintenance — which walks into the conflict on its
/// own, inside the function, exactly where a real concurrent sweep would.
#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_serialization_failure_inside_maintenance_reaches_the_retry_aware_caller() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");

    drop_probe(&pool, SER_PROBE).await;
    register_probe(&pool, SER_PROBE).await;

    // Session A. `begin` alone does not take the snapshot — the first statement
    // that reads does — so the `select` below is load-bearing, not decoration.
    let mut snapshot = PgConnection::connect(&url)
        .await
        .expect("the second session connects");
    sqlx::query("begin isolation level repeatable read")
        .execute(&mut snapshot)
        .await
        .expect("the repeatable-read transaction opens");
    let _: i64 = sqlx::query_scalar("select count(*) from partition_registry")
        .fetch_one(&mut snapshot)
        .await
        .expect("the snapshot is taken");

    // Session B, on the pool: commit an update to the very row session A's
    // maintenance pass is going to update.
    sqlx::query("update partition_registry set last_maintained_at = now() where table_name = $1")
        .bind(SER_PROBE)
        .execute(&pool)
        .await
        .expect("the conflicting update commits");

    let outcome = sqlx::query(
        "select parent, action, partition_name from tp_maintain_partitions(now()) \
          where parent = $1",
    )
    .bind(SER_PROBE)
    .fetch_all(&mut snapshot)
    .await;

    let _ = sqlx::query("rollback").execute(&mut snapshot).await;
    let _ = snapshot.close().await;
    drop_probe(&pool, SER_PROBE).await;

    // ── assertions, after cleanup ───────────────────────────────────────────
    let error = match outcome {
        Ok(rows) => {
            let reported: Vec<(String, String)> = rows
                .iter()
                .map(|row| (row.get("action"), row.get("partition_name")))
                .collect();
            panic!(
                "partition maintenance swallowed a serialization failure. The call \
                 returned successfully with {reported:?} instead of raising, so \
                 `tp_db::tx::transaction` never sees anything retryable and the \
                 conflict is recorded as a permanent `action = 'failed'` for a \
                 table that is not broken. This is 0209's `exception when others` \
                 catching 40001/40P01; 0210 re-raises them above the `when others` \
                 handler."
            );
        }
        Err(error) => error,
    };

    let classified = tp_db::DbError::from(error);
    assert!(
        classified.is_retryable_serialization(),
        "the error did reach the caller, but not as something the retry loop will \
         act on. `tx::transaction` retries exactly what \
         `DbError::is_retryable_serialization` accepts — 40001 and 40P01 — so an \
         error that propagates under any other classification is still a retry \
         that will not happen. Got {classified:?}"
    );
}

/// The wedged-default case is still contained after 0210. Positive control for
/// the test above: narrowing the handler must not narrow the containment.
///
/// This is deliberately the same experiment as
/// `a_wedged_default_partition_does_not_stop_maintenance_for_the_rest_of_the_estate`,
/// re-run through the *Rust* caller rather than through raw SQL, because 0210
/// changes the handler that test depends on and "both directions or the change
/// is unproven" is the whole point of task #85.
#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_table_partition_maintenance_could_not_prune_is_named_in_the_class_report() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let ctx = common::TestCtx::on(url).with_system_clock().build();

    drop_probe(&pool, REPORT_WEDGED).await;
    register_probe(&pool, REPORT_WEDGED).await;
    sqlx::query(AssertSqlSafe(format!(
        "insert into {REPORT_WEDGED} (id, at) values (gen_random_uuid(), now())"
    )))
    .execute(&pool)
    .await
    .expect("the wedging row inserts");

    // A synthetic class pointed at the probe rather than at `event`.
    //
    // `event` really is a `partition_drop` target — `retention_class.event_log`
    // — so the branch under test is reachable in production and this is not a
    // hypothetical. But wedging `event` on the shared database would leave ~130
    // other test binaries running against exactly the broken state this file is
    // about. The branch reads `action = 'failed'` rows for `class.target_table`
    // and nothing else, so a probe table exercises it identically and poisons
    // nobody.
    let class = RetentionClass {
        key: "tp85_probe_class".to_owned(),
        description: String::new(),
        default_days: Some(365),
        target_table: REPORT_WEDGED.to_owned(),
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

    let service = RetentionService::new(ctx);
    let outcome = service.drop_expired_partitions(&class, floor).await;

    // Negative control, before cleanup: remove the parked row and run the very
    // same call again. Without this, a probe table that failed for some reason
    // of its own — a missing GRANT, a malformed fixture — would satisfy every
    // assertion below and the test would be reporting that the branch fires,
    // not that the wedge is what fires it.
    let _ = sqlx::query(AssertSqlSafe(format!("delete from {REPORT_WEDGED}")))
        .execute(&pool)
        .await;
    let unwedged = service.drop_expired_partitions(&class, floor).await;

    drop_probe(&pool, REPORT_WEDGED).await;

    // ── assertions, after cleanup ───────────────────────────────────────────
    let report = outcome.expect(
        "a wedged table is a per-table failure the sweep reports, not an error it \
         propagates — if this is an `Err` the containment 0209 added has regressed",
    );

    let reason = report.skipped.clone().unwrap_or_default();
    assert!(
        !reason.is_empty(),
        "the class reported nothing at all for a table whose partition could not \
         be created. `record_run` writes `status = 'skipped'` whenever \
         `report.skipped` is set and `error = null` when it is not, so an empty \
         reason here is a `retention_run` row that says a table was skipped and \
         declines to say why — the clean-looking silence this branch exists to \
         prevent. Report was {report:?}"
    );
    assert!(
        reason.contains(REPORT_WEDGED),
        "the reason must name the table that is not being pruned, or an operator \
         reading `retention_run.error` cannot tell which one is growing. Got: \
         {reason}"
    );
    assert!(
        reason.contains(&format!("{REPORT_WEDGED}_p")),
        "the reason must name the partition that could not be created, not only \
         the table — that name is what turns `why is this table still growing` \
         into a `\\d+` and not an archaeology exercise. Got: {reason}"
    );
    assert_eq!(
        report.partitions_dropped, 0,
        "a table whose maintenance failed dropped nothing; counting a drop here \
         would put a deletion into `retention_run.partitions_dropped` that never \
         happened. Got: {report:?}"
    );

    let clean = unwedged.expect("the same class runs cleanly once the row is gone");
    assert_eq!(
        clean.skipped, None,
        "with the parked row deleted the identical call must report nothing to \
         skip. It did not, so the `failed` above was not caused by the wedge and \
         nothing in this test is measuring what it claims to. Got: {clean:?}"
    );
}

/// The reason a class was skipped must survive into `retention_run.error`.
///
/// # Why this is the link that matters
///
/// Everything above stops at the `ClassReport`. That value is in memory, and
/// the only place it becomes something an operator can read tomorrow morning is
/// `record_run` (services/retention.rs), which writes
/// `status = 'skipped'` and
/// `error = {"code": "retention_skipped", "message": <report.skipped>}`.
///
/// If that link ever broke — a `None` where the reason should be, a `status`
/// that stayed `succeeded` — the whole chain this file is about would still
/// pass its other tests and still produce silence at the end: a
/// `retention_run` row saying a class was skipped, with a null `error`, for a
/// table quietly not being pruned. That is the exact shape of the failure task
/// #78 exists to prevent, and it had never been executed — only read.
///
/// # Why a catalogue row is created
///
/// `retention_run.class` is a foreign key onto `retention_class(key)`
/// (0144:52), so a run cannot be recorded for a probe class that is not in the
/// catalogue. The row is inserted, used, and deleted; the real classes are not
/// touched, and neither is any real retention target.
#[tokio::test]
#[serial_test::serial(tp83_partition_registry)]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_reason_a_class_was_skipped_is_readable_in_retention_run() {
    let url = common::require_database_url();
    let pool = PgPool::connect(&url)
        .await
        .expect("the test database is reachable");
    let clock = tp_domain::clock::SystemClock;
    let ctx = common::TestCtx::on(url).with_system_clock().build();

    let _ = sqlx::query("delete from retention_run where class = $1")
        .bind(RUN_CLASS)
        .execute(&pool)
        .await;
    let _ = sqlx::query("delete from retention_class where key = $1")
        .bind(RUN_CLASS)
        .execute(&pool)
        .await;
    drop_probe(&pool, RUN_WEDGED).await;

    register_probe(&pool, RUN_WEDGED).await;
    sqlx::query(AssertSqlSafe(format!(
        "insert into {RUN_WEDGED} (id, at) values (gen_random_uuid(), now())"
    )))
    .execute(&pool)
    .await
    .expect("the wedging row inserts");
    let landed: String = sqlx::query_scalar(AssertSqlSafe(format!(
        "select tableoid::regclass::text from {RUN_WEDGED} limit 1"
    )))
    .fetch_one(&pool)
    .await
    .expect("the wedging row reads back");

    sqlx::query(
        "insert into retention_class \
             (key, description, default_days, target_table, method, min_days, tenant_editable) \
         values ($1, 'task #85 probe; deleted by the test that made it', 365, $2, \
                 'partition_drop', 1, false)",
    )
    .bind(RUN_CLASS)
    .bind(RUN_WEDGED)
    .execute(&pool)
    .await
    .expect("the probe catalogue row is inserted");

    let class = RetentionClass {
        key: RUN_CLASS.to_owned(),
        description: String::new(),
        default_days: Some(365),
        target_table: RUN_WEDGED.to_owned(),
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

    let service = RetentionService::new(ctx);
    let started_at = tp_domain::clock::Clock::now(&clock);
    let cutoff = started_at;

    let skipped_report = service
        .drop_expired_partitions(&class, floor)
        .await
        .expect("a wedged table is a contained per-table failure, not an error");
    let recorded = service
        .record_run(None, &skipped_report, cutoff, started_at)
        .await;

    // Selected by `started_at`, not by "the newest row". The control below
    // records a second run for the same class, and both would otherwise be
    // ordered by a column they share — which is how the first run of this test
    // read the skipped row twice and failed its own control.
    let skipped_row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "select status, error->>'code', error->>'message' from retention_run \
          where class = $1 and started_at = $2",
    )
    .bind(RUN_CLASS)
    .bind(started_at)
    .fetch_optional(&pool)
    .await
    .expect("the retention_run row reads back");

    // The control: the identical path with nothing to report. Without it, a
    // `record_run` that hardcoded `'skipped'` and a fixed error blob would
    // satisfy every assertion above.
    let _ = sqlx::query(AssertSqlSafe(format!("delete from {RUN_WEDGED}")))
        .execute(&pool)
        .await;
    let clean_report = service.drop_expired_partitions(&class, floor).await;
    let control_started_at = started_at + chrono::Duration::seconds(1);
    let clean_recorded = match &clean_report {
        Ok(report) => Some(
            service
                .record_run(None, report, cutoff, control_started_at)
                .await,
        ),
        Err(_) => None,
    };
    let clean_row: Option<(String, Option<String>)> = sqlx::query_as(
        "select status, error->>'message' from retention_run \
          where class = $1 and started_at = $2",
    )
    .bind(RUN_CLASS)
    .bind(control_started_at)
    .fetch_optional(&pool)
    .await
    .expect("the second retention_run row reads back");

    let _ = sqlx::query("delete from retention_run where class = $1")
        .bind(RUN_CLASS)
        .execute(&pool)
        .await;
    let _ = sqlx::query("delete from retention_class where key = $1")
        .bind(RUN_CLASS)
        .execute(&pool)
        .await;
    drop_probe(&pool, RUN_WEDGED).await;

    // ── assertions, after cleanup ───────────────────────────────────────────
    assert_eq!(
        landed,
        format!("{RUN_WEDGED}_default"),
        "the fixture must actually park a row in the default partition, or there \
         is no wedge and there is nothing for the class to report"
    );
    let reason = skipped_report.skipped.clone().unwrap_or_default();
    assert!(
        !reason.is_empty(),
        "the class must have something to say before this test can check that it \
         gets written down. Report was {skipped_report:?}"
    );
    recorded.expect("recording a skipped run must succeed");

    let (status, code, message) = skipped_row.expect(
        "`record_run` wrote no `retention_run` row at all for a class that was \
         skipped, so the reason exists nowhere an operator can reach it",
    );
    assert_eq!(
        status, "skipped",
        "a class that reported a reason must be recorded as `skipped`; \
         `succeeded` here would hide a table that is not being pruned behind a \
         green run"
    );
    assert_eq!(
        code.as_deref(),
        Some("retention_skipped"),
        "`retention_run.error` must carry the machine-readable code, or an \
         alerting query cannot pick these rows out from the other ways a run \
         can carry an error"
    );
    assert_eq!(
        message.as_deref(),
        Some(reason.as_str()),
        "the reason the class gave must be the reason the run records, verbatim. \
         `retention_run.error` is the ONLY place it survives: a `skipped` row \
         with a null or lossy message is the clean-looking silence this whole \
         chain exists to prevent — an operator sees that retention ran, sees it \
         skipped something, and cannot find out what or why"
    );
    assert!(
        message.as_deref().is_some_and(|m| m.contains(RUN_WEDGED)),
        "the recorded message must name the table that is not being pruned. \
         Got {message:?}"
    );

    // The control, asserted last so its failure cannot be mistaken for the
    // subject's.
    let clean = clean_report.expect("the same class runs cleanly once the row is gone");
    assert_eq!(
        clean.skipped, None,
        "with the parked row deleted the identical call must report nothing to \
         skip, or the `skipped` above was not caused by the wedge. Got {clean:?}"
    );
    clean_recorded
        .expect("the control run was recorded")
        .expect("recording a clean run must succeed");
    let (clean_status, clean_message) =
        clean_row.expect("the control's `retention_run` row must exist");
    assert_eq!(
        clean_status, "succeeded",
        "a class with nothing to skip must be recorded as `succeeded`, or \
         `status` is not carrying information and the assertion above is \
         satisfied by a constant"
    );
    assert_eq!(
        clean_message, None,
        "a run with nothing to report must leave `error` null, or the message \
         asserted above is not evidence of anything either"
    );
}
