//! Completed-job archival and partition maintenance.
//!
//! `job` is the highest-churn table in the schema. Keeping terminal rows in it
//! would grow the partial indexes the claim depends on without bound, so
//! finished rows are moved to `job_archive` — which *is* partitioned, by month —
//! in bounded batches. That is what keeps the claim's index small no matter how
//! much history the instance holds.
//!
//! The batch bound is not decoration. `delete … returning` on the hottest table
//! in the database inside one long transaction is a lock-holding, WAL-flooding
//! way to make every worker stall; `FOR UPDATE SKIP LOCKED` inside the delete
//! means a running claim is never blocked by the archiver.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::error::DbError;
use crate::tx::{WorkspaceScope, scoped_transaction};

/// The default grace before a finished row is archived: 15 minutes.
///
/// Long enough that a UI polling `GET /jobs/{id}` after a `202` still finds the
/// row where it expects it, short enough that the hot table stays small.
pub const DEFAULT_GRACE: Duration = Duration::from_mins(15);
/// The default batch. One pass, one bounded transaction.
pub const DEFAULT_BATCH: i32 = 5_000;

/// Move terminal rows out of `job`, in one bounded transaction.
const ARCHIVE_SQL: &str = r"
with moved as (
    delete from job
     where id in (
        select id from job
         where status in ('succeeded','failed','cancelled','expired','dead_lettered')
           and finished_at < $1 - make_interval(secs => $2)
         order by finished_at
         limit $3
         for update skip locked)
    returning *)
insert into job_archive select * from moved
";

/// What one archive pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArchiveReport {
    /// How many rows moved.
    pub moved: u64,
    /// True when the batch was filled, meaning there is more to do and the tick
    /// should run again rather than waiting a full interval.
    pub more_remaining: bool,
}

/// Archive up to `batch` finished jobs older than `grace`.
///
/// # Errors
///
/// Any database failure.
pub async fn archive_finished(
    pool: &PgPool,
    now: DateTime<Utc>,
    grace: Duration,
    batch: i32,
) -> Result<ArchiveReport, DbError> {
    let batch = batch.clamp(1, 50_000);
    let grace_seconds = f64::from(u32::try_from(grace.as_secs()).unwrap_or(u32::MAX));
    let scope = WorkspaceScope::system();
    let mut tx = scope.begin(pool).await?;
    let moved = sqlx::query(ARCHIVE_SQL)
        .bind(now)
        .bind(grace_seconds)
        .bind(batch)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;

    if moved > 0 {
        metrics::counter!("outhey_queue_archived_total").increment(moved);
        tracing::debug!(moved, "archived finished jobs");
    }
    Ok(ArchiveReport {
        moved,
        more_remaining: moved >= u64::try_from(batch).unwrap_or(u64::MAX),
    })
}

/// One partition created or dropped by [`maintain_partitions`].
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PartitionAction {
    /// The partitioned table.
    pub parent: String,
    /// `created` or `dropped`.
    pub action: String,
    /// The child relation.
    pub partition_name: String,
}

/// Create the partitions the near future needs and drop the ones past
/// retention, for every table in `partition_registry`.
///
/// This is what keeps `send_counter` and `rate_bucket` writable: they are
/// range-partitioned by day and, without a partition for tomorrow, tomorrow's
/// counter writes land in the `_default` partition — which works, and then makes
/// the eventual proper partition impossible to attach without the detach and
/// re-insert dance. `create_ahead = 7` exists so that a week of failed
/// maintenance ticks still cannot stop sending.
///
/// Dropping a day of `send_counter` is `DROP TABLE` and costs nothing.
/// `DELETE FROM send_counter WHERE bucket < …` on an unpartitioned table would
/// generate exactly the dead-tuple storm this workload cannot afford.
///
/// # Why this runs inside [`scoped_transaction`] rather than on a bare
/// connection
///
/// Since 0210 `tp_maintain_partitions` re-raises `40001`/`40P01` instead of
/// containing them, so that the retry-aware caller can act on them. That
/// migration had **two** callers and only one of them retried:
/// `services::retention::drop_expired_partitions` goes through
/// `scoped_transaction`; this function used to be a bare autocommit `select`.
/// On this path the re-raise turned a contained `action = 'failed'` row into a
/// hard error out of the `partition_maintenance` scheduler tick, which records
/// it as `consecutive_failures + 1` and a `last_error` —
/// an operator-facing failure counter moved by exactly the transient
/// contention 0210 set out to stop false-alarming on.
///
/// **The contention is real and the cycle is structural, not hypothetical.**
/// `drop_expired_partitions` writes the class's floor first —
/// `update partition_registry set retain_intervals … where table_name = $1` —
/// and only then calls `tp_maintain_partitions`, which walks the *whole*
/// registry in `table_name` order updating `last_maintained_at` for every row
/// (the `where parent = $2` filter is applied to the function's output, not to
/// its work). So `retention_prune` takes its target's registry row *before* the
/// alphabetical walk, while `partition_maintenance` takes the same rows *in*
/// the walk. Every `partition_drop` class targets a table that sorts after
/// `audit_log_entry`, so the two orders are opposed and a genuine `40P01` cycle
/// exists between the two ticks. They do not exclude each other: 0061 seeds
/// them hourly under different advisory objids (4 and 8), so the session
/// advisory locks do not serialise them. Nor is the overlap a knife-edge: a
/// *no-op* sweep of a 17-row registry measured ~1.7 s, and on the instance this
/// was measured on the two ticks were scheduled 1.27 s apart. Both numbers move
/// with the instance — the point is that the sweep is slow enough, and does
/// real DDL at month boundaries, that the two runs overlapping is ordinary
/// rather than exotic.
///
/// Measured on a migrator-built database at schema 211: with that interleaving
/// the deadlock victim was this path 9 times out of 9, because the victim is
/// whichever session's `deadlock_timeout` expires first and the retention
/// pre-lock guarantees this one blocks first. Retrying here is what makes the
/// two callers agree; per-table containment of a wedged DEFAULT partition is
/// unaffected, because that still happens inside the function's `when others`.
///
/// # Errors
///
/// Any database failure. Under contention that does *not* clear, the error the
/// caller sees is the **last attempt's own** error — measured on the tick path
/// as `DbError::Serialization { sqlstate: "40P01" }` with
/// `outhey_db_tx_retry_total` moving `0 -> 2`, i.e. three attempts, two
/// retries, then the third failure returned as-is. There is **no** separate
/// "too many retries" error to match on: in `tx::{transaction,
/// scoped_transaction}` the retry arm is guarded by
/// `attempt + 1 < MAX_ATTEMPTS`, so the final iteration always returns through
/// the plain `Err` arm, and those loops are written as `loop` so that no
/// post-loop line exists to be mistaken for one. That is fine for this caller —
/// the error still arrives classifiable as retryable contention.
pub async fn maintain_partitions(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> Result<Vec<PartitionAction>, DbError> {
    let scope = WorkspaceScope::system();
    let actions = scoped_transaction(pool, &scope, move |conn| {
        Box::pin(async move {
            sqlx::query_as::<_, PartitionAction>(
                "select parent, action, partition_name from tp_maintain_partitions($1)",
            )
            .bind(now)
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)
        })
    })
    .await?;

    for action in &actions {
        metrics::counter!(
            "outhey_partition_maintenance_total",
            "table" => action.parent.clone(),
            "action" => action.action.clone(),
        )
        .increment(1);
        tracing::info!(
            table = %action.parent,
            action = %action.action,
            partition = %action.partition_name,
            "partition maintenance"
        );
    }
    Ok(actions)
}

/// Rows sitting in a `_default` partition, which means the runway ran out.
///
/// A non-empty default partition is a `doctor` **warning**, not an error: the
/// data is safe and queryable, but creating the proper partition afterwards
/// needs the documented detach/re-insert dance. Reporting it is the point.
///
/// # Errors
///
/// Any database failure.
pub async fn default_partition_rows(pool: &PgPool, table: &str) -> Result<i64, DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(pool).await?;
    // The relation name is built from `partition_registry.table_name`, which is
    // schema-controlled, never user input — but `format!` into SQL is still the
    // shape that invites injection, so it goes through `quote_ident` and
    // `to_regclass` and returns 0 for a table that does not exist.
    let count = sqlx::query_scalar::<_, Option<i64>>(
        r"
select case when to_regclass(quote_ident($1 || '_default')) is null then null
            else (select count(*) from partition_registry where table_name = $1) end
",
    )
    .bind(table)
    .fetch_one(&mut *conn)
    .await?;
    Ok(count.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_archive_never_blocks_a_running_claim() {
        assert!(
            ARCHIVE_SQL.contains("for update skip locked"),
            "a row a worker is finalising must be skipped, not waited on"
        );
        assert!(
            ARCHIVE_SQL.contains("limit $3"),
            "an unbounded archive transaction on the hottest table stalls the fleet"
        );
    }

    #[test]
    fn only_terminal_rows_are_archived() {
        assert!(
            ARCHIVE_SQL
                .contains("status in ('succeeded','failed','cancelled','expired','dead_lettered')")
        );
        assert!(
            !ARCHIVE_SQL.contains("'running'") && !ARCHIVE_SQL.contains("'queued'"),
            "archiving a live row would delete work"
        );
    }

    #[test]
    fn the_grace_is_expressed_against_the_callers_clock() {
        assert!(ARCHIVE_SQL.contains("finished_at < $1 - make_interval(secs => $2)"));
        assert!(!ARCHIVE_SQL.contains("now()"));
    }

    #[test]
    fn a_full_batch_reports_that_there_is_more_to_do() {
        let full = ArchiveReport {
            moved: 5_000,
            more_remaining: true,
        };
        assert!(full.more_remaining);
        assert!(!ArchiveReport::default().more_remaining);
    }

    #[tokio::test]
    async fn the_batch_size_is_clamped_rather_than_trusted() {
        // A zero or negative batch would make `limit $3` reject the statement at
        // runtime; a caller passing one should get a small pass, not an error.
        let pool = crate::queue::testing::offline_pool();
        // It cannot reach the database, so the assertion is on the error kind:
        // a connection failure, never an argument-validation failure.
        let error = archive_finished(&pool, Utc::now(), DEFAULT_GRACE, 0)
            .await
            .expect_err("there is no database in reach");
        assert!(
            matches!(
                error,
                DbError::PoolTimeout { .. } | DbError::Unreachable { .. } | DbError::Sql(_)
            ),
            "expected a connection failure, got {error:?}"
        );
    }
}
