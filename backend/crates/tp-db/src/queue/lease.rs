//! Lease, heartbeat and fencing token.
//!
//! # The fence
//!
//! Every write a worker makes to a job it claimed is qualified with
//! `and locked_by = $holder and status = 'running'`. A worker whose lease was
//! stolen — because it was `SIGSTOP`ped, its container was frozen, or a
//! neighbouring process caused a long pause — therefore affects **zero rows**,
//! and finds out on its next heartbeat rather than by corrupting the new
//! holder's state.
//!
//! `JobError::Fenced` is what that becomes upstream. A fenced worker must not
//! write: [`finalize`] returns `false` and the caller records
//! `outhey_job_fenced_total` and nothing else. For a `send.email` job the
//! fence is caught by the compare-and-swap in design-backend.md §9.2 regardless,
//! which is why the double-send guarantee does not depend on leases being
//! correct.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use tp_domain::ids::JobId;

use crate::error::DbError;
use crate::queue::{JobFailure, JobRow, WorkerId};
use crate::tx::WorkspaceScope;

/// Extend both leases. Zero rows affected means this worker has been fenced.
///
/// The `lock_ok` CTE is a data-modifying CTE, so it runs whether or not the
/// outer statement references it, and the outer `exists (select 1 from lock_ok)`
/// makes the job update conditional on the lock update having succeeded. Both
/// have to be ours, or neither is extended.
const HEARTBEAT_SQL: &str = r"
with lock_ok as (
    update queue_lock
       set expires_at = $4 + make_interval(secs => $5)
     where lock_key = $3 and holder = $2 and job_id = $1
    returning 1)
update job
   set lease_expires_at = $4 + make_interval(secs => $5)
 where id = $1
   and locked_by = $2
   and status = 'running'
   and ($3::text is null or exists (select 1 from lock_ok))
returning id
";

/// Extend this worker's lease on a running job.
///
/// Returns `false` when the lease is gone — the row is no longer `running`,
/// `locked_by` is somebody else, or the `queue_lock` row was stolen. The caller
/// must abort the job immediately and write nothing.
///
/// # Errors
///
/// Any database failure. A failure is *not* a fence: the caller keeps working
/// and retries the heartbeat, because a transient network error must not abort a
/// send that is halfway through an SMTP conversation.
pub async fn heartbeat(
    pool: &PgPool,
    job: JobId,
    holder: WorkerId,
    lock_key: Option<&str>,
    now: DateTime<Utc>,
    lease_seconds: i32,
) -> Result<bool, DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(pool).await?;
    let row = sqlx::query_scalar::<_, uuid::Uuid>(HEARTBEAT_SQL)
        .bind(job.as_uuid())
        .bind(holder.as_uuid())
        .bind(lock_key)
        .bind(now)
        .bind(lease_seconds)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.is_some())
}

/// How a job ended.
///
/// One enum rather than four functions, because the four SQL statements differ
/// only in their `SET` list and the decision between them is a single `match` in
/// the worker — where it is reviewable — instead of four call sites.
#[derive(Debug, Clone)]
pub enum Finalize {
    /// Terminal success. `outcome` is `done` or `no_op`; `no_op` is recorded
    /// distinctly so "silently did nothing" is visible in metrics rather than
    /// indistinguishable from work.
    Success {
        /// `done` | `no_op`.
        outcome: &'static str,
        /// A bounded, handler-supplied summary.
        result: Option<serde_json::Value>,
    },
    /// A failed, non-final attempt. `run_at` comes from the full-jitter curve.
    Retry {
        /// When to try again.
        run_at: DateTime<Utc>,
        /// The structured failure.
        error: JobFailure,
    },
    /// The handler asked to be rescheduled. **Does not consume an attempt** —
    /// only genuine errors do (design-backend.md §8.8) — so `attempts` is
    /// decremented back to undo the increment the claim made.
    Snooze {
        /// When to run again. Authoritative; it overrides the backoff curve.
        run_at: DateTime<Utc>,
        /// Why, as a stable code, so a snooze loop is diagnosable.
        reason: JobFailure,
    },
    /// Attempts exhausted, an `Abandon`, an unknown kind, or a panic.
    Dead {
        /// True for `failed` (attempts ran out on something retryable), false
        /// for `dead_lettered` (it will never work).
        exhausted: bool,
        /// The structured failure.
        error: JobFailure,
    },
    /// An operator cancelled it while it ran.
    Cancelled,
}

impl Finalize {
    /// The status this finalisation writes, for logs and metrics.
    #[must_use]
    pub const fn status(&self) -> super::JobStatus {
        match self {
            Self::Success { .. } => super::JobStatus::Succeeded,
            Self::Retry { .. } | Self::Snooze { .. } => super::JobStatus::Queued,
            Self::Dead {
                exhausted: true, ..
            } => super::JobStatus::Failed,
            Self::Dead {
                exhausted: false, ..
            } => super::JobStatus::DeadLettered,
            Self::Cancelled => super::JobStatus::Cancelled,
        }
    }

    /// The `outcome` discriminator, for `outhey_job_outcome_total`.
    #[must_use]
    pub const fn outcome(&self) -> &'static str {
        match self {
            Self::Success { outcome, .. } => outcome,
            Self::Retry { .. } => "error",
            Self::Snooze { .. } => "snoozed",
            Self::Dead { .. } => "abandoned",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Terminal success. `$6` is the outcome discriminator.
const FINALIZE_SUCCESS_SQL: &str = r"
with unlock as (
    delete from queue_lock where lock_key = $3 and holder = $2 and job_id = $1)
update job
   set status = 'succeeded', outcome = $6, result = $5,
       finished_at = $4, lease_expires_at = null, locked_by = null
 where id = $1 and locked_by = $2 and status = 'running'
returning id
";

/// Back to `queued`: a retry, a snooze or a job handed back unrun.
///
/// `$7` gives the attempt back and `$8` counts a snooze.
///
/// `job_dedupe_idx` admits one queued row per `dedupe_key`, and the same work
/// can be enqueued again while this row runs. That queued twin then does the
/// work: this row ends as `cancelled` and the twin takes the earlier `run_at`,
/// which is also what an enqueue does when it meets a queued row.
const BACK_TO_QUEUE_SQL: &str = r"
with unlock as (
    delete from queue_lock where lock_key = $3 and holder = $2 and job_id = $1),
twin as (
    update job t
       set run_at = least(t.run_at, $5)
      from job own
     where own.id = $1 and own.locked_by = $2 and own.status = 'running'
       and t.dedupe_key = own.dedupe_key and t.status = 'queued'
    returning t.id)
update job
   set status = case when exists (select 1 from twin) then 'cancelled'::job_status
                     else 'queued'::job_status end,
       finished_at = case when exists (select 1 from twin) then $4 end,
       outcome = case when exists (select 1 from twin) then 'no_op'
                      when $8::boolean then 'snoozed'
                      else outcome end,
       run_at = $5,
       attempts = case when $7::boolean then greatest(attempts - 1, 0) else attempts end,
       snoozes = snoozes + case when $8::boolean then 1 else 0 end,
       last_error = $6, lease_expires_at = null, locked_by = null
 where id = $1 and locked_by = $2 and status = 'running'
returning id
";

/// How a job goes back to `queued`.
struct BackToQueue<'a> {
    run_at: DateTime<Utc>,
    error: &'a JobFailure,
    gives_attempt_back: bool,
    is_snooze: bool,
}

/// Run [`BACK_TO_QUEUE_SQL`].
///
/// A twin that is enqueued between the statement's read and its write is
/// reported by the index. The next pass sees that twin, so the statement runs
/// again instead of leaving the row `running` with nobody to finish it.
async fn back_to_queue(
    conn: &mut PgConnection,
    job: &JobRow,
    holder: WorkerId,
    now: DateTime<Utc>,
    back: &BackToQueue<'_>,
) -> Result<Option<uuid::Uuid>, DbError> {
    let mut passes_left = DEDUPE_RACE_PASSES;
    loop {
        let written = sqlx::query_scalar::<_, uuid::Uuid>(BACK_TO_QUEUE_SQL)
            .bind(job.id.as_uuid())
            .bind(holder.as_uuid())
            .bind(job.lock_key.as_deref())
            .bind(now)
            .bind(back.run_at)
            .bind(back.error.to_json())
            .bind(back.gives_attempt_back)
            .bind(back.is_snooze)
            .fetch_optional(&mut *conn)
            .await
            .map_err(DbError::from);
        passes_left -= 1;
        match written {
            Err(DbError::Conflict { constraint })
                if constraint == DEDUPE_INDEX && passes_left > 0 => {}
            other => return other,
        }
    }
}

/// The unique index that admits one queued row per `dedupe_key`.
const DEDUPE_INDEX: &str = "job_dedupe_idx";

/// How often [`back_to_queue`] runs when enqueues race with it.
const DEDUPE_RACE_PASSES: u8 = 3;

/// Attempts exhausted, `Abandon`, unknown kind, or a panic. `$7` picks
/// `failed` over `dead_lettered`.
const FINALIZE_DEAD_SQL: &str = r"
with unlock as (
    delete from queue_lock where lock_key = $3 and holder = $2 and job_id = $1)
update job
   set status = case when $7::boolean then 'failed'::job_status
                     else 'dead_lettered'::job_status end,
       outcome = 'abandoned', last_error = $6, finished_at = $4,
       lease_expires_at = null, locked_by = null
 where id = $1 and locked_by = $2 and status = 'running'
returning id
";

/// An operator cancelled a running job.
const FINALIZE_CANCELLED_SQL: &str = r"
with unlock as (
    delete from queue_lock where lock_key = $3 and holder = $2 and job_id = $1)
update job
   set status = 'cancelled', outcome = 'abandoned', finished_at = $4,
       lease_expires_at = null, locked_by = null
 where id = $1 and locked_by = $2 and status = 'running'
returning id
";

/// Record how a job ended and release its lock, in one fenced statement.
///
/// Returns `false` when the update affected no rows, which means this worker was
/// fenced while the job ran. **A fenced worker writes nothing** — the new holder
/// owns the row, and a second writer would clobber whatever it recorded.
///
/// # Errors
///
/// Any database failure.
pub async fn finalize(
    pool: &PgPool,
    job: &JobRow,
    holder: WorkerId,
    action: &Finalize,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(pool).await?;

    let affected = match action {
        Finalize::Success { outcome, result } => {
            sqlx::query_scalar::<_, uuid::Uuid>(FINALIZE_SUCCESS_SQL)
                .bind(job.id.as_uuid())
                .bind(holder.as_uuid())
                .bind(job.lock_key.as_deref())
                .bind(now)
                .bind(result.as_ref())
                .bind(*outcome)
                .fetch_optional(&mut *conn)
                .await?
        }
        Finalize::Retry { run_at, error } => {
            let back = BackToQueue {
                run_at: *run_at,
                error,
                gives_attempt_back: false,
                is_snooze: false,
            };
            back_to_queue(&mut conn, job, holder, now, &back).await?
        }
        Finalize::Snooze { run_at, reason } => {
            let back = BackToQueue {
                run_at: *run_at,
                error: reason,
                gives_attempt_back: true,
                is_snooze: true,
            };
            back_to_queue(&mut conn, job, holder, now, &back).await?
        }
        Finalize::Dead { exhausted, error } => {
            sqlx::query_scalar::<_, uuid::Uuid>(FINALIZE_DEAD_SQL)
                .bind(job.id.as_uuid())
                .bind(holder.as_uuid())
                .bind(job.lock_key.as_deref())
                .bind(now)
                .bind(Option::<serde_json::Value>::None)
                .bind(error.to_json())
                .bind(*exhausted)
                .fetch_optional(&mut *conn)
                .await?
        }
        Finalize::Cancelled => {
            sqlx::query_scalar::<_, uuid::Uuid>(FINALIZE_CANCELLED_SQL)
                .bind(job.id.as_uuid())
                .bind(holder.as_uuid())
                .bind(job.lock_key.as_deref())
                .bind(now)
                .fetch_optional(&mut *conn)
                .await?
        }
    };

    let kept_the_lease = affected.is_some();
    if kept_the_lease {
        metrics::counter!(
            "outhey_job_outcome_total",
            "kind" => job.kind.clone(),
            "outcome" => action.outcome(),
        )
        .increment(1);
        if matches!(action, Finalize::Dead { .. }) {
            metrics::counter!("outhey_job_dead_total", "kind" => job.kind.clone()).increment(1);
        }
    } else {
        metrics::counter!("outhey_job_fenced_total", "kind" => job.kind.clone()).increment(1);
        tracing::warn!(
            job = %job.id,
            kind = %job.kind,
            holder = %holder,
            "this worker was fenced while the job ran; the new holder owns the row and \
             nothing was written"
        );
    }
    Ok(kept_the_lease)
}

/// Release a lease without finalising, for a job interrupted by shutdown.
///
/// The row goes straight back to `queued` at `run_at = now` with the attempt
/// given back, so a rolling restart costs latency and not attempts. Only safe
/// for kinds whose work is restartable — the worker checks `on_lease_expiry`
/// before calling it, and quarantine kinds are finalised as `expired` instead.
///
/// # Errors
///
/// Any database failure.
pub async fn release(
    pool: &PgPool,
    job: &JobRow,
    holder: WorkerId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let scope = WorkspaceScope::system();
    let mut conn = scope.acquire(pool).await?;
    let error = JobFailure::retryable("worker_shutdown", "the worker shut down before finishing")
        .stamp(job.attempts, now);
    let back = BackToQueue {
        run_at: now,
        error: &error,
        gives_attempt_back: true,
        is_snooze: false,
    };
    let affected = back_to_queue(&mut conn, job, holder, now, &back).await?;
    Ok(affected.is_some())
}

/// What a process announces about itself in `worker_instance`.
#[derive(Debug, Clone)]
pub struct WorkerRegistration {
    /// The process's identity, also written into every lease it holds.
    pub id: WorkerId,
    /// Hostname, for the operator's worker list.
    pub hostname: String,
    /// Process id.
    pub pid: i32,
    /// The build.
    pub version: String,
    /// `run` or `worker`.
    pub mode: String,
    /// The kinds this build can execute. Empty means "everything".
    pub kinds: Vec<String>,
    /// The concurrency ceiling in force.
    pub concurrency: i32,
}

/// Announce this process. Idempotent — a restart with the same id updates.
///
/// # Errors
///
/// Any database failure.
pub async fn register_worker(
    pool: &PgPool,
    registration: &WorkerRegistration,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        r"
insert into worker_instance
    (id, hostname, pid, version, mode, kinds, concurrency, started_at, last_heartbeat_at)
values ($1,$2,$3,$4,$5,$6,$7,$8,$8)
on conflict (id) do update
   set last_heartbeat_at = excluded.last_heartbeat_at,
       kinds             = excluded.kinds,
       concurrency       = excluded.concurrency,
       shutting_down     = false
",
    )
    .bind(registration.id.as_uuid())
    .bind(&registration.hostname)
    .bind(registration.pid)
    .bind(&registration.version)
    .bind(&registration.mode)
    .bind(&registration.kinds)
    .bind(registration.concurrency.max(1))
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record that this process is alive and how much it has claimed.
///
/// # Errors
///
/// Any database failure.
pub async fn worker_heartbeat(
    pool: &PgPool,
    id: WorkerId,
    now: DateTime<Utc>,
    claimed_delta: i64,
) -> Result<(), DbError> {
    sqlx::query(
        r"
update worker_instance
   set last_heartbeat_at = $2,
       claimed_total     = claimed_total + $3
 where id = $1
",
    )
    .bind(id.as_uuid())
    .bind(now)
    .bind(claimed_delta.max(0))
    .execute(pool)
    .await?;
    Ok(())
}

/// Mark this process as draining, so `/queue/stats` shows why it stopped
/// claiming rather than showing a worker that looks wedged.
///
/// # Errors
///
/// Any database failure.
pub async fn mark_draining(pool: &PgPool, id: WorkerId, now: DateTime<Utc>) -> Result<(), DbError> {
    sqlx::query(
        "update worker_instance set shutting_down = true, last_heartbeat_at = $2 where id = $1",
    )
    .bind(id.as_uuid())
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Remove this process's row on a clean exit.
///
/// A crash leaves the row behind; the reaper deletes rows whose heartbeat is
/// more than fifteen minutes old.
///
/// # Errors
///
/// Any database failure.
pub async fn deregister_worker(pool: &PgPool, id: WorkerId) -> Result<(), DbError> {
    sqlx::query("delete from worker_instance where id = $1")
        .bind(id.as_uuid())
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY_FENCED_STATEMENT: &[(&str, &str)] = &[
        ("success", FINALIZE_SUCCESS_SQL),
        ("back to queue", BACK_TO_QUEUE_SQL),
        ("dead", FINALIZE_DEAD_SQL),
        ("cancelled", FINALIZE_CANCELLED_SQL),
    ];

    #[test]
    fn every_finalisation_is_fenced_on_the_holder_and_the_running_status() {
        // This is the property that makes lease theft safe. Drop either clause
        // from any one statement and a fenced worker silently overwrites the new
        // holder's result.
        for (name, sql) in EVERY_FENCED_STATEMENT {
            assert!(
                sql.contains("where id = $1 and locked_by = $2 and status = 'running'"),
                "{name} is not fenced"
            );
            assert!(
                sql.contains("returning id"),
                "{name} must report whether it affected a row"
            );
        }
    }

    #[test]
    fn every_finalisation_releases_the_lock_it_held() {
        for (name, sql) in EVERY_FENCED_STATEMENT {
            assert!(
                sql.contains(
                    "delete from queue_lock where lock_key = $3 and holder = $2 and job_id = $1"
                ),
                "{name} leaks its queue_lock row"
            );
        }
    }

    #[test]
    fn the_heartbeat_extends_both_leases_or_neither() {
        assert!(HEARTBEAT_SQL.contains("update queue_lock"));
        assert!(HEARTBEAT_SQL.contains("where lock_key = $3 and holder = $2 and job_id = $1"));
        assert!(
            HEARTBEAT_SQL.contains("($3::text is null or exists (select 1 from lock_ok))"),
            "a job with a lock_key must not keep its job lease when the lock was stolen"
        );
    }

    #[test]
    fn a_queued_twin_takes_the_work_over() {
        assert!(
            BACK_TO_QUEUE_SQL.contains("t.dedupe_key = own.dedupe_key and t.status = 'queued'"),
            "two queued rows with one dedupe_key violate job_dedupe_idx"
        );
        assert!(BACK_TO_QUEUE_SQL.contains("set run_at = least(t.run_at, $5)"));
    }

    #[test]
    fn a_dead_letter_distinguishes_exhausted_from_never_going_to_work() {
        assert!(FINALIZE_DEAD_SQL.contains("case when $7::boolean then 'failed'::job_status"));
        assert!(FINALIZE_DEAD_SQL.contains("else 'dead_lettered'::job_status"));
    }

    #[test]
    fn the_status_and_outcome_of_each_finalisation_are_what_the_api_reports() {
        use crate::queue::JobStatus;
        let success = Finalize::Success {
            outcome: "no_op",
            result: None,
        };
        assert_eq!(success.status(), JobStatus::Succeeded);
        assert_eq!(success.outcome(), "no_op");

        let dead = Finalize::Dead {
            exhausted: true,
            error: JobFailure::retryable("smtp_deferred", "451"),
        };
        assert_eq!(dead.status(), JobStatus::Failed);

        let permanent = Finalize::Dead {
            exhausted: false,
            error: JobFailure::permanent("unknown_kind", "no handler"),
        };
        assert_eq!(permanent.status(), JobStatus::DeadLettered);

        let now = Utc::now();
        assert_eq!(
            Finalize::Snooze {
                run_at: now,
                reason: JobFailure::retryable("gmail_rate_4728", "unusual rate"),
            }
            .status(),
            JobStatus::Queued,
            "a snoozed job goes back on the queue, it does not end"
        );
    }

    #[test]
    fn no_finalisation_reads_the_clock_from_the_database() {
        for (name, sql) in EVERY_FENCED_STATEMENT {
            assert!(
                !sql.contains("now()"),
                "{name} must take `now` from the caller"
            );
        }
        assert!(!HEARTBEAT_SQL.contains("now()"));
    }
}
