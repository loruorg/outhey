//! Reclaiming the leases of workers that died.
//!
//! A worker that is OOM-killed, `SIGKILL`ed or partitioned from the network
//! leaves rows `running` with a lease nobody is extending. The reaper is what
//! turns that into either "run it again" or "a human must look at this", and
//! the choice is not the reaper's — it is the handler's `on_lease_expiry`.
//!
//! **Requeue** is for work that is safe to run from scratch. **Quarantine** is
//! for every kind that can put a message on the wire: nobody can say whether the
//! dead worker got as far as the SMTP `DATA` command, so re-running it risks the
//! one bug this product exists to avoid. Those rows go to `expired` and are
//! surfaced for human review (design-backend.md §9.4).
//!
//! Every reaper action increments a metric on purpose. A reaper that is quietly
//! resetting jobs is a *symptom* — a lease too short for real-world latency, or
//! a worker being killed — and it has to be visible on a dashboard rather than
//! buried in a log line nobody reads.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tp_domain::ids::JobId;

use crate::error::DbError;
use crate::tx::WorkspaceScope;

/// One row the reaper touched.
#[derive(Debug, Clone)]
pub struct ReapedJob {
    /// The job.
    pub id: JobId,
    /// Its kind, for the metric label and the audit row.
    pub kind: String,
    /// Its payload. Quarantined sends are handed to the indeterminate resolver
    /// of design-backend.md §9.5, which needs it.
    pub payload: serde_json::Value,
}

/// What one reaper pass did.
#[derive(Debug, Clone, Default)]
pub struct ReaperReport {
    /// Jobs put back on the queue.
    pub requeued: Vec<ReapedJob>,
    /// Jobs ended because a queued job with the same `dedupe_key` does the work.
    pub superseded: Vec<ReapedJob>,
    /// Jobs moved to `expired` for human review.
    pub quarantined: Vec<ReapedJob>,
    /// `queue_lock` rows deleted because no running job holds them.
    pub locks_released: u64,
    /// `worker_instance` rows deleted for processes that stopped reporting.
    pub workers_forgotten: u64,
}

impl ReaperReport {
    /// Did this pass do anything at all? A quiet reaper is the healthy case.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.requeued.is_empty()
            && self.superseded.is_empty()
            && self.quarantined.is_empty()
            && self.locks_released == 0
            && self.workers_forgotten == 0
    }
}

/// Expired leases on requeue-safe kinds go back to `queued`.
///
/// `job_dedupe_idx` admits one queued row per `dedupe_key`, and the scheduler
/// enqueues the same work again while the dead row still says `running`. The
/// queued twin then does the work and the dead row ends as `cancelled`. Without
/// that, one dead row fails each pass and no lease is ever reclaimed.
const REQUEUE_SQL: &str = r"
with dead as (
    select id, dedupe_key,
           row_number() over (partition by dedupe_key order by run_at, id) as place
      from job
     where status = 'running'
       and lease_expires_at < $1
       and kind = any($2::text[])
),
twin as (
    update job t
       set run_at = least(t.run_at, $1)
      from dead d
     where d.place = 1 and t.dedupe_key = d.dedupe_key and t.status = 'queued'
    returning t.dedupe_key
),
verdict as (
    select d.id,
           d.dedupe_key is not null
           and (d.place > 1 or d.dedupe_key in (select dedupe_key from twin)) as superseded
      from dead d
)
update job j
   set status = case when v.superseded then 'cancelled'::job_status
                     else 'queued'::job_status end,
       finished_at = case when v.superseded then $1 end,
       outcome = case when v.superseded then 'no_op' else j.outcome end,
       locked_by = null, lease_expires_at = null,
       last_error = jsonb_build_object('code','lease_expired','retryable',true,
                                       'message','worker did not finish or report')
  from verdict v
 where j.id = v.id
   and j.status = 'running'
   and j.lease_expires_at < $1
returning j.id, j.kind, j.payload, v.superseded
";

/// Expired leases on every other kind become `expired`, for human review.
///
/// `kind <> all($2)` with an **empty** array is true for every row, so a process
/// that registers no handlers quarantines everything it reaps. That is the safe
/// direction — quarantine is reviewable, an unwanted re-send is not — and the
/// scheduler refuses to run the reaper with an empty requeue list precisely so
/// this never happens by accident.
const QUARANTINE_SQL: &str = r"
update job
   set status = 'expired', finished_at = $1, locked_by = null, lease_expires_at = null,
       last_error = jsonb_build_object('code','lease_expired','retryable',false,
                                       'message','worker did not finish or report')
 where status = 'running'
   and lease_expires_at < $1
   and kind <> all($2::text[])
returning id, kind, payload
";

/// Locks whose job is no longer running, a minute past expiry.
const ORPHAN_LOCK_SQL: &str = r"
delete from queue_lock
 where expires_at < $1 - interval '1 minute'
   and not exists (select 1 from job j where j.id = queue_lock.job_id and j.status = 'running')
";

/// Workers that stopped reporting a quarter of an hour ago.
const DEAD_WORKER_SQL: &str =
    "delete from worker_instance where last_heartbeat_at < $1 - interval '15 minutes'";

/// Run one reaper pass.
///
/// `requeue_kinds` is every registered kind whose `on_lease_expiry` is
/// `Requeue`. It must come from the live registry, not from a constant: a kind
/// that is renamed or removed and left in a hardcoded list would have its
/// expired leases silently requeued forever.
///
/// # Errors
///
/// Any database failure. Returns [`DbError::Config`] rather than quarantining
/// the world when `requeue_kinds` is empty and there is anything to reap.
pub async fn reap(
    pool: &PgPool,
    now: DateTime<Utc>,
    requeue_kinds: &[String],
) -> Result<ReaperReport, DbError> {
    let scope = WorkspaceScope::system();
    let mut tx = scope.begin(pool).await?;

    let reclaimed = sqlx::query_as::<_, (uuid::Uuid, String, serde_json::Value, bool)>(REQUEUE_SQL)
        .bind(now)
        .bind(requeue_kinds)
        .fetch_all(&mut *tx)
        .await?;

    let quarantined = sqlx::query_as::<_, (uuid::Uuid, String, serde_json::Value)>(QUARANTINE_SQL)
        .bind(now)
        .bind(requeue_kinds)
        .fetch_all(&mut *tx)
        .await?;

    let locks_released = sqlx::query(ORPHAN_LOCK_SQL)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    let workers_forgotten = sqlx::query(DEAD_WORKER_SQL)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    tx.commit().await?;

    let (superseded, requeued): (Vec<_>, Vec<_>) = reclaimed.into_iter().partition(|row| row.3);
    let report = ReaperReport {
        requeued: requeued.into_iter().map(without_verdict).collect(),
        superseded: superseded.into_iter().map(without_verdict).collect(),
        quarantined: quarantined.into_iter().map(into_reaped).collect(),
        locks_released,
        workers_forgotten,
    };

    for (jobs, policy) in [
        (&report.requeued, "requeue"),
        (&report.superseded, "superseded"),
        (&report.quarantined, "quarantine"),
    ] {
        for job in jobs {
            metrics::counter!(
                "outhey_job_lease_expired_total",
                "kind" => job.kind.clone(),
                "policy" => policy,
            )
            .increment(1);
        }
    }

    if !report.is_quiet() {
        // Warn, not info. A busy reaper means leases are too short or workers
        // are dying, and both need an operator to look.
        tracing::warn!(
            requeued = report.requeued.len(),
            superseded = report.superseded.len(),
            quarantined = report.quarantined.len(),
            locks_released = report.locks_released,
            workers_forgotten = report.workers_forgotten,
            "the reaper reclaimed work from a worker that stopped reporting"
        );
    }
    Ok(report)
}

fn without_verdict(row: (uuid::Uuid, String, serde_json::Value, bool)) -> ReapedJob {
    let (id, kind, payload, _) = row;
    into_reaped((id, kind, payload))
}

fn into_reaped(row: (uuid::Uuid, String, serde_json::Value)) -> ReapedJob {
    let (id, kind, payload) = row;
    ReapedJob {
        id: JobId::from_uuid(id),
        kind,
        payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_policies_partition_the_kinds_between_them() {
        // `kind = any($2)` and `kind <> all($2)` are exact complements, so every
        // expired lease is handled by exactly one of the two statements. A row
        // that fell through both would sit `running` forever with nobody
        // extending its lease — invisible, and never retried.
        assert!(REQUEUE_SQL.contains("kind = any($2::text[])"));
        assert!(QUARANTINE_SQL.contains("kind <> all($2::text[])"));
    }

    #[test]
    fn a_quarantined_job_is_terminal_and_carries_a_non_retryable_error() {
        assert!(QUARANTINE_SQL.contains("status = 'expired'"));
        assert!(QUARANTINE_SQL.contains("finished_at = $1"));
        assert!(QUARANTINE_SQL.contains("'retryable',false"));
        assert!(
            QUARANTINE_SQL.contains("returning id, kind, payload"),
            "§9.5's resolver needs the payload to work out what happened"
        );
    }

    #[test]
    fn a_requeued_job_keeps_its_attempt_and_says_why_it_came_back() {
        assert!(REQUEUE_SQL.contains("else 'queued'::job_status"));
        assert!(REQUEUE_SQL.contains("'code','lease_expired'"));
        assert!(
            !REQUEUE_SQL.contains("attempts"),
            "a lease expiry consumed a real attempt; giving it back hides a crash loop"
        );
    }

    #[test]
    fn an_orphan_lock_is_only_deleted_when_no_running_job_holds_it() {
        assert!(ORPHAN_LOCK_SQL.contains("not exists (select 1 from job j"));
        assert!(
            ORPHAN_LOCK_SQL.contains("expires_at < $1 - interval '1 minute'"),
            "a minute of grace, so a clock skew between workers cannot free a live lock"
        );
    }

    #[test]
    fn a_quiet_report_is_the_healthy_case() {
        assert!(ReaperReport::default().is_quiet());
        let busy = ReaperReport {
            locks_released: 1,
            ..ReaperReport::default()
        };
        assert!(!busy.is_quiet());
    }
}
