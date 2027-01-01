//! The atomic claim query of design-backend.md §8.2 (the corrected one).
//!
//! # The bug this module exists in order not to have
//!
//! `research-deliverability.md` §12.1 proposed selecting claimable rows with
//!
//! ```sql
//! where status = 'pending' and run_at <= now()
//!   and (lock_key is null or not exists (
//!         select 1 from job r where r.status = 'running' and r.lock_key = job.lock_key))
//! ```
//!
//! Under `READ COMMITTED` the `NOT EXISTS` subquery reads the transaction's
//! **snapshot**. Workers A and B both take their snapshot before either has
//! committed its `UPDATE … SET status = 'running'`, so both subqueries answer
//! "nothing is running for `mailbox:X`" and both proceed. `FOR UPDATE SKIP
//! LOCKED` does not save it: A and B are looking at *different job rows* that
//! merely share a `lock_key`, so there is no common row to contend on.
//!
//! What follows is worse than a duplicate claim. `job_running_lock_idx` fires a
//! `23505` on B's `UPDATE`, which aborts **B's entire claim transaction** and
//! discards the other nine jobs in its batch. With several workers and one hot
//! mailbox this degenerates into a livelock in which workers repeatedly claim
//! nothing.
//!
//! The fix is to make the lock acquisition itself atomic. `INSERT … ON CONFLICT
//! (lock_key) DO UPDATE … WHERE` takes a row-level lock on the conflicting
//! `queue_lock` row *before* evaluating its `WHERE`, so a concurrent identical
//! statement blocks on that lock and then re-evaluates against **committed**
//! state. A snapshot read cannot do that. Exactly one transaction wins a given
//! `lock_key`, and the loser is skipped in silence: its candidate does not
//! appear in `acquired`, so the final `UPDATE` does not touch it, so the row
//! stays `queued` and is reconsidered on the next poll. No aborted transaction,
//! no lost batch.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tp_domain::ids::JobId;

use crate::error::DbError;
use crate::queue::{JobRow, WorkerId};
use crate::tx::WorkspaceScope;

/// The claim, in full. One transaction, one statement.
///
/// Reproduced from `design-schema.md` §8.2, which is the merged and corrected
/// form of `design-backend.md` §8.3. It is a `const` rather than an inline
/// string so that the exact text is greppable and so the tests below can assert
/// the properties that make it correct.
///
/// ```text
/// -- $1 worker instance id        (uuid)
/// -- $2 batch size                (int)
/// -- $3 kinds this worker handles (text[]); empty array means "all"
/// -- $4 now                       (timestamptz) — always passed by the caller, never now()
/// with candidate as (
///     select j.id, j.lock_key, j.lease_seconds, j.priority, j.run_at
///       from job j
///      where j.status = 'queued'
///        and j.run_at <= $4
///        and not j.cancel_requested
///        and (cardinality($3::text[]) = 0 or j.kind = any($3::text[]))
///        -- Advisory pre-filter only. Not relied on for correctness; it stops the scan
///        -- from repeatedly proposing jobs whose mailbox is demonstrably busy.
///        and (j.lock_key is null or not exists (
///               select 1 from queue_lock ql
///                where ql.lock_key = j.lock_key and ql.expires_at > $4))
///        -- A worker that died leaves its row `running` until the reaper ends it. Its
///        -- queue_lock has expired by then, so only this clause keeps the lock_key away.
///        and (j.lock_key is null or not exists (
///               select 1 from job holder
///                where holder.lock_key = j.lock_key and holder.status = 'running'))
///      order by j.priority, j.run_at, j.id
///      for update skip locked
///      limit $2
/// ),
/// -- ON CONFLICT DO UPDATE raises "cannot affect row a second time" when two rows in
/// -- one statement share the conflict key, so candidates must be unique by lock_key.
/// deduped as (
///     select id, lock_key, lease_seconds
///       from (
///         select id, lock_key, lease_seconds,
///                row_number() over (partition by lock_key order by priority, run_at, id) as rn
///           from candidate
///       ) c
///      where c.lock_key is null or c.rn = 1
/// ),
/// acquired as (
///     insert into queue_lock (lock_key, job_id, holder, acquired_at, expires_at, fence_token)
///     select d.lock_key, d.id, $1, $4, $4 + make_interval(secs => d.lease_seconds), 1
///       from deduped d
///      where d.lock_key is not null
///     on conflict (lock_key) do update
///        set job_id      = excluded.job_id,
///            holder      = excluded.holder,
///            acquired_at = excluded.acquired_at,
///            expires_at  = excluded.expires_at,
///            fence_token = queue_lock.fence_token + 1
///      where queue_lock.expires_at <= $4          -- steal only a demonstrably dead lease
///     returning job_id
/// ),
/// eligible as (
///     select id from deduped where lock_key is null
///     union all
///     select job_id from acquired
/// )
/// update job j
///    set status           = 'running',
///        attempts         = j.attempts + 1,
///        locked_by        = $1,
///        started_at       = coalesce(j.started_at, $4),
///        lease_expires_at = $4 + make_interval(secs => j.lease_seconds)
///   from eligible e
///  where j.id = e.id
/// returning j.*;
/// ```
///
/// Why it is correct, property by property:
///
/// - **Atomicity of the lock.** The `ON CONFLICT (lock_key) DO UPDATE … WHERE`
///   is the serialisation point. There is no snapshot window.
/// - **A lost race costs nothing.** The loser's candidate is absent from
///   `eligible`; the `UPDATE` skips it and the row stays `queued`.
/// - **No orphan locks.** `LIMIT` is applied in `candidate`, *before* `acquired`
///   inserts, so a lock is never taken for a job that is then discarded.
/// - **`job_running_lock_idx` becomes a genuine assertion.** It can no longer
///   fire in normal operation; if it does, [`claim`] counts
///   `outhey_queue_lock_invariant_violation_total` and reports a hard error
///   rather than retrying.
/// - **A dead holder blocks one `lock_key`, never the batch.** Its row stays
///   `running` until the reaper ends it. Claiming a job with the same `lock_key`
///   before that would violate `job_running_lock_idx` and fail every job in the
///   batch, so such a job waits. A holder that starts after the snapshot is
///   stopped by the upsert, because its `queue_lock` row is live.
/// - **Lease theft is bounded.** A lock is stolen only when `expires_at <= now`,
///   and the previous holder discovers the theft on its next heartbeat, which
///   affects zero rows (see [`crate::queue::lease::heartbeat`]).
pub const CLAIM_SQL: &str = r"
with candidate as (
    select j.id, j.lock_key, j.lease_seconds, j.priority, j.run_at
      from job j
     where j.status = 'queued'
       and j.run_at <= $4
       and not j.cancel_requested
       and (cardinality($3::text[]) = 0 or j.kind = any($3::text[]))
       and (j.lock_key is null or not exists (
              select 1 from queue_lock ql
               where ql.lock_key = j.lock_key and ql.expires_at > $4))
       and (j.lock_key is null or not exists (
              select 1 from job holder
               where holder.lock_key = j.lock_key and holder.status = 'running'))
     order by j.priority, j.run_at, j.id
     for update skip locked
     limit $2
),
deduped as (
    select id, lock_key, lease_seconds
      from (
        select id, lock_key, lease_seconds,
               row_number() over (partition by lock_key order by priority, run_at, id) as rn
          from candidate
      ) c
     where c.lock_key is null or c.rn = 1
),
acquired as (
    insert into queue_lock (lock_key, job_id, holder, acquired_at, expires_at, fence_token)
    select d.lock_key, d.id, $1, $4, $4 + make_interval(secs => d.lease_seconds), 1
      from deduped d
     where d.lock_key is not null
    on conflict (lock_key) do update
       set job_id      = excluded.job_id,
           holder      = excluded.holder,
           acquired_at = excluded.acquired_at,
           expires_at  = excluded.expires_at,
           fence_token = queue_lock.fence_token + 1
     where queue_lock.expires_at <= $4
    returning job_id
),
eligible as (
    select id from deduped where lock_key is null
    union all
    select job_id from acquired
)
update job j
   set status           = 'running',
       attempts         = j.attempts + 1,
       locked_by        = $1,
       started_at       = coalesce(j.started_at, $4),
       lease_expires_at = $4 + make_interval(secs => j.lease_seconds)
  from eligible e
 where j.id = e.id
returning j.*
";

/// [`CLAIM_SQL`] narrowed to one id, for the operator's "run this now" button.
/// Same CTEs, same lock semantics, so it cannot jump the serialisation queue.
const CLAIM_ONE_SQL: &str = r"
with candidate as (
    select j.id, j.lock_key, j.lease_seconds
      from job j
     where j.id = $2
       and j.status = 'queued'
       and not j.cancel_requested
       and (j.lock_key is null or not exists (
              select 1 from job holder
               where holder.lock_key = j.lock_key and holder.status = 'running'))
     for update skip locked
),
acquired as (
    insert into queue_lock (lock_key, job_id, holder, acquired_at, expires_at, fence_token)
    select c.lock_key, c.id, $1, $3, $3 + make_interval(secs => c.lease_seconds), 1
      from candidate c
     where c.lock_key is not null
    on conflict (lock_key) do update
       set job_id      = excluded.job_id,
           holder      = excluded.holder,
           acquired_at = excluded.acquired_at,
           expires_at  = excluded.expires_at,
           fence_token = queue_lock.fence_token + 1
     where queue_lock.expires_at <= $3
    returning job_id
),
eligible as (
    select id from candidate where lock_key is null
    union all
    select job_id from acquired
)
update job j
   set status           = 'running',
       attempts         = j.attempts + 1,
       locked_by        = $1,
       started_at       = coalesce(j.started_at, $3),
       lease_expires_at = $3 + make_interval(secs => j.lease_seconds)
  from eligible e
 where j.id = e.id
returning j.*
";

/// The unique index whose violation would mean the invariant broke.
const LOCK_INVARIANT_INDEX: &str = "job_running_lock_idx";

/// Claim up to `batch` jobs for this worker.
///
/// `kinds` is the set of kinds this build can execute; an empty slice means
/// "everything", which is what a single-process `run` deployment wants. `now` is
/// passed rather than read from the database so a test driving `TestClock` sees
/// the same instant the code does (design-backend.md §17.4).
///
/// The claim runs under [`WorkspaceScope::system`]: `job` carries forced RLS and
/// its policy admits `tp_is_system()`, which is how one worker serves every
/// tenant without any connection being able to bypass row-level security.
///
/// # Errors
///
/// Any database failure. A `23505` on `job_running_lock_idx` is reported as
/// [`DbError::Conflict`] and is a **bug**, never a retry: it would mean two
/// workers reached `running` for one `lock_key`, which this statement makes
/// impossible.
pub async fn claim(
    pool: &PgPool,
    worker: WorkerId,
    batch: i32,
    kinds: &[String],
    now: DateTime<Utc>,
) -> Result<Vec<JobRow>, DbError> {
    if batch <= 0 {
        return Ok(Vec::new());
    }
    let started = std::time::Instant::now();
    let scope = WorkspaceScope::system();
    let mut tx = scope.begin(pool).await?;

    let claimed = sqlx::query_as::<_, JobRow>(CLAIM_SQL)
        .bind(worker.as_uuid())
        .bind(batch)
        .bind(kinds)
        .bind(now)
        .fetch_all(&mut *tx)
        .await;

    let rows = match claimed {
        Ok(rows) => rows,
        Err(error) => {
            // Best effort: a constraint violation has already aborted the
            // transaction, and the original error is the one worth reporting.
            let _ = tx.rollback().await;
            let mapped = DbError::from(error);
            if let DbError::Conflict { constraint } = &mapped
                && constraint == LOCK_INVARIANT_INDEX
            {
                metrics::counter!("outhey_queue_lock_invariant_violation_total").increment(1);
                tracing::error!(
                    constraint = %constraint,
                    "two workers reached `running` for one lock_key — the claim invariant broke. \
                     This is a bug in the claim statement, never a transient failure, and it is \
                     not retried."
                );
            }
            metrics::counter!("outhey_queue_claim_error_total").increment(1);
            return Err(mapped);
        }
    };

    tx.commit().await?;

    metrics::histogram!("outhey_queue_claim_duration_seconds")
        .record(started.elapsed().as_secs_f64());
    for row in &rows {
        metrics::counter!("outhey_queue_claimed_total", "kind" => row.kind.clone()).increment(1);
    }
    if !rows.is_empty() {
        tracing::debug!(worker = %worker, claimed = rows.len(), "claimed a batch");
    }
    Ok(rows)
}

/// Claim one specific job by id.
///
/// Returns `None` when the row is not `queued`, is cancelled, or its `lock_key`
/// is held by somebody else — all three of which are "somebody else has this",
/// not an error.
///
/// # Errors
///
/// Any database failure.
pub async fn claim_one(
    pool: &PgPool,
    worker: WorkerId,
    id: JobId,
    now: DateTime<Utc>,
) -> Result<Option<JobRow>, DbError> {
    let scope = WorkspaceScope::system();
    let mut tx = scope.begin(pool).await?;
    let row = sqlx::query_as::<_, JobRow>(CLAIM_ONE_SQL)
        .bind(worker.as_uuid())
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await;
    match row {
        Ok(row) => {
            tx.commit().await?;
            Ok(row)
        }
        Err(error) => {
            let _ = tx.rollback().await;
            Err(DbError::from(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_sql_is_the_corrected_form_and_not_the_racy_one() {
        // The single property that makes the claim atomic: the lock is taken by
        // an upsert with a conditional DO UPDATE, which locks the conflicting
        // row before evaluating its WHERE.
        assert!(
            CLAIM_SQL.contains("on conflict (lock_key) do update"),
            "the lock must be acquired by an upsert, not by a snapshot read"
        );
        assert!(
            CLAIM_SQL.contains("where queue_lock.expires_at <= $4"),
            "a live lease must never be stolen"
        );
    }

    #[test]
    fn a_lock_key_whose_holder_died_waits_for_the_reaper() {
        for sql in [CLAIM_SQL, CLAIM_ONE_SQL] {
            assert!(
                sql.contains("where holder.lock_key = j.lock_key and holder.status = 'running'"),
                "one dead holder must not fail the claim of every other job"
            );
        }
    }

    #[test]
    fn candidates_are_deduplicated_by_lock_key_before_the_upsert() {
        // Two rows in one statement sharing an ON CONFLICT key raise
        // "ON CONFLICT DO UPDATE command cannot affect row a second time".
        assert!(CLAIM_SQL.contains("row_number() over (partition by lock_key"));
        assert!(CLAIM_SQL.contains("where c.lock_key is null or c.rn = 1"));
    }

    #[test]
    fn the_limit_is_applied_before_any_lock_is_taken() {
        let limit = CLAIM_SQL
            .find("limit $2")
            .expect("the batch limit is present");
        let insert = CLAIM_SQL
            .find("insert into queue_lock")
            .expect("the lock upsert is present");
        assert!(
            limit < insert,
            "a lock must never be acquired for a job the batch then discards"
        );
    }

    #[test]
    fn neither_claim_reads_the_clock_from_the_database() {
        // §17.4: every timestamp comes from the caller's Clock so a test can
        // freeze time. A now() in here would make scheduling untestable.
        for sql in [CLAIM_SQL, CLAIM_ONE_SQL] {
            assert!(
                !sql.contains("now()"),
                "`now` is a bind parameter, never a server-side function"
            );
        }
    }

    #[test]
    fn a_cancelled_job_is_never_claimed() {
        assert!(CLAIM_SQL.contains("not j.cancel_requested"));
        assert!(CLAIM_ONE_SQL.contains("not j.cancel_requested"));
    }

    #[test]
    fn the_claim_orders_by_the_priority_ladder() {
        // design-backend §8.11: due follow-ups (20) before retries (30) before
        // new leads (50) before warmup (70). Lower priority first, then oldest
        // run_at, then id for a total order.
        assert!(CLAIM_SQL.contains("order by j.priority, j.run_at, j.id"));
    }

    #[test]
    fn stealing_a_lease_bumps_the_fence_token() {
        // The fence token is what makes a stolen lease detectable rather than
        // silently shared: the previous holder's heartbeat matches on holder and
        // affects zero rows.
        assert!(CLAIM_SQL.contains("fence_token = queue_lock.fence_token + 1"));
    }

    #[tokio::test]
    async fn a_non_positive_batch_claims_nothing_without_touching_the_database() {
        // The pool points at a port nothing listens on; had this reached the
        // database the test would fail rather than pass silently.
        let pool = crate::queue::testing::offline_pool();
        let rows = claim(&pool, WorkerId::new(), 0, &[], Utc::now())
            .await
            .expect("an empty batch is not an error");
        assert!(rows.is_empty());
    }
}
