//! Queue introspection: what the operator-visible `/queue` and `/jobs`
//! endpoints read and write.
//!
//! `research-edge.md` lists a "deterministic, inspectable job queue" as a
//! parity-plus item, and this module is the whole of it: the queue is a table in
//! the operator's own database, so an operator can see a stuck send, see which
//! worker holds it, and requeue it. That is structurally impossible for a hosted
//! vendor, because the queue is theirs.
//!
//! Everything here takes a [`WorkspaceScope`]. Row-level security does the
//! filtering — a job belonging to another tenant is not "hidden", it does not
//! exist as far as the query is concerned, which is why a cross-workspace read
//! is a `404` and never a `403`.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tp_domain::ids::JobId;
use uuid::Uuid;

use crate::error::DbError;
use crate::queue::{JobRow, JobStatus};
use crate::tx::WorkspaceScope;

/// Per-kind queue depth and latency, for `GET /queue/stats`.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct KindStat {
    /// The job kind.
    pub kind: String,
    /// Queued and due.
    pub queued: i64,
    /// Claimed and executing.
    pub running: i64,
    /// Queued, but not until later — a scheduled send, or a backoff.
    pub deferred: i64,
    /// Attempts exhausted.
    pub failed: i64,
    /// Dead-lettered or quarantined; the replayable pile.
    pub dead: i64,
    /// How long the oldest due-and-unclaimed job has been waiting. **The real
    /// backlog signal** — depth alone says nothing, because a thousand jobs that
    /// arrived a second ago is healthy and one job stuck for an hour is not.
    pub oldest_queued_age_seconds: f64,
    /// End-to-end p95 over the finished rows still in the hot table.
    pub p95_latency_seconds: f64,
}

/// One worker process, for `GET /queue/stats`.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct WorkerStat {
    /// The instance id, which is also what appears in `job.locked_by`.
    pub id: Uuid,
    /// Where it runs.
    pub hostname: String,
    /// The build it runs.
    pub version: String,
    /// `run` or `worker`.
    pub mode: String,
    /// When it last reported.
    pub last_heartbeat_at: DateTime<Utc>,
    /// How many jobs it has claimed since it started.
    pub claimed: i64,
    /// Its concurrency ceiling.
    pub concurrency: i32,
    /// Draining. A worker that stopped claiming *on purpose* must not look like
    /// one that is wedged.
    pub shutting_down: bool,
}

/// Connection headroom, for `GET /queue/stats`.
#[derive(Debug, Clone, Copy, sqlx::FromRow, serde::Serialize)]
pub struct DbCapacity {
    /// Backends currently connected to this database.
    pub connections_used: i64,
    /// The server's `max_connections`.
    pub connections_max: i64,
    /// Session advisory locks held under the scheduler's classid.
    pub advisory_locks_held: i64,
}

/// The whole `GET /queue/stats` payload.
#[derive(Debug, Clone, serde::Serialize)]
pub struct QueueStats {
    /// When it was measured.
    pub measured_at: DateTime<Utc>,
    /// Depth and latency per kind.
    pub by_kind: Vec<KindStat>,
    /// Every worker that has reported recently.
    pub workers: Vec<WorkerStat>,
    /// Connection and advisory-lock headroom.
    pub db: DbCapacity,
}

/// The `classid` every scheduler advisory lock is taken under.
///
/// Shared with `tp_app::scheduler::lock`; duplicated as a constant here rather
/// than depended on, because `tp-db` must not depend on `tp-app`.
pub const ADVISORY_CLASSID: i32 = 4242;

/// Depth, backlog age and latency for every kind with a row.
const STATS_BY_KIND_SQL: &str = r"
select kind,
       count(*) filter (where status = 'queued' and run_at <= $1)::bigint as queued,
       count(*) filter (where status = 'running')::bigint                 as running,
       count(*) filter (where status = 'queued' and run_at > $1)::bigint  as deferred,
       count(*) filter (where status = 'failed')::bigint                  as failed,
       count(*) filter (where status in ('dead_lettered','expired'))::bigint as dead,
       coalesce(max(extract(epoch from ($1 - run_at))
                    filter (where status = 'queued' and run_at <= $1)), 0)::float8
           as oldest_queued_age_seconds,
       coalesce(percentile_cont(0.95) within group (
                    order by extract(epoch from (finished_at - created_at)))
                filter (where finished_at is not null), 0)::float8
           as p95_latency_seconds
  from job
 group by kind
 order by kind
";

/// Every worker that has reported in the last quarter of an hour.
const STATS_WORKERS_SQL: &str = r"
select id, hostname, version, mode, last_heartbeat_at,
       claimed_total as claimed, concurrency, shutting_down
  from worker_instance
 where last_heartbeat_at > $1 - interval '15 minutes'
 order by started_at
";

/// Connection and advisory-lock headroom.
const STATS_CAPACITY_SQL: &str = r"
select (select count(*)::bigint from pg_stat_activity
         where datname = current_database())                as connections_used,
       (select coalesce(current_setting('max_connections', true), '0')::bigint)
                                                            as connections_max,
       (select count(*)::bigint from pg_locks
         where locktype = 'advisory' and classid = $1)      as advisory_locks_held
";

/// Read `GET /queue/stats`.
///
/// # Errors
///
/// Any database failure.
pub async fn stats(
    pool: &PgPool,
    scope: &WorkspaceScope,
    now: DateTime<Utc>,
) -> Result<QueueStats, DbError> {
    let mut conn = scope.acquire(pool).await?;

    let by_kind = sqlx::query_as::<_, KindStat>(STATS_BY_KIND_SQL)
        .bind(now)
        .fetch_all(&mut *conn)
        .await?;
    let workers = sqlx::query_as::<_, WorkerStat>(STATS_WORKERS_SQL)
        .bind(now)
        .fetch_all(&mut *conn)
        .await?;
    let db = sqlx::query_as::<_, DbCapacity>(STATS_CAPACITY_SQL)
        .bind(ADVISORY_CLASSID)
        .fetch_one(&mut *conn)
        .await?;

    Ok(QueueStats {
        measured_at: now,
        by_kind,
        workers,
        db,
    })
}

/// What `GET /jobs` and `GET /queue/items` filter on.
///
/// Every field is an *additional* narrowing; an empty filter lists everything
/// the scope can see. Nothing here is interpolated into SQL — the arrays are
/// bound and tested with `cardinality(...) = 0 or ...`, which also lets one
/// prepared statement serve every filter combination.
#[derive(Debug, Clone, Default)]
pub struct JobFilter {
    /// Restrict to these kinds. Empty means every kind.
    pub kinds: Vec<String>,
    /// Restrict to these statuses. Empty means every status.
    pub statuses: Vec<JobStatus>,
    /// Only jobs created at or after this instant.
    pub created_after: Option<DateTime<Utc>>,
    /// Only jobs created before this instant.
    pub created_before: Option<DateTime<Utc>>,
    /// Only jobs whose `lock_key` starts with this — how `?mailbox_id=` and
    /// `?campaign_id=` are served, since the convention is
    /// `mailbox:<uuid>` / `campaign:<uuid>`.
    pub lock_key_prefix: Option<String>,
}

impl JobFilter {
    /// The statuses as the `text[]` the query binds.
    fn status_names(&self) -> Vec<String> {
        self.statuses
            .iter()
            .map(|status| status.as_str().to_owned())
            .collect()
    }
}

/// One page of jobs, newest first, keyset-paginated on `(created_at, id)`.
const LIST_SQL: &str = r"
select * from job
 where (cardinality($1::text[]) = 0 or kind = any($1::text[]))
   and (cardinality($2::text[]) = 0 or status::text = any($2::text[]))
   and ($3::timestamptz is null or created_at >= $3)
   and ($4::timestamptz is null or created_at <  $4)
   and ($5::text is null or lock_key like $5 || '%')
   and ($6::timestamptz is null or (created_at, id) < ($6, $7))
 order by created_at desc, id desc
 limit $8
";

/// List jobs the scope can see.
///
/// `after` is the `(created_at, id)` of the last row of the previous page. The
/// comparison is a row-value comparison against the composite index, not
/// `OFFSET`: an offset scan re-reads everything it skipped, which on the queue's
/// hottest table is exactly the wrong shape.
///
/// # Errors
///
/// Any database failure.
pub async fn list_jobs(
    pool: &PgPool,
    scope: &WorkspaceScope,
    filter: &JobFilter,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<JobRow>, DbError> {
    let mut conn = scope.acquire(pool).await?;
    let rows = sqlx::query_as::<_, JobRow>(LIST_SQL)
        .bind(&filter.kinds)
        .bind(filter.status_names())
        .bind(filter.created_after)
        .bind(filter.created_before)
        .bind(filter.lock_key_prefix.as_deref())
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id))
        .bind(limit.clamp(1, 500))
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows)
}

/// Read one job.
///
/// # Errors
///
/// Any database failure. A job in another workspace is filtered out by RLS and
/// comes back as `None`, which the edge renders as `404`.
pub async fn get_job(
    pool: &PgPool,
    scope: &WorkspaceScope,
    id: JobId,
) -> Result<Option<JobRow>, DbError> {
    let mut conn = scope.acquire(pool).await?;
    let row = sqlx::query_as::<_, JobRow>("select * from job where id = $1")
        .bind(id.as_uuid())
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row)
}

/// Bring a job back to `queued`.
///
/// Allowed from `queued` (which just moves `run_at`) and from every terminal
/// status except `succeeded`. `attempts` is **kept**: requeue is "try this
/// again", and hiding the attempts already spent would hide a crash loop. Use
/// [`replay`] for the dead-letter path, which resets them deliberately.
const REQUEUE_SQL: &str = r"
update job
   set status = 'queued', run_at = $2, locked_by = null, lease_expires_at = null,
       finished_at = null, outcome = null, cancel_requested = false
 where id = $1
   and status in ('queued','failed','expired','dead_lettered','cancelled')
returning *
";

/// Requeue a job, optionally at a chosen instant.
///
/// # Errors
///
/// Any database failure. `None` means the row does not exist for this scope, or
/// is `running` or `succeeded` — both of which the edge renders as `409`.
pub async fn requeue(
    pool: &PgPool,
    scope: &WorkspaceScope,
    id: JobId,
    run_at: DateTime<Utc>,
) -> Result<Option<JobRow>, DbError> {
    let mut conn = scope.acquire(pool).await?;
    let row = sqlx::query_as::<_, JobRow>(REQUEUE_SQL)
        .bind(id.as_uuid())
        .bind(run_at)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row)
}

/// Replay a dead letter: `attempts = 0`, back to `queued`.
///
/// Only from `failed`, `expired` or `dead_lettered`. Resetting attempts is the
/// point — an operator who has fixed the underlying cause wants the full retry
/// budget back — and the caller is expected to write the audit row naming who
/// did it (design-backend.md §8.8).
const REPLAY_SQL: &str = r"
update job
   set status = 'queued', run_at = $2, attempts = 0, locked_by = null,
       lease_expires_at = null, finished_at = null, outcome = null,
       cancel_requested = false
 where id = $1
   and status in ('failed','expired','dead_lettered')
returning *
";

/// Replay a dead letter.
///
/// # Errors
///
/// Any database failure. `None` when the row is not a dead letter for this
/// scope.
pub async fn replay(
    pool: &PgPool,
    scope: &WorkspaceScope,
    id: JobId,
    run_at: DateTime<Utc>,
) -> Result<Option<JobRow>, DbError> {
    let mut conn = scope.acquire(pool).await?;
    let row = sqlx::query_as::<_, JobRow>(REPLAY_SQL)
        .bind(id.as_uuid())
        .bind(run_at)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row)
}

/// What a cancellation did.
#[derive(Debug, Clone)]
pub enum Cancellation {
    /// It had not started; it is `cancelled` and will never run.
    Cancelled(Box<JobRow>),
    /// It is running. `cancel_requested` is set and the worker will stop at its
    /// next checkpoint — a running job is **not** killed, because interrupting
    /// a send mid-SMTP manufactures exactly the indeterminate state
    /// design-backend.md §9.4 exists to avoid.
    RequestedOnRunning(Box<JobRow>),
    /// Not found for this scope, or already finished.
    Unavailable,
}

/// Cancel a job.
///
/// # Errors
///
/// Any database failure.
pub async fn cancel(
    pool: &PgPool,
    scope: &WorkspaceScope,
    id: JobId,
    now: DateTime<Utc>,
) -> Result<Cancellation, DbError> {
    let mut conn = scope.acquire(pool).await?;
    // One statement, so a job that starts running between the read and the
    // write cannot be cancelled out from under its worker.
    let row = sqlx::query_as::<_, JobRow>(
        r"
update job
   set status           = case when status = 'queued' then 'cancelled'::job_status
                               else status end,
       finished_at      = case when status = 'queued' then $2 else finished_at end,
       outcome          = case when status = 'queued' then 'abandoned' else outcome end,
       cancel_requested = true
 where id = $1
   and status in ('queued','running')
returning *
",
    )
    .bind(id.as_uuid())
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    Ok(match row {
        None => Cancellation::Unavailable,
        Some(row) if row.status == JobStatus::Cancelled => Cancellation::Cancelled(Box::new(row)),
        Some(row) => Cancellation::RequestedOnRunning(Box::new(row)),
    })
}

/// Purge dead letters older than an instant, for the operator's "clear these"
/// action.
///
/// # Errors
///
/// Any database failure.
pub async fn purge_dead_letters(
    pool: &PgPool,
    scope: &WorkspaceScope,
    before: DateTime<Utc>,
) -> Result<u64, DbError> {
    let mut conn = scope.acquire(pool).await?;
    let purged = sqlx::query(
        r"
delete from job
 where status in ('failed','expired','dead_lettered')
   and finished_at < $1
",
    )
    .bind(before)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backlog_signal_is_age_and_not_only_depth() {
        // A thousand jobs enqueued a second ago is healthy; one job stuck for an
        // hour is not. Depth alone cannot tell those apart.
        assert!(STATS_BY_KIND_SQL.contains("oldest_queued_age_seconds"));
        assert!(STATS_BY_KIND_SQL.contains("status = 'queued' and run_at <= $1"));
    }

    #[test]
    fn a_deferred_job_is_counted_separately_from_a_backlogged_one() {
        // A send scheduled for tomorrow is not a backlog, and counting it as one
        // makes every dashboard permanently red.
        assert!(STATS_BY_KIND_SQL.contains("status = 'queued' and run_at > $1"));
    }

    #[test]
    fn listing_binds_its_filters_rather_than_interpolating_them() {
        assert!(!LIST_SQL.contains("format("));
        assert!(LIST_SQL.contains("cardinality($1::text[]) = 0"));
        assert!(LIST_SQL.contains("cardinality($2::text[]) = 0"));
        assert!(
            LIST_SQL.contains("lock_key like $5 || '%'"),
            "the mailbox/campaign filter is a prefix match on a bound value"
        );
    }

    #[test]
    fn pagination_is_keyset_and_not_offset() {
        assert!(LIST_SQL.contains("(created_at, id) < ($6, $7)"));
        assert!(LIST_SQL.contains("order by created_at desc, id desc"));
        assert!(!LIST_SQL.contains("offset"));
    }

    #[test]
    fn requeue_keeps_attempts_and_replay_resets_them() {
        assert!(
            !REQUEUE_SQL.contains("attempts = 0"),
            "requeue must not hide the attempts already spent"
        );
        assert!(
            REPLAY_SQL.contains("attempts = 0"),
            "replay gives the full retry budget back, on purpose"
        );
    }

    #[test]
    fn neither_requeue_nor_replay_can_touch_a_running_job() {
        for sql in [REQUEUE_SQL, REPLAY_SQL] {
            assert!(
                !sql.contains("'running'"),
                "resetting a row a worker holds would produce two runners for one job"
            );
        }
        assert!(!REQUEUE_SQL.contains("'succeeded'"));
    }

    #[test]
    fn requeue_clears_the_terminal_columns_the_check_constraint_polices() {
        // `job_terminal_shape` asserts finished_at is null exactly when the
        // status is non-terminal. Leaving finished_at set would fail the write.
        assert!(REQUEUE_SQL.contains("finished_at = null"));
        assert!(REPLAY_SQL.contains("finished_at = null"));
        assert!(REQUEUE_SQL.contains("lease_expires_at = null"));
        assert!(REQUEUE_SQL.contains("locked_by = null"));
    }

    #[test]
    fn a_filter_with_no_statuses_binds_an_empty_array() {
        let filter = JobFilter::default();
        assert!(filter.status_names().is_empty());
        let narrowed = JobFilter {
            statuses: vec![JobStatus::Queued, JobStatus::DeadLettered],
            ..JobFilter::default()
        };
        assert_eq!(narrowed.status_names(), vec!["queued", "dead_lettered"]);
    }
}
