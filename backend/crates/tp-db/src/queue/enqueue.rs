//! Transactional enqueue-on-write.
//!
//! [`enqueue`] takes an **executor**, never a pool. That is the whole design.
//! A campaign that transitions to `active` and the `campaign.plan` job that
//! plans its first sends are the same commit, so there is no window in which the
//! campaign is active but unplanned, and no window in which a job exists for a
//! campaign that was rolled back. A separate queue service cannot offer that,
//! and it is one of the concrete wins of the Postgres-only decision
//! (design-backend.md §8.4).
//!
//! `NOTIFY` is emitted **after** commit, by the caller, never from a trigger —
//! see [`crate::queue::notify`].

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgExecutor;
use tp_domain::ids::{JobId, UserId, WorkspaceId};

use crate::error::DbError;

/// The default lease, matching `job.lease_seconds`'s own default.
const DEFAULT_LEASE: Duration = Duration::from_mins(2);
/// The default priority, matching the column default. Lower runs first.
pub const DEFAULT_PRIORITY: i16 = 100;

/// What to put on the queue.
///
/// Built with the `with_*` chain rather than a twelve-argument function: two of
/// the fields are `Option<String>` with completely different meanings
/// (`lock_key` serialises, `dedupe_key` deduplicates) and swapping them would
/// compile and would be a bug nobody notices until two sends race.
#[derive(Debug, Clone)]
pub struct Enqueue {
    /// The registered handler's kind, e.g. `send.email`.
    pub kind: String,
    /// The tenant this job acts for. `None` for instance-wide work.
    pub workspace_id: Option<WorkspaceId>,
    /// At most one job per `lock_key` runs at a time, fleet-wide.
    /// Convention: `mailbox:<uuid>`, `campaign:<uuid>`, `domain:<name>`,
    /// `workspace:<uuid>`, `webhook:<uuid>:<resource>`.
    pub lock_key: Option<String>,
    /// At most one *queued* job per `dedupe_key`. Convention:
    /// `<kind>:<subject-id>:<bucket>`.
    pub dedupe_key: Option<String>,
    /// Lower runs first; see the priority ladder in design-backend.md §8.11.
    pub priority: i16,
    /// Not eligible for claim before this instant.
    pub run_at: DateTime<Utc>,
    /// Attempts before dead-lettering.
    pub max_attempts: i32,
    /// Must exceed the longest plausible runtime including network timeouts.
    pub lease: Duration,
    /// The handler's arguments. Keep it to identifiers: a payload is a snapshot,
    /// and a snapshot goes stale between planning and running.
    pub payload: serde_json::Value,
    /// The enqueuing request's trace, so the job's spans join it.
    pub trace_id: Option<String>,
    /// The user who triggered it, when a human did.
    pub enqueued_by: Option<UserId>,
}

impl Enqueue {
    /// A job of `kind`, due now, with every default.
    #[must_use]
    pub fn new(kind: impl Into<String>, now: DateTime<Utc>) -> Self {
        let kind = kind.into();
        let policy = super::backoff::RetryPolicy::for_kind(&kind);
        Self {
            kind,
            workspace_id: None,
            lock_key: None,
            dedupe_key: None,
            priority: DEFAULT_PRIORITY,
            run_at: now,
            max_attempts: policy.max_attempts,
            lease: DEFAULT_LEASE,
            payload: serde_json::Value::Object(serde_json::Map::new()),
            trace_id: None,
            enqueued_by: None,
        }
    }

    /// Act for this workspace.
    #[must_use]
    pub const fn for_workspace(mut self, workspace: WorkspaceId) -> Self {
        self.workspace_id = Some(workspace);
        self
    }

    /// Serialise against everything else holding this key.
    #[must_use]
    pub fn locked_on(mut self, lock_key: impl Into<String>) -> Self {
        self.lock_key = Some(lock_key.into());
        self
    }

    /// Collapse with any queued job holding the same key.
    #[must_use]
    pub fn deduped_on(mut self, dedupe_key: impl Into<String>) -> Self {
        self.dedupe_key = Some(dedupe_key.into());
        self
    }

    /// Set the priority. Lower runs first.
    #[must_use]
    pub const fn with_priority(mut self, priority: i16) -> Self {
        self.priority = priority;
        self
    }

    /// Run no earlier than this.
    #[must_use]
    pub const fn at(mut self, run_at: DateTime<Utc>) -> Self {
        self.run_at = run_at;
        self
    }

    /// Override the attempt ceiling.
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: i32) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Override the lease.
    #[must_use]
    pub const fn with_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// The handler's arguments.
    #[must_use]
    pub fn with_payload(mut self, payload: serde_json::Value) -> Self {
        self.payload = payload;
        self
    }

    /// Propagate the enqueuing request's trace.
    #[must_use]
    pub fn with_trace(mut self, trace_id: Option<String>) -> Self {
        self.trace_id = trace_id;
        self
    }

    /// Record the human who asked for this.
    #[must_use]
    pub const fn by_user(mut self, user: UserId) -> Self {
        self.enqueued_by = Some(user);
        self
    }

    /// The lease as the `int` the column holds, clamped to its check
    /// constraint (`between 5 and 86400`) rather than failing the insert.
    #[must_use]
    pub fn lease_seconds(&self) -> i32 {
        i32::try_from(self.lease.as_secs())
            .unwrap_or(86_400)
            .clamp(5, 86_400)
    }
}

/// What the queue did with an [`Enqueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enqueued {
    /// The row's id — the new one, or the existing one that absorbed it.
    pub id: JobId,
    /// True when a row was inserted, false when an existing queued job with the
    /// same `dedupe_key` absorbed this request.
    ///
    /// The caller needs it to decide whether to `NOTIFY`: waking every worker
    /// for an enqueue that changed nothing is pure noise.
    pub inserted: bool,
}

/// The insert, from `design-schema.md` §8.2.
///
/// `(xmax = 0)` distinguishes an insert from an update. `least()` on `run_at`
/// means a second enqueue asking for sooner wins, which is correct for
/// "refresh this campaign's stats" style work.
const ENQUEUE_SQL: &str = r"
insert into job (id, kind, workspace_id, lock_key, dedupe_key, priority,
                 run_at, max_attempts, lease_seconds, payload, trace_id, enqueued_by)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
on conflict (dedupe_key) where status = 'queued' and dedupe_key is not null
do update set run_at   = least(job.run_at, excluded.run_at),
              priority = least(job.priority, excluded.priority)
returning id, (xmax = 0) as inserted
";

/// Put a job on the queue, in the caller's transaction.
///
/// Pass `&mut *tx` from the transaction that made the state change this job
/// exists to act on. Passing a `&PgPool` compiles and is occasionally right —
/// an operator pressing "re-run" has no other write to be atomic with — but on
/// any path where a job describes work implied by a row, the row and the job
/// must land in one commit.
///
/// # Errors
///
/// Any database failure. A `kind` that does not match the column's regex, or a
/// `lock_key` longer than 200 characters, comes back as [`DbError::Check`] —
/// those are programming errors, not user input, and the schema is the place
/// they are caught.
pub async fn enqueue<'e, E>(executor: E, job: &Enqueue) -> Result<Enqueued, DbError>
where
    E: PgExecutor<'e>,
{
    let id = JobId::new();
    let (id, inserted) = sqlx::query_as::<_, (uuid::Uuid, bool)>(ENQUEUE_SQL)
        .bind(id.as_uuid())
        .bind(&job.kind)
        .bind(job.workspace_id.map(|id| id.as_uuid()))
        .bind(job.lock_key.as_deref())
        .bind(job.dedupe_key.as_deref())
        .bind(job.priority)
        .bind(job.run_at)
        .bind(job.max_attempts)
        .bind(job.lease_seconds())
        .bind(&job.payload)
        .bind(job.trace_id.as_deref())
        .bind(job.enqueued_by.map(|id| id.as_uuid()))
        .fetch_one(executor)
        .await?;

    if inserted {
        metrics::counter!("outhey_queue_enqueued_total", "kind" => job.kind.clone()).increment(1);
    } else {
        metrics::counter!("outhey_queue_deduped_total", "kind" => job.kind.clone()).increment(1);
    }

    Ok(Enqueued {
        id: JobId::from_uuid(id),
        inserted,
    })
}

/// Enqueue several jobs in one round trip, in the caller's transaction.
///
/// The planner inserts a few thousand `send.email` rows per campaign tick; one
/// statement per row would make the plan job's runtime a function of network
/// latency. Deduplication still applies per row.
///
/// # Errors
///
/// Any database failure.
pub async fn enqueue_many<'e, E>(executor: E, jobs: &[Enqueue]) -> Result<Vec<Enqueued>, DbError>
where
    E: PgExecutor<'e>,
{
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    // `unnest` over twelve arrays: one statement, one plan, one round trip.
    let ids: Vec<uuid::Uuid> = jobs.iter().map(|_| JobId::new().as_uuid()).collect();
    let kinds: Vec<String> = jobs.iter().map(|job| job.kind.clone()).collect();
    let workspaces: Vec<Option<uuid::Uuid>> = jobs
        .iter()
        .map(|job| job.workspace_id.map(|id| id.as_uuid()))
        .collect();
    let lock_keys: Vec<Option<String>> = jobs.iter().map(|job| job.lock_key.clone()).collect();
    let dedupe_keys: Vec<Option<String>> = jobs.iter().map(|job| job.dedupe_key.clone()).collect();
    let priorities: Vec<i16> = jobs.iter().map(|job| job.priority).collect();
    let run_ats: Vec<DateTime<Utc>> = jobs.iter().map(|job| job.run_at).collect();
    let max_attempts: Vec<i32> = jobs.iter().map(|job| job.max_attempts).collect();
    let leases: Vec<i32> = jobs.iter().map(Enqueue::lease_seconds).collect();
    let payloads: Vec<serde_json::Value> = jobs.iter().map(|job| job.payload.clone()).collect();
    let traces: Vec<Option<String>> = jobs.iter().map(|job| job.trace_id.clone()).collect();
    let users: Vec<Option<uuid::Uuid>> = jobs
        .iter()
        .map(|job| job.enqueued_by.map(|id| id.as_uuid()))
        .collect();

    let rows = sqlx::query_as::<_, (uuid::Uuid, bool)>(ENQUEUE_MANY_SQL)
        .bind(&ids)
        .bind(&kinds)
        .bind(&workspaces)
        .bind(&lock_keys)
        .bind(&dedupe_keys)
        .bind(&priorities)
        .bind(&run_ats)
        .bind(&max_attempts)
        .bind(&leases)
        .bind(&payloads)
        .bind(&traces)
        .bind(&users)
        .fetch_all(executor)
        .await?;

    Ok(rows
        .into_iter()
        .map(|(id, inserted)| Enqueued {
            id: JobId::from_uuid(id),
            inserted,
        })
        .collect())
}

/// [`ENQUEUE_SQL`] over arrays.
const ENQUEUE_MANY_SQL: &str = r"
insert into job (id, kind, workspace_id, lock_key, dedupe_key, priority,
                 run_at, max_attempts, lease_seconds, payload, trace_id, enqueued_by)
select * from unnest(
    $1::uuid[], $2::text[], $3::uuid[], $4::text[], $5::text[], $6::smallint[],
    $7::timestamptz[], $8::int[], $9::int[], $10::jsonb[], $11::text[], $12::uuid[])
on conflict (dedupe_key) where status = 'queued' and dedupe_key is not null
do update set run_at   = least(job.run_at, excluded.run_at),
              priority = least(job.priority, excluded.priority)
returning id, (xmax = 0) as inserted
";

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-08-05T12:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc)
    }

    #[test]
    fn a_new_enqueue_takes_its_kinds_attempt_ceiling() {
        assert_eq!(Enqueue::new("send.email", now()).max_attempts, 3);
        assert_eq!(Enqueue::new("webhook.deliver", now()).max_attempts, 12);
        assert_eq!(Enqueue::new("lead.import", now()).max_attempts, 5);
    }

    #[test]
    fn the_lease_is_clamped_into_the_columns_check_constraint() {
        // `lease_seconds int check (lease_seconds between 5 and 86400)`. Clamping
        // beats failing the insert: an over-long lease is a configuration
        // mistake, and refusing to enqueue the work is a worse outcome.
        assert_eq!(
            Enqueue::new("x.y", now())
                .with_lease(Duration::from_secs(1))
                .lease_seconds(),
            5
        );
        assert_eq!(
            Enqueue::new("x.y", now())
                .with_lease(Duration::from_secs(999_999))
                .lease_seconds(),
            86_400
        );
        assert_eq!(
            Enqueue::new("x.y", now())
                .with_lease(Duration::from_mins(5))
                .lease_seconds(),
            300
        );
    }

    #[test]
    fn the_dedupe_conflict_target_matches_the_partial_index_exactly() {
        // `job_dedupe_idx` is `on job (dedupe_key) where status = 'queued' and
        // dedupe_key is not null`. An inferred conflict target that does not
        // match the index predicate verbatim raises 42P10 at runtime.
        assert!(ENQUEUE_SQL.contains(
            "on conflict (dedupe_key) where status = 'queued' and dedupe_key is not null"
        ));
        assert!(ENQUEUE_MANY_SQL.contains(
            "on conflict (dedupe_key) where status = 'queued' and dedupe_key is not null"
        ));
    }

    #[test]
    fn a_second_enqueue_asking_for_sooner_wins() {
        assert!(ENQUEUE_SQL.contains("run_at   = least(job.run_at, excluded.run_at)"));
        assert!(ENQUEUE_SQL.contains("priority = least(job.priority, excluded.priority)"));
    }

    #[test]
    fn the_caller_can_tell_an_insert_from_a_dedupe() {
        // Without `(xmax = 0)` the caller cannot know whether to NOTIFY, and a
        // NOTIFY per deduped enqueue is how a busy planner wakes every worker
        // in the fleet for nothing.
        assert!(ENQUEUE_SQL.contains("(xmax = 0) as inserted"));
    }

    #[test]
    fn the_builder_keeps_lock_and_dedupe_keys_distinct() {
        let job = Enqueue::new("send.email", now())
            .locked_on("mailbox:1234")
            .deduped_on("send:5678");
        assert_eq!(job.lock_key.as_deref(), Some("mailbox:1234"));
        assert_eq!(job.dedupe_key.as_deref(), Some("send:5678"));
    }

    #[tokio::test]
    async fn an_empty_batch_is_not_a_round_trip() {
        let pool = crate::queue::testing::offline_pool();
        let enqueued = enqueue_many(&pool, &[])
            .await
            .expect("nothing to insert is not an error");
        assert!(enqueued.is_empty());
    }
}
