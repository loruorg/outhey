//! The Postgres job queue. No broker, by decision (SPEC.md §7.1).
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Submodules are owned by WP-03.
//!
//! # The shape of the thing
//!
//! One table (`job`), one lock table (`queue_lock`), one archive
//! (`job_archive`), and a registry of the processes claiming from it
//! (`worker_instance`). The five operations are:
//!
//! | operation | module | guarantee |
//! |---|---|---|
//! | enqueue | [`enqueue`] | transactional with the write that caused it |
//! | claim | [`claim`] | **atomic by construction** — see [`claim::claim`] |
//! | heartbeat / finalize | [`lease`] | fenced: a worker that lost its lease writes nothing |
//! | reap | [`reaper`] | a dead worker's jobs come back, or are quarantined |
//! | archive | [`archive`] | terminal rows leave the hot table in bounded batches |
//!
//! [`notify`] and [`crate::listen`] are a *latency optimisation only*. The
//! correctness path is the worker's jittered poll, because `NOTIFY` is not
//! delivered to a connection that was not listening at that instant — a
//! reconnecting listener misses everything sent during the gap, and a queue
//! that depended on it would silently stall.

pub mod archive;
pub mod backoff;
pub mod claim;
pub mod enqueue;
pub mod inspect;
pub mod lease;
pub mod notify;
pub mod reaper;

use core::fmt;

use chrono::{DateTime, Utc};
use tp_domain::ids::{JobId, WorkspaceId};
use uuid::Uuid;

pub use archive::{ArchiveReport, PartitionAction, archive_finished, maintain_partitions};
pub use backoff::{RetryPolicy, next_run_at, retry_delay};
pub use claim::{CLAIM_SQL, claim};
pub use enqueue::{Enqueue, Enqueued, enqueue};
pub use inspect::{DbCapacity, JobFilter, KindStat, QueueStats, WorkerStat};
pub use lease::{Finalize, WorkerRegistration, finalize, heartbeat};
pub use notify::{JOB_CHANNEL, notify_kind};
pub use reaper::{ReaperReport, reap};

/// The lifecycle of a queue row, exactly as `0060_queue_job.sql` declares it.
///
/// The names differ from `design-backend.md` §8.1's sketch (`pending`/`done`)
/// because the migration is ground truth and it shipped `queued`/`succeeded`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, sqlx::Type, serde::Serialize,
)]
#[sqlx(type_name = "job_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Waiting for `run_at`, or waiting for a worker.
    Queued,
    /// Claimed, leased, and being executed right now.
    Running,
    /// Finished, and the handler said so.
    Succeeded,
    /// Attempts exhausted on a retryable failure.
    Failed,
    /// Cancelled by an operator before it ran.
    Cancelled,
    /// The lease expired on a kind whose `on_lease_expiry` is `Quarantine`.
    /// **Never automatically retried** — this is the state a send lands in
    /// when nobody can say whether it reached the wire (design-backend.md §9.4).
    Expired,
    /// A permanent failure, or the final attempt of a retryable one. Visible
    /// and replayable from `/queue/dead_letters`.
    DeadLettered,
}

impl JobStatus {
    /// Every status, for the stats endpoint and for the test that asserts this
    /// enum still matches the migration.
    pub const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Running,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
        Self::Expired,
        Self::DeadLettered,
    ];

    /// The wire and database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::DeadLettered => "dead_lettered",
        }
    }

    /// Parse the wire spelling. `None` for anything else — an unknown status in
    /// a query string is a `400`, never a silently-empty result set.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|status| status.as_str() == value)
    }

    /// Has this row finished for good?
    ///
    /// `finished_at` is non-null exactly for these, enforced by
    /// `job_terminal_shape`.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Expired | Self::DeadLettered
        )
    }

    /// Is this row something an operator should be offered a replay for?
    #[must_use]
    pub const fn is_dead_letter(self) -> bool {
        matches!(self, Self::Failed | Self::Expired | Self::DeadLettered)
    }
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The identity of one worker process.
///
/// A UUIDv7 minted at process start and written into `worker_instance.id`,
/// `job.locked_by` and `queue_lock.holder`. It is the fencing identity: every
/// write a worker makes to a job it claimed carries `and locked_by = $holder`,
/// so a worker whose lease was stolen affects zero rows and finds out.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, sqlx::Type, serde::Serialize)]
#[sqlx(transparent)]
pub struct WorkerId(Uuid);

impl WorkerId {
    /// Mint a fresh worker identity.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wrap a uuid that came from the database.
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// The underlying uuid, for binding.
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl Default for WorkerId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WorkerId({})", self.0)
    }
}

/// One row of `job`, as the worker and the operator API see it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct JobRow {
    /// UUIDv7, minted in Rust so an enqueue can be transactional with the write
    /// that caused it and still return the id.
    pub id: JobId,
    /// The registered handler's kind.
    pub kind: String,
    /// `None` for instance-wide work (retention, partition maintenance).
    pub workspace_id: Option<WorkspaceId>,
    /// The serialisation key. At most one job per key runs fleet-wide.
    pub lock_key: Option<String>,
    /// The queue's idempotency key: at most one *queued* job per value.
    pub dedupe_key: Option<String>,
    /// Lower runs first.
    pub priority: i16,
    /// Not eligible for claim before this.
    pub run_at: DateTime<Utc>,
    /// Where the row is in its lifecycle.
    pub status: JobStatus,
    /// Incremented by the claim, so it counts starts and not finishes — a
    /// worker that dies mid-job has still consumed an attempt.
    pub attempts: i32,
    /// Dead-letter after this many.
    pub max_attempts: i32,
    /// How many times a handler asked to be rescheduled. Snoozes do not consume
    /// an attempt, so this is the column that makes a snooze loop visible.
    pub snoozes: i32,
    /// The lease length granted at claim time.
    pub lease_seconds: i32,
    /// When the current lease runs out.
    pub lease_expires_at: Option<DateTime<Utc>>,
    /// The [`WorkerId`] holding it.
    pub locked_by: Option<Uuid>,
    /// An operator asked for this to stop. The claim will not pick it up.
    pub cancel_requested: bool,
    /// `done` | `no_op` | `snoozed` | `abandoned`, once there is one.
    pub outcome: Option<String>,
    /// The handler's arguments. For a send this is *only* the
    /// `scheduled_send_id`: a payload is a snapshot, and a snapshot goes stale
    /// (design-backend.md §8.11 stage 3).
    pub payload: serde_json::Value,
    /// A bounded, handler-supplied summary.
    pub result: Option<serde_json::Value>,
    /// Structured, never a string (design-backend.md §13.4).
    pub last_error: Option<serde_json::Value>,
    /// The trace of the request that enqueued it.
    pub trace_id: Option<String>,
    /// The user who triggered it, when a human did.
    pub enqueued_by: Option<Uuid>,
    /// When the row was written.
    pub created_at: DateTime<Utc>,
    /// When it first started running.
    pub started_at: Option<DateTime<Utc>>,
    /// When it reached a terminal status.
    pub finished_at: Option<DateTime<Utc>>,
}

impl JobRow {
    /// The lease length as a duration.
    #[must_use]
    pub fn lease(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::try_from(self.lease_seconds).unwrap_or(120))
    }

    /// Is this the last attempt this row is allowed?
    ///
    /// `attempts` was already incremented by the claim, so "attempt 3 of 3" is
    /// `attempts >= max_attempts`.
    #[must_use]
    pub const fn is_final_attempt(&self) -> bool {
        self.attempts >= self.max_attempts
    }
}

/// A structured job failure, exactly the shape `design-backend.md` §13.4 fixes.
///
/// `jsonb` and not `text`, so that "show me every mailbox failing with 5.7.26
/// this week" is a query rather than a grep.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JobFailure {
    /// A stable `snake_case` code.
    pub code: String,
    /// Human-readable detail. Safe to show an operator; never a raw internal
    /// error string on a path a tenant can read.
    pub message: String,
    /// Whether another attempt could plausibly succeed.
    pub retryable: bool,
    /// Which attempt produced it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<i32>,
    /// When.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<DateTime<Utc>>,
    /// The trace this attempt ran under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

impl JobFailure {
    /// A failure worth retrying.
    #[must_use]
    pub fn retryable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: true,
            attempt: None,
            at: None,
            trace_id: None,
        }
    }

    /// A failure that will fail identically forever.
    #[must_use]
    pub fn permanent(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable: false,
            attempt: None,
            at: None,
            trace_id: None,
        }
    }

    /// Record which attempt this was, and when.
    #[must_use]
    pub fn stamp(mut self, attempt: i32, at: DateTime<Utc>) -> Self {
        self.attempt = Some(attempt);
        self.at = Some(at);
        self
    }

    /// Attach the trace this attempt ran under.
    #[must_use]
    pub fn with_trace(mut self, trace_id: Option<String>) -> Self {
        self.trace_id = trace_id;
        self
    }

    /// As the `jsonb` that goes into `job.last_error`.
    ///
    /// Serialising a struct of owned `String`s cannot fail; the fallback exists
    /// so that an impossible error path cannot lose the failure record.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| {
            serde_json::json!({
                "code": self.code,
                "message": self.message,
                "retryable": self.retryable,
            })
        })
    }
}

/// Scaffolding shared by the queue's unit tests.
///
/// The pool it builds is **lazy and points at a port nothing listens on**, so a
/// unit test that accidentally reaches for the database fails loudly instead of
/// passing against nothing. This environment has no TCP access to Postgres
/// (SPEC.md §6); everything that genuinely needs one lives in
/// `backend/tests/queue_*.rs` behind `OUTHEY_TEST_DATABASE_URL`.
#[cfg(test)]
pub(crate) mod testing {
    /// A pool that will never connect.
    pub(crate) fn offline_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://outhey:x@127.0.0.1:1/outhey")
            .expect("a lazy pool only fails on an unparsable DSN")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_round_trips_through_its_wire_spelling() {
        for status in JobStatus::ALL {
            assert_eq!(JobStatus::parse(status.as_str()), Some(*status));
        }
        assert_eq!(
            JobStatus::parse("pending"),
            None,
            "`pending` is the sketch's name in design-backend §8.1, not the migration's"
        );
    }

    #[test]
    fn terminal_statuses_are_exactly_the_ones_with_a_finished_at() {
        // `job_terminal_shape` in 0060 asserts this in the database; the enum
        // must agree or the archiver and the API disagree with the schema.
        assert!(!JobStatus::Queued.is_terminal());
        assert!(!JobStatus::Running.is_terminal());
        for status in [
            JobStatus::Succeeded,
            JobStatus::Failed,
            JobStatus::Cancelled,
            JobStatus::Expired,
            JobStatus::DeadLettered,
        ] {
            assert!(status.is_terminal(), "{status} must be terminal");
        }
    }

    #[test]
    fn a_dead_letter_is_replayable_and_a_cancellation_is_not() {
        assert!(JobStatus::DeadLettered.is_dead_letter());
        assert!(JobStatus::Failed.is_dead_letter());
        assert!(JobStatus::Expired.is_dead_letter());
        assert!(
            !JobStatus::Cancelled.is_dead_letter(),
            "an operator cancelled it on purpose; it is not an incident"
        );
        assert!(!JobStatus::Succeeded.is_dead_letter());
    }

    #[test]
    fn a_failure_serialises_to_the_documented_shape() {
        let at = DateTime::parse_from_rfc3339("2026-08-05T21:04:11Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        let failure = JobFailure::permanent("smtp_rejected", "550 5.1.1 no such user").stamp(2, at);
        let json = failure.to_json();
        assert_eq!(json["code"], "smtp_rejected");
        assert_eq!(json["retryable"], false);
        assert_eq!(json["attempt"], 2);
        assert!(
            json.get("trace_id").is_none(),
            "absent fields are omitted, not null"
        );
    }

    #[test]
    fn a_worker_id_is_unique_and_prints_as_a_bare_uuid() {
        let first = WorkerId::new();
        let second = WorkerId::new();
        assert_ne!(first, second);
        assert_eq!(first.to_string(), first.as_uuid().to_string());
        assert!(format!("{first:?}").starts_with("WorkerId("));
    }
}
