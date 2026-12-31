//! Queries and row structs for the `job` aggregate — the reads the operator
//! surface needs and the queue runtime does not.
//!
//! # Why this exists beside `crate::queue::inspect`
//!
//! `queue::inspect` is the *runtime's* view: list, get, requeue, replay,
//! cancel, all against the hot `job` table. This module is the *operator's*
//! view, and it differs in one way that matters at a help desk:
//!
//! **A finished job leaves `job` fifteen minutes later.** `queue::archive`
//! moves terminal rows into `job_archive` on a
//! [`DEFAULT_GRACE`](crate::queue::archive::DEFAULT_GRACE) delay so the claim
//! index stays small. `queue::inspect::get_job` reads `job` only, so
//! `GET /jobs/{id}` for anything an operator is actually investigating —
//! yesterday's failed import, last week's export — is a `404` that means
//! "archived", not "never existed". [`find_anywhere`] closes that: `job`
//! first, then `job_archive`.
//!
//! Everything here is workspace-scoped in the query text as well as by
//! row-level security, per the module rule in [`crate::repo`].

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{JobId, WorkspaceId};

use crate::error::DbError;
use crate::queue::JobRow;

/// Where a job row was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residence {
    /// Still in the hot queue table. Retry and cancel can act on it.
    Live,
    /// Moved to `job_archive`. Readable history; no longer actionable, because
    /// the row the queue would have to update is not there any more.
    Archived,
}

impl Residence {
    /// The wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Archived => "archived",
        }
    }

    /// Can the queue still act on a row found here?
    #[must_use]
    pub const fn is_actionable(self) -> bool {
        matches!(self, Self::Live)
    }
}

/// One job, with where it was found.
#[derive(Debug, Clone)]
pub struct LocatedJob {
    /// The row.
    pub row: Box<JobRow>,
    /// Which table it came out of.
    pub residence: Residence,
}

/// Read one job from `job`, falling back to `job_archive`.
///
/// Two statements rather than a `union all`: the overwhelmingly common case is
/// a job the caller just enqueued, and that one must cost a single primary-key
/// lookup. The archive read only happens on a miss, and it is served by
/// `job_archive`'s primary key `(finished_at, id)` — which does **not** lead
/// with `id`, so this is a scan of the archive's indexes across partitions. It
/// is bounded by the six months the partition registry retains and it is the
/// price of answering "what happened to job X" at all; a caller that has the
/// finish time should prefer [`archive_page`], which prunes.
pub async fn find_anywhere(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: JobId,
) -> Result<Option<LocatedJob>, DbError> {
    let live = sqlx::query_as::<_, JobRow>("select * from job where id = $1 and workspace_id = $2")
        .bind(id.as_uuid())
        .bind(workspace.as_uuid())
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(row) = live {
        return Ok(Some(LocatedJob {
            row: Box::new(row),
            residence: Residence::Live,
        }));
    }

    let archived = sqlx::query_as::<_, JobRow>(
        "select * from job_archive where id = $1 and workspace_id = $2",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(archived.map(|row| LocatedJob {
        row: Box::new(row),
        residence: Residence::Archived,
    }))
}

/// A page of archived jobs, newest-finished first, keyset on
/// `(finished_at, id)`.
///
/// Served by `job_archive_ws_idx (workspace_id, finished_at desc)`. This is
/// the history half of `GET /jobs`: the hot table holds what is running and
/// the last quarter of an hour, and everything older is here.
pub async fn archive_page(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kinds: &[String],
    statuses: &[String],
    after: Option<(DateTime<Utc>, JobId)>,
    limit: i64,
) -> Result<Vec<JobRow>, DbError> {
    sqlx::query_as::<_, JobRow>(
        "select * from job_archive \
          where workspace_id = $1 \
            and (cardinality($2::text[]) = 0 or kind = any($2::text[])) \
            and (cardinality($3::text[]) = 0 or status::text = any($3::text[])) \
            and ($4::timestamptz is null or (finished_at, id) < ($4, $5)) \
          order by finished_at desc, id desc limit $6",
    )
    .bind(workspace.as_uuid())
    .bind(kinds)
    .bind(statuses)
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One cell of the depth table: how many jobs of one kind are in one status.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DepthCell {
    /// The job kind.
    pub kind: String,
    /// `queued` | `running` | `succeeded` | `failed` | `cancelled` |
    /// `expired` | `dead_lettered`.
    pub status: String,
    /// How many.
    pub count: i64,
    /// The oldest `run_at` in this cell that is already due. `None` when the
    /// cell holds nothing due — a thousand sends scheduled for tomorrow are
    /// not a backlog, and reporting them as one makes every dashboard
    /// permanently red.
    pub oldest_due_at: Option<DateTime<Utc>>,
}

/// Queue depth for this workspace, by kind and by status.
///
/// **The cost, stated.** This is a `group by` over the workspace's rows in
/// `job`; no index serves a grouped aggregate, so it is a scan of what
/// row-level security leaves visible. That is affordable *because of the
/// archiver*: `job` holds what is running plus roughly the last fifteen
/// minutes of finished rows, so the scan is bounded by the live queue rather
/// than by history. If the archiver stops, this endpoint is the second thing
/// to get slow — after the claim — which makes it a reasonable canary.
///
/// Archived history is deliberately **not** unioned in. "How deep is the
/// queue" is a question about now; adding six months of succeeded rows to it
/// would answer a different question with the same number.
pub async fn depth_by_kind_and_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<Vec<DepthCell>, DbError> {
    sqlx::query_as::<_, DepthCell>(
        "select kind, status::text as status, count(*)::bigint as count, \
                min(run_at) filter (where status = 'queued' and run_at <= $2) as oldest_due_at \
           from job \
          where workspace_id = $1 \
          group by kind, status \
          order by kind, status",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One file a job produced — an error report, a rendered export.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct JobArtifactRow {
    /// Which job made it.
    pub job_id: JobId,
    /// Its name within the job, e.g. `errors.csv`. Constrained by the schema
    /// to `^[a-z0-9][a-z0-9._-]{0,63}$`, so it can never carry a path
    /// separator or a traversal component.
    pub name: String,
    /// Its media type.
    pub content_type: String,
    /// Its size.
    pub size_bytes: i64,
    /// Where the bytes are. **Server-minted, never caller-supplied.**
    pub storage_key: String,
    /// Its digest.
    pub sha256: Vec<u8>,
    /// When the sweeper may remove it. Past this, the download is `410`.
    pub expires_at: DateTime<Utc>,
    /// Written.
    pub created_at: DateTime<Utc>,
}

/// Every artifact one job produced.
pub async fn artifacts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    job: JobId,
) -> Result<Vec<JobArtifactRow>, DbError> {
    sqlx::query_as::<_, JobArtifactRow>(
        "select job_id, name, content_type, size_bytes, storage_key, sha256, expires_at, \
                created_at \
           from job_artifact where workspace_id = $1 and job_id = $2 order by name",
    )
    .bind(workspace.as_uuid())
    .bind(job.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One named artifact.
///
/// The name is matched as an equality on the primary key `(job_id, name)`, so
/// a caller-supplied name is a lookup value and never a path component. The
/// path served is `storage_key`, which the job that wrote it minted.
pub async fn artifact(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    job: JobId,
    name: &str,
) -> Result<Option<JobArtifactRow>, DbError> {
    sqlx::query_as::<_, JobArtifactRow>(
        "select job_id, name, content_type, size_bytes, storage_key, sha256, expires_at, \
                created_at \
           from job_artifact where workspace_id = $1 and job_id = $2 and name = $3",
    )
    .bind(workspace.as_uuid())
    .bind(job.as_uuid())
    .bind(name)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The events one job emitted, for its history timeline.
///
/// An index read on `event_resource_idx (workspace_id, resource_type,
/// resource_id, occurred_at desc)`. Returned as `(occurred_at, type, data)`
/// rather than whole event rows because the job timeline needs three columns
/// and the payloads of a chatty job are not small.
pub async fn timeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    job: JobId,
    limit: i64,
) -> Result<Vec<(DateTime<Utc>, String, serde_json::Value)>, DbError> {
    sqlx::query_as(
        "select occurred_at, type, data from event \
          where workspace_id = $1 and resource_type = 'job' and resource_id = $2 \
          order by occurred_at desc, id desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(job.as_uuid())
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archived_job_is_readable_but_not_actionable() {
        // The distinction the API depends on: `POST /jobs/{id}/retry` on an
        // archived row must be a `409` that says why, not a silent no-op. The
        // queue's requeue statement targets `job`, and the row is not there.
        assert!(Residence::Live.is_actionable());
        assert!(!Residence::Archived.is_actionable());
        assert_eq!(Residence::Archived.as_str(), "archived");
    }
}
