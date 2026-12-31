//! `jobs` endpoints — **the surface that replaces `psql` in the runbook.**
//!
//! The operations runbook currently tells an operator to open a database
//! console and query `job` by hand to answer "is the queue backed up", "what
//! happened to that import", "why did this run three times". Every one of those
//! is a question the product should answer, and every one of them is here:
//!
//! - `GET /jobs/stats` — depth by kind **and** by status, with the age of the
//!   oldest job that is actually due;
//! - `GET /jobs` — the list, keyset-paginated, filtered;
//! - `GET /jobs/{id}` — one job, **found whether it is live or archived**;
//! - `GET /jobs/{id}/history` — its timeline: the lifecycle instants it
//!   recorded and the events it emitted;
//! - `GET /jobs/{id}/artifacts` and `.../artifacts/{name}` — the files it
//!   produced, such as an import's error report;
//! - `POST /jobs/{id}/retry` and `POST /jobs/{id}/cancel`.
//!
//! # The fifteen-minute cliff
//!
//! Finished jobs are moved from `job` to `job_archive` after a grace period, so
//! the claim index stays small. A lookup that reads only `job` therefore
//! answers `404` for exactly the jobs an operator investigates — yesterday's
//! failure, last week's export. [`tp_db::repo::job::find_anywhere`] reads both,
//! and the response says which table the row came from in `residence`, because
//! an archived job is readable but **not actionable**: retry and cancel update
//! `job`, and the row is not there any more. That is a `409` with a reason, not
//! a silent no-op.
//!
//! # Relationship to `/queue`
//!
//! `v1::queue` is the *fleet* view — worker instances, lock keys, advisory
//! locks, connection headroom. This is the *work* view, and it renders the
//! narrower `job` object of design-api.md §1.10. They share
//! [`crate::v1::queue::fetch_page`] so one keyset implementation serves both
//! and the two lists cannot drift apart.

use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::{Json, body::Body};
use chrono::{DateTime, Utc};
use tp_db::queue::inspect::{self, Cancellation, JobFilter};
use tp_db::queue::{JobRow, JobStatus};
use tp_db::repo::job::{self as job_repo, Residence};
use tp_domain::auth::Permission;
use tp_domain::ids::{JobId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{IdempotentAction, Plan};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_jobs))
        .routes(routes!(job_stats))
        .routes(routes!(get_job))
        .routes(routes!(job_history))
        .routes(routes!(list_artifacts))
        .routes(routes!(get_artifact))
        .routes(routes!(retry_job))
        .routes(routes!(cancel_job))
}

/// How far back `GET /jobs/{id}/history` walks the event log.
const HISTORY_LIMIT: i64 = 100;

/// An artifact is only as public as the job that wrote it.
///
/// `job_read` is a **viewer** permission — reading the queue is diagnostic, and
/// a VA who cannot see why a send is stuck cannot do their job. An *artifact*
/// is not diagnostic: today the only handler that writes one is
/// `export.workspace`, and the file it writes is `export.zip` — every lead,
/// message, campaign and reply in the workspace.
///
/// `POST /exports` and `GET /exports/{id}/download` both demand
/// [`Permission::LeadExport`], which an editor holds and a viewer does not.
/// Serving the identical bytes from `/jobs/{id}/artifacts` on `job_read` alone
/// was a second door onto the same data, so the job's kind decides: an export
/// job's artifacts need `lead_export` as well.
///
/// Keyed on the job kind rather than on the artifact name so that a handler
/// added later is judged by what it is, not by what it called its file.
fn artifact_extra_permission(job_kind: &str) -> Option<Permission> {
    (job_kind == tp_app::jobs::export::JOB_KIND).then_some(Permission::LeadExport)
}

/// Apply [`artifact_extra_permission`] for one job's kind.
fn require_artifact_access(scoped: &Scoped, job_kind: &str) -> Result<(), ApiError> {
    if let Some(permission) = artifact_extra_permission(job_kind) {
        scoped.tenant.require(scoped.principal(), permission)?;
    }
    Ok(())
}

/// How much of an artifact is held in memory at once while it streams.
///
/// An import error report for a million-row file is not small. Reading it into
/// a `Vec` to return it would put the whole thing in the process heap and make
/// one download an OOM; 64 KiB is a comfortable read size and a fixed ceiling
/// whatever the artifact's size.
const CHUNK: usize = 64 * 1024;

// ─────────────────────────────────────────────────────────────────────────────
// The job object
// ─────────────────────────────────────────────────────────────────────────────

/// How far along a job is, when its handler reports it.
///
/// **Absent rather than guessed.** A job whose handler publishes no progress
/// gets `null` here, not a percentage derived from elapsed time — a made-up
/// number on a progress bar is a lie an operator plans around.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ProgressView {
    /// Units finished.
    pub done: i64,
    /// Units expected.
    pub total: i64,
    /// `done / total`, as a percentage, computed here so two clients cannot
    /// round it differently.
    pub percent: i64,
}

/// The `job` object (design-api.md §1.10).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct JobView {
    /// Always `"job"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: JobId,
    /// The workspace. `null` on instance-level work, which this endpoint does
    /// not return.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub workspace_id: Option<WorkspaceId>,
    /// The handler kind, e.g. `lead_import`.
    #[serde(rename = "type")]
    pub job_type: String,
    /// `queued` | `running` | `succeeded` | `failed` | `cancelled` | `expired`
    /// | `dead_lettered`.
    pub status: String,
    /// `live` while the row is still in the queue table, `archived` once it has
    /// been moved to history. **An archived job cannot be retried or
    /// cancelled**, and this field is how a client knows before it tries.
    pub residence: &'static str,
    /// Handler-reported progress, or `null` when the handler reports none.
    pub progress: Option<ProgressView>,
    /// The handler's summary, once it has finished.
    #[schema(value_type = Option<Object>)]
    pub result: Option<serde_json::Value>,
    /// The structured failure of the last attempt. Structured, never a string,
    /// so "every job failing with this code today" is a query.
    #[schema(value_type = Option<Object>)]
    pub error: Option<serde_json::Value>,
    /// Attempts started, including the one running now.
    pub attempts: i32,
    /// The ceiling before dead-lettering.
    pub max_attempts: i32,
    /// Reschedules that did not consume an attempt. A snooze loop is only
    /// visible here.
    pub snoozes: i32,
    /// Not eligible before this. A queued job with `run_after` in the future is
    /// **deferred, not backlogged**.
    pub run_after: DateTime<Utc>,
    /// An operator asked for this to stop; the worker will stop at its next
    /// checkpoint.
    pub cancel_requested: bool,
    /// When it was enqueued.
    pub queued_at: DateTime<Utc>,
    /// When it first started.
    pub started_at: Option<DateTime<Utc>>,
    /// When it reached a terminal status.
    pub finished_at: Option<DateTime<Utc>>,
}

impl JobView {
    fn new(row: &JobRow, residence: Residence) -> Self {
        Self {
            object: "job",
            id: row.id,
            workspace_id: row.workspace_id,
            job_type: row.kind.clone(),
            status: row.status.as_str().to_owned(),
            residence: residence.as_str(),
            progress: progress_of(row.result.as_ref()),
            result: row.result.clone(),
            error: row.last_error.clone(),
            attempts: row.attempts,
            max_attempts: row.max_attempts,
            snoozes: row.snoozes,
            run_after: row.run_at,
            cancel_requested: row.cancel_requested,
            queued_at: row.created_at,
            started_at: row.started_at,
            finished_at: row.finished_at,
        }
    }
}

/// Read `{"progress": {"done": n, "total": m}}` out of a handler's result.
///
/// Returns `None` unless **both** numbers are there and `total` is positive.
/// A percentage over a zero or absent denominator is not a fact about the job,
/// and the honest rendering of "the handler did not say" is nothing at all.
fn progress_of(result: Option<&serde_json::Value>) -> Option<ProgressView> {
    let progress = result?.get("progress")?;
    let done = progress.get("done")?.as_i64()?;
    let total = progress.get("total")?.as_i64()?;
    if total <= 0 {
        return None;
    }
    // Integer division is the lint's target and the right operation here: a
    // percentage rendered to a whole number is what the field promises.
    #[expect(
        clippy::integer_division,
        reason = "`percent` is documented as a whole-number percentage; truncation is the \
                  specified behaviour, not a rounding accident"
    )]
    let percent = done.saturating_mul(100) / total;
    Some(ProgressView {
        done,
        total,
        percent: percent.clamp(0, 100),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /jobs
// ─────────────────────────────────────────────────────────────────────────────

/// Filters for `GET /jobs`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct JobQuery {
    /// One handler kind, e.g. `lead_import`.
    #[serde(rename = "type")]
    pub job_type: Option<String>,
    /// One status.
    pub status: Option<String>,
    /// Only jobs enqueued at or after this instant.
    pub created_after: Option<DateTime<Utc>>,
    /// Only jobs enqueued strictly before this instant.
    pub created_before: Option<DateTime<Utc>>,
    /// Include jobs that have already been moved to history. Default `false`,
    /// because the common question is about now.
    pub include_archived: Option<bool>,
}

impl JobQuery {
    fn to_filter(&self) -> Result<JobFilter, ApiError> {
        let statuses = match self.status.as_deref() {
            None => Vec::new(),
            Some(status) => vec![JobStatus::parse(status).ok_or_else(|| {
                ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    format!(
                        "`{status}` is not a job status. Accepted: {}",
                        JobStatus::ALL
                            .iter()
                            .map(|status| status.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?],
        };
        Ok(JobFilter {
            kinds: self.job_type.clone().into_iter().collect(),
            statuses,
            created_after: self.created_after,
            created_before: self.created_before,
            lock_key_prefix: None,
        })
    }

    fn fingerprint(&self) -> String {
        filter_fingerprint(&[
            ("type", self.job_type.as_deref().unwrap_or("")),
            ("status", self.status.as_deref().unwrap_or("")),
            (
                "created_after",
                &self
                    .created_after
                    .map(|at| at.to_rfc3339())
                    .unwrap_or_default(),
            ),
            (
                "created_before",
                &self
                    .created_before
                    .map(|at| at.to_rfc3339())
                    .unwrap_or_default(),
            ),
            (
                "include_archived",
                if self.include_archived.unwrap_or(false) {
                    "1"
                } else {
                    ""
                },
            ),
        ])
    }
}

/// This workspace's jobs, newest first.
///
/// Keyset on `(created_at desc, id desc)`, served by `job_ws_created_idx` on
/// the live table and by `job_archive_ws_idx` on history. With
/// `include_archived=true` the two are paged in sequence — live rows first,
/// then archive — rather than merged, because they are keyed on different
/// columns (`created_at` and `finished_at`) and a merged keyset over two
/// orderings cannot be resumed from one cursor. The boundary is visible: every
/// row carries `residence`.
#[utoipa::path(
    get,
    path = "/jobs",
    tag = "jobs",
    params(JobQuery),
    responses(
        (status = 200, description = "A page of jobs"),
        (status = 400, description = "An unknown status"),
        (status = 403, description = "Your role does not permit reading jobs"),
    ),
)]
async fn list_jobs(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<JobQuery>,
) -> Result<Json<ListResponse<JobView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;

    let filter = query.to_filter()?;
    let fingerprint = query.fingerprint();
    let rows = crate::v1::queue::fetch_page(
        &state.ctx,
        &scoped.tenant.scope,
        &filter,
        &pagination,
        &fingerprint,
    )
    .await?;

    let mut views: Vec<JobView> = rows
        .iter()
        .map(|row| JobView::new(row, Residence::Live))
        .collect();

    // Only once the live table is exhausted, so the two pages never interleave
    // and a client walking cursors sees a stable order.
    if query.include_archived.unwrap_or(false)
        && i64::try_from(views.len()).unwrap_or(i64::MAX) < pagination.fetch_limit()
    {
        let remaining = pagination.fetch_limit() - i64::try_from(views.len()).unwrap_or(0);
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        let archived = job_repo::archive_page(
            &mut conn,
            scoped.tenant.workspace_id,
            &filter.kinds,
            &filter
                .statuses
                .iter()
                .map(|status| status.as_str().to_owned())
                .collect::<Vec<_>>(),
            None,
            remaining,
        )
        .await?;
        views.extend(
            archived
                .iter()
                .map(|row| JobView::new(row, Residence::Archived)),
        );
    }

    Ok(Json(pagination.into_page(
        views,
        crate::v1::queue::SORT,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.queued_at.to_rfc3339())],
                view.id.as_uuid(),
            )
        },
    )?))
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /jobs/stats
// ─────────────────────────────────────────────────────────────────────────────

/// One cell of the depth table.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DepthView {
    /// The handler kind.
    pub kind: String,
    /// The status.
    pub status: String,
    /// How many.
    pub count: i64,
    /// The oldest job in this cell that is already due, and how long it has
    /// waited. `null` when nothing in the cell is due — **a thousand sends
    /// scheduled for tomorrow are not a backlog**, and counting them as one
    /// makes every dashboard permanently red.
    pub oldest_due_age_seconds: Option<i64>,
}

/// `GET /jobs/stats`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct JobStatsResponse {
    /// Always `"job_stats"`.
    pub object: &'static str,
    /// When this was measured.
    pub measured_at: DateTime<Utc>,
    /// One row per `(kind, status)` that has at least one job.
    pub by_kind_and_status: Vec<DepthView>,
    /// What this number does **not** include, stated rather than left to be
    /// discovered.
    pub scope_note: &'static str,
}

/// Queue depth for this workspace, by kind and by status.
///
/// Counts the live queue only. Finished jobs leave `job` for `job_archive`
/// after a grace period, so this is "what is in flight", not "what has ever
/// run" — which is the question a depth number is asked. `GET /jobs?
/// include_archived=true` is the other question.
#[utoipa::path(
    get,
    path = "/jobs/stats",
    tag = "jobs",
    responses(
        (status = 200, description = "Depth by kind and status", body = JobStatsResponse),
        (status = 403, description = "Your role does not permit reading jobs"),
    ),
)]
async fn job_stats(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<JobStatsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;
    let now = state.ctx.now();
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let cells =
        job_repo::depth_by_kind_and_status(&mut conn, scoped.tenant.workspace_id, now).await?;

    Ok(Json(JobStatsResponse {
        object: "job_stats",
        measured_at: now,
        by_kind_and_status: cells
            .into_iter()
            .map(|cell| DepthView {
                kind: cell.kind,
                status: cell.status,
                count: cell.count,
                oldest_due_age_seconds: cell
                    .oldest_due_at
                    .map(|at| (now - at).num_seconds().max(0)),
            })
            .collect(),
        scope_note: "counts the live queue only; finished jobs move to history after a grace \
                     period and are not included",
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// One job
// ─────────────────────────────────────────────────────────────────────────────

/// Find a job in the live table or in history.
async fn locate(
    state: &AppState,
    scoped: &Scoped,
    id: JobId,
) -> Result<job_repo::LocatedJob, ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    job_repo::find_anywhere(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))
}

/// One job.
#[utoipa::path(
    get,
    path = "/jobs/{id}",
    tag = "jobs",
    params(("id" = String, Path, description = "The job id")),
    responses(
        (status = 200, description = "The job", body = JobView),
        (status = 403, description = "Your role does not permit reading jobs"),
        (status = 404, description = "No such job in this workspace"),
    ),
)]
async fn get_job(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<JobId>,
) -> Result<Json<JobView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;
    let found = locate(&state, &scoped, id).await?;
    Ok(Json(JobView::new(&found.row, found.residence)))
}

/// One moment in a job's life.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct HistoryEntryView {
    /// When.
    pub at: DateTime<Utc>,
    /// What: a lifecycle instant (`enqueued`, `started`, `finished`) or the
    /// name of an event the job emitted.
    pub kind: String,
    /// The event payload, where there is one.
    #[schema(value_type = Option<Object>)]
    pub data: Option<serde_json::Value>,
}

/// A job's timeline.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct JobHistoryResponse {
    /// Always `"job_history"`.
    pub object: &'static str,
    /// The job.
    #[schema(value_type = String, format = Uuid)]
    pub job_id: JobId,
    /// Oldest first, which is how a timeline reads.
    pub data: Vec<HistoryEntryView>,
    /// What the timeline cannot show, said plainly rather than implied by its
    /// absence.
    pub coverage_note: &'static str,
}

/// What one job did, in order.
///
/// Two sources, merged: the lifecycle instants the row itself records
/// (`created_at`, `started_at`, `finished_at`) and every `event` whose subject
/// is this job — an index read on `event_resource_idx`.
///
/// **The honest limit**: the schema keeps one row per job, not one row per
/// attempt. `attempts` counts starts and `last_error` holds the most recent
/// failure, so a job that failed three times for three different reasons shows
/// three attempts and one reason. Recovering the other two would need a
/// per-attempt table, which is a migration; until then the timeline says so
/// rather than implying the last error was the only one.
#[utoipa::path(
    get,
    path = "/jobs/{id}/history",
    tag = "jobs",
    params(("id" = String, Path, description = "The job id")),
    responses(
        (status = 200, description = "The job's timeline", body = JobHistoryResponse),
        (status = 403, description = "Your role does not permit reading jobs"),
        (status = 404, description = "No such job in this workspace"),
    ),
)]
async fn job_history(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<JobId>,
) -> Result<Json<JobHistoryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;
    let found = locate(&state, &scoped, id).await?;

    let mut entries = vec![HistoryEntryView {
        at: found.row.created_at,
        kind: "enqueued".to_owned(),
        data: None,
    }];
    if let Some(at) = found.row.started_at {
        entries.push(HistoryEntryView {
            at,
            kind: "started".to_owned(),
            data: None,
        });
    }
    if let Some(at) = found.row.finished_at {
        entries.push(HistoryEntryView {
            at,
            kind: format!("finished_{}", found.row.status.as_str()),
            data: found.row.last_error.clone(),
        });
    }

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let emitted =
        job_repo::timeline(&mut conn, scoped.tenant.workspace_id, id, HISTORY_LIMIT).await?;
    entries.extend(
        emitted
            .into_iter()
            .map(|(at, event_type, data)| HistoryEntryView {
                at,
                kind: event_type,
                data: Some(data),
            }),
    );
    entries.sort_by_key(|entry| entry.at);

    Ok(Json(JobHistoryResponse {
        object: "job_history",
        job_id: id,
        data: entries,
        coverage_note: "the queue keeps one row per job, not one per attempt: `attempts` counts \
                        starts and the recorded failure is the most recent one",
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Artifacts
// ─────────────────────────────────────────────────────────────────────────────

/// One file a job produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ArtifactView {
    /// Always `"job_artifact"`.
    pub object: &'static str,
    /// Its name within the job, e.g. `errors.csv`.
    pub name: String,
    /// Its media type.
    pub content_type: String,
    /// Its size.
    pub byte_size: i64,
    /// Hex digest, so a download can be verified.
    pub sha256: String,
    /// Where to fetch it.
    pub url: String,
    /// When that stops working.
    pub expires_at: DateTime<Utc>,
    /// Written.
    pub created_at: DateTime<Utc>,
}

/// A job's artifacts.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ArtifactListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// By name.
    pub data: Vec<ArtifactView>,
}

/// Everything a job produced.
///
/// Not paginated: `job_artifact`'s primary key is `(job_id, name)` and a
/// handler writes a handful of them. A cursor over four rows is ceremony.
#[utoipa::path(
    get,
    path = "/jobs/{id}/artifacts",
    tag = "jobs",
    params(("id" = String, Path, description = "The job id")),
    responses(
        (status = 200, description = "The job's artifacts", body = ArtifactListResponse),
        (status = 403, description = "Your role does not permit reading jobs, or these are an export's artifacts and you lack `lead_export`"),
        (status = 404, description = "No such job in this workspace"),
    ),
)]
async fn list_artifacts(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<JobId>,
) -> Result<Json<ArtifactListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;
    // A job the caller cannot see must not have its artifact list enumerated,
    // so the job lookup happens first and its `404` is the one they get.
    let found = locate(&state, &scoped, id).await?;
    require_artifact_access(&scoped, &found.row.kind)?;

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = job_repo::artifacts(&mut conn, scoped.tenant.workspace_id, id).await?;
    Ok(Json(ArtifactListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| ArtifactView {
                object: "job_artifact",
                url: format!("/api/v1/jobs/{id}/artifacts/{}", row.name),
                name: row.name,
                content_type: row.content_type,
                byte_size: row.size_bytes,
                sha256: hex_digest(&row.sha256),
                expires_at: row.expires_at,
                created_at: row.created_at,
            })
            .collect(),
    }))
}

/// Fetch one artifact.
///
/// Authenticated, not signed-token: unlike a workspace export — which exists to
/// be handed to a migration script — an error report is read in the product by
/// somebody already holding a session, and a URL that works without one is a
/// URL that leaks when it is pasted into a ticket.
///
/// The name in the path is matched as an equality against the primary key; the
/// path actually opened is the `storage_key` the job minted. **A caller-supplied
/// name never becomes a path component**, which is why a traversal attempt
/// resolves to "no artifact by that name" rather than to a file.
#[utoipa::path(
    get,
    path = "/jobs/{id}/artifacts/{name}",
    tag = "jobs",
    params(
        ("id" = String, Path, description = "The job id"),
        ("name" = String, Path, description = "The artifact name, e.g. errors.csv"),
    ),
    responses(
        (status = 200, description = "The artifact"),
        (status = 403, description = "Your role does not permit reading jobs, or this is an export artifact and you lack `lead_export`"),
        (status = 404, description = "No such job or artifact in this workspace"),
        (status = 410, description = "The artifact has expired and its bytes are gone"),
    ),
)]
async fn get_artifact(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((id, name)): Path<(JobId, String)>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobRead)?;

    // The job first: its `404` is the one a caller who cannot see it gets, and
    // its kind is what decides whether `job_read` is enough to read the bytes.
    let found = locate(&state, &scoped, id).await?;
    require_artifact_access(&scoped, &found.row.kind)?;

    let row = {
        let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
        job_repo::artifact(&mut conn, scoped.tenant.workspace_id, id, &name)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?
    };

    if row.expires_at <= state.ctx.now() {
        return Err(ApiError::with_detail(
            ErrorCode::ExportExpired,
            "this artifact has passed its retention window and its bytes have been removed",
        ));
    }

    let file = tokio::fs::File::open(&row.storage_key).await.map_err(|_| {
        // The row says the bytes should be there and they are not. That is an
        // instance problem, not a client one, and the path is never echoed.
        ApiError::with_detail(
            ErrorCode::ExportExpired,
            "this artifact's bytes are no longer on this instance",
        )
    })?;

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, row.content_type.clone()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", sanitize(&row.name)),
            ),
            (header::CONTENT_LENGTH, row.size_bytes.to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        Body::from_stream(chunks(file)),
    )
        .into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// Retry and cancel
// ─────────────────────────────────────────────────────────────────────────────

/// The refusal an archived job gets from an action that can only touch the live
/// table.
fn archived_is_not_actionable(status: &str) -> ApiError {
    ApiError::with_detail(
        ErrorCode::InvalidStateTransition,
        format!(
            "this job finished as `{status}` and has been moved to history; the queue row it \
             would have to update no longer exists. Enqueue the work again instead."
        ),
    )
}

/// Retry a job.
///
/// `Idem: req` (design-api.md §4.24). A retry re-runs work that may send mail,
/// spend provider credits or write leads, and a client that retries a
/// timed-out `POST` without a key would run it twice.
///
/// Retry gives the **full attempt budget back** (`attempts = 0`), which is the
/// point: an operator who has fixed the underlying cause wants the retries they
/// have already spent forgiven. `POST /queue/items/{id}/requeue` is the other
/// verb — it keeps `attempts`, so a crash loop stays visible as one.
///
/// A `running` or `succeeded` job is `409`: resetting a row a worker holds
/// would produce two runners for one job.
#[utoipa::path(
    post,
    path = "/jobs/{id}/retry",
    tag = "jobs",
    params(("id" = String, Path, description = "The job id")),
    responses(
        (status = 202, description = "Queued again", body = JobView),
        (status = 403, description = "Your role does not permit acting on jobs"),
        (status = 404, description = "No such job in this workspace"),
        (status = 409, description = "It is running, it succeeded, it has been archived, or that key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn retry_job(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<JobId>,
    IdempotentAction { plan }: IdempotentAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobWrite)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let now = ctx.now();
        match inspect::replay(ctx.pool(), &scope, id, now).await? {
            Some(row) => {
                // Best effort: a worker that misses the wake picks the job up on
                // its next poll, so failing the request over it would refuse an
                // operation that already succeeded.
                let _ =
                    tp_db::queue::notify::wake(ctx.pool(), &row.kind, true, row.run_at, now).await;
                let body = serde_json::to_value(JobView::new(&row, Residence::Live))
                    .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
                Ok((StatusCode::ACCEPTED, body))
            }
            None => Err(refusal(&ctx, &scope, workspace, id).await),
        }
    })
    .await
}

/// Cancel a job.
///
/// `Idem: yes`. Two outcomes, and they are genuinely different:
///
/// - a **queued** job becomes `cancelled` and will never run;
/// - a **running** job gets `cancel_requested` and the worker stops at its next
///   checkpoint. It is not killed. Interrupting a send mid-SMTP manufactures
///   exactly the indeterminate state — sent or not sent, nobody knows — that
///   the whole sending design exists to avoid.
///
/// The response says which happened, because "cancelled" and "asked to stop"
/// are not the same promise.
#[utoipa::path(
    post,
    path = "/jobs/{id}/cancel",
    tag = "jobs",
    params(("id" = String, Path, description = "The job id")),
    responses(
        (status = 200, description = "Cancelled, or asked to stop", body = CancelResponse),
        (status = 403, description = "Your role does not permit acting on jobs"),
        (status = 404, description = "No such job in this workspace"),
        (status = 409, description = "It has already finished, or has been archived"),
    ),
)]
async fn cancel_job(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<JobId>,
    OptionalAction { plan }: OptionalAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::JobWrite)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let now = ctx.now();
            match inspect::cancel(ctx.pool(), &scope, id, now).await? {
                Cancellation::Cancelled(row) => serde_json::to_value(CancelResponse {
                    object: "job_cancellation",
                    outcome: "cancelled",
                    note: "it had not started; it will never run",
                    job: JobView::new(&row, Residence::Live),
                })
                .map_err(|_| ApiError::new(ErrorCode::InternalError)),
                Cancellation::RequestedOnRunning(row) => serde_json::to_value(CancelResponse {
                    object: "job_cancellation",
                    outcome: "cancel_requested",
                    note: "it is running and was asked to stop at its next checkpoint; a running \
                           job is never killed mid-step",
                    job: JobView::new(&row, Residence::Live),
                })
                .map_err(|_| ApiError::new(ErrorCode::InternalError)),
                Cancellation::Unavailable => Err(refusal(&ctx, &scope, workspace, id).await),
            }
        },
    )
    .await
}

/// A bodyless `Idem: yes` action: the key is honoured when the client offers
/// one and the request proceeds plainly when it does not.
///
/// [`IdempotentAction`] is the `Idem: req` shape and refuses a request with no
/// key; [`crate::extract::idempotency::MaybeIdempotent`] is the `Idem: yes`
/// shape but reads a JSON body, which a cancel does not have. This is the
/// missing third corner, kept local because it is four lines and one route
/// needs it.
#[derive(Debug, Clone)]
struct OptionalAction {
    plan: Option<Plan>,
}

impl axum::extract::FromRequestParts<AppState> for OptionalAction {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            plan: Plan::optional(&parts.method, &parts.uri, &parts.headers, b"")?,
        })
    }
}

/// What a cancellation did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CancelResponse {
    /// Always `"job_cancellation"`.
    pub object: &'static str,
    /// `cancelled` — it will never run — or `cancel_requested` — it is running
    /// and was asked to stop.
    pub outcome: &'static str,
    /// What that means, in a sentence.
    pub note: &'static str,
    /// The job as it now stands.
    pub job: JobView,
}

/// Turn "the statement changed no rows" into the right refusal.
///
/// A conditional update that matched nothing has three possible causes and they
/// deserve three different answers: the job is not this workspace's (`404`), it
/// has been archived (`409`, with the reason), or it is in a status the action
/// cannot touch (`409`, naming the status). Returning one blanket `404` would
/// tell an operator their job does not exist when it plainly does.
async fn refusal(
    ctx: &tp_app::AppCtx,
    scope: &tp_db::WorkspaceScope,
    workspace: WorkspaceId,
    id: JobId,
) -> ApiError {
    let Ok(mut conn) = scope.acquire(ctx.pool()).await else {
        return ApiError::new(ErrorCode::InternalError);
    };
    match job_repo::find_anywhere(&mut conn, workspace, id).await {
        Ok(Some(found)) if found.residence == Residence::Archived => {
            archived_is_not_actionable(found.row.status.as_str())
        }
        Ok(Some(found)) => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            format!(
                "this job is `{}`, which this action cannot act on",
                found.row.status.as_str()
            ),
        ),
        Ok(None) => ApiError::new(ErrorCode::NotFound),
        Err(error) => ApiError::from(error),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Streaming helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Stream a file in bounded chunks.
fn chunks(
    file: tokio::fs::File,
) -> impl futures::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    futures::stream::unfold(Some(file), |state| async move {
        let mut file = state?;
        let mut buffer = vec![0_u8; CHUNK];
        match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok(bytes::Bytes::from(buffer)), Some(file)))
            }
            // The headers are already sent, so a mid-body read error cannot
            // become a status code. Ending the stream leaves the client with a
            // short body against a declared `Content-Length`, which is exactly
            // how a truncated download should look.
            Err(error) => Some((Err(error), None)),
        }
    })
}

/// Lowercase hex, so a digest can be compared against `sha256sum` output.
fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Keep a filename to characters that cannot break out of the header.
///
/// The schema already constrains `job_artifact.name` to
/// `^[a-z0-9][a-z0-9._-]{0,63}$`, so this cannot currently do anything. It is
/// here because it costs nothing and it is the difference between a safe header
/// and a header injection on the day somebody relaxes that constraint.
fn sanitize(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(120)
        .collect();
    if cleaned.is_empty() {
        "artifact".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "a test assertion must fail loudly"
    )]

    use super::*;

    #[test]
    fn an_export_artifact_is_not_readable_on_the_permission_that_reads_the_queue() {
        use tp_domain::auth::{Role, allows};

        // The bug this pins: `job_read` is a **viewer** permission, because a VA
        // who cannot see why a send is stuck cannot work. The only handler that
        // writes an artifact is `export.workspace`, and its artifact is
        // `export.zip` — every lead, message and reply in the workspace.
        // `POST /exports` and the export download both demand `lead_export`,
        // which a viewer does not hold, so serving the same bytes from
        // `/jobs/{id}/artifacts` on `job_read` alone was a second door onto the
        // data the first door refuses.
        assert!(allows(Role::Viewer, Permission::JobRead));
        assert!(
            !allows(Role::Viewer, Permission::LeadExport),
            "if a viewer ever holds lead_export this gate is decoration"
        );
        assert_eq!(
            artifact_extra_permission(tp_app::jobs::export::JOB_KIND),
            Some(Permission::LeadExport)
        );
        assert_eq!(
            artifact_extra_permission("lead_import"),
            None,
            "an import's error report is diagnostic and job_read is the right bar for it"
        );
    }

    #[test]
    fn both_artifact_routes_resolve_the_job_before_they_answer() {
        // The gate is keyed on the job's kind, so a route that reads an artifact
        // without first locating its job cannot apply it — and would also
        // confirm an artifact name for a job the caller cannot see.
        let source = include_str!("jobs.rs");
        for handler in ["async fn list_artifacts", "async fn get_artifact"] {
            let body = source
                .split(handler)
                .nth(1)
                .expect("the handler is present");
            let head = &body[..body.len().min(1200)];
            assert!(
                head.contains("locate(&state, &scoped, id)")
                    && head.contains("require_artifact_access(&scoped, &found.row.kind)?"),
                "{handler} must locate the job and apply the artifact gate before it answers"
            );
        }
    }

    #[test]
    fn progress_is_absent_rather_than_invented() {
        assert!(progress_of(None).is_none());
        assert!(progress_of(Some(&serde_json::json!({}))).is_none());
        assert!(
            progress_of(Some(&serde_json::json!({"progress": {"done": 5}}))).is_none(),
            "a numerator with no denominator is not a percentage"
        );
        assert!(
            progress_of(Some(
                &serde_json::json!({"progress": {"done": 5, "total": 0}})
            ))
            .is_none(),
            "a percentage over zero is not a fact about the job"
        );
    }

    #[test]
    fn progress_is_a_whole_percent_and_never_leaves_the_range() {
        let view = progress_of(Some(
            &serde_json::json!({"progress": {"done": 1, "total": 3}}),
        ))
        .expect("both numbers present");
        assert_eq!(view.percent, 33);

        let over = progress_of(Some(
            &serde_json::json!({"progress": {"done": 12, "total": 10}}),
        ))
        .expect("both numbers present");
        assert_eq!(over.percent, 100, "a handler that overshoots is clamped");
    }

    #[test]
    fn an_unknown_status_is_named_rather_than_returning_an_empty_page() {
        let query = JobQuery {
            status: Some("stuck".to_owned()),
            ..JobQuery::default()
        };
        let error = query.to_filter().expect_err("must be refused");
        assert_eq!(error.code(), ErrorCode::InvalidEnumValue);
        assert!(error.to_string().contains("dead_lettered"));
    }

    #[test]
    fn a_known_status_narrows_and_no_status_means_all_of_them() {
        let filter = JobQuery {
            status: Some("dead_lettered".to_owned()),
            ..JobQuery::default()
        }
        .to_filter()
        .expect("valid");
        assert_eq!(filter.statuses, vec![JobStatus::DeadLettered]);
        assert!(
            JobQuery::default()
                .to_filter()
                .expect("valid")
                .statuses
                .is_empty()
        );
    }

    #[test]
    fn including_archived_rows_changes_the_cursor_fingerprint() {
        // The two pages come from different tables keyed on different columns.
        // A cursor minted for one must not be replayed against the other.
        let live = JobQuery::default();
        let with_history = JobQuery {
            include_archived: Some(true),
            ..JobQuery::default()
        };
        assert_ne!(live.fingerprint(), with_history.fingerprint());
    }

    #[test]
    fn an_artifact_name_cannot_carry_a_header_break_or_a_traversal() {
        assert_eq!(sanitize("errors.csv"), "errors.csv");
        assert_eq!(sanitize("../../etc/passwd"), "....etcpasswd");
        assert_eq!(sanitize("a\r\nSet-Cookie: x=1"), "aSet-Cookiex1");
        assert_eq!(sanitize(""), "artifact");
    }

    #[test]
    fn an_archived_job_is_refused_with_a_reason_and_not_a_silent_no_op() {
        let error = archived_is_not_actionable("failed");
        assert_eq!(error.code(), ErrorCode::InvalidStateTransition);
        assert!(error.to_string().contains("history"));
    }
}
