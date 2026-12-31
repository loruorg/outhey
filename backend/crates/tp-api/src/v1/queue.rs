//! `queue` endpoints — the inspectable job queue.
//!
//! `research-edge.md` lists "queue introspection: `GET /queue/stats`,
//! `GET /queue/items`, requeue, dead letters" as structurally impossible for a
//! hosted vendor, because the queue is theirs. Here it is a table in the
//! operator's own database, so an operator can see a stuck send, see **which
//! worker holds it**, and unstick it.
//!
//! # The tenancy seam
//!
//! Every handler here takes [`Scoped`] (or [`ScopedGuarded`] when it writes),
//! the same extractor every other tenant-facing module takes, and then names the
//! permission it needs. There is deliberately **no** fallback that reads a
//! workspace id from a header or a query parameter — a workspace a client can
//! choose is not a tenancy boundary.
//!
//! ## What this replaced, and why it mattered
//!
//! This module used to define its own `OperatorScope` extractor, which read a
//! `tp_db::WorkspaceScope` out of the request extensions on the theory that a
//! tenancy *layer* put one there. No such layer exists, and
//! `middleware::tenancy`'s own module documentation explains why it never will:
//! tenancy is an **extractor** precisely so a handler that forgets it cannot
//! compile. Nothing in the process ever inserted a `WorkspaceScope` into an
//! extension map, so `OperatorScope` could only ever take its `None` branch and
//! all six routes answered `401` to every caller — including a workspace owner.
//!
//! The module's own test asserted exactly that `401` and passed, because "no
//! workspace was resolved" was indistinguishable from "no workspace can ever be
//! resolved". A test that pins the failure mode of a dead surface reports
//! success while verifying nothing; the replacement below pins the permission
//! each route requires instead.
//!
//! ## Permissions
//!
//! `design-api.md` §4.24 gives `/queue/stats` `S:viewer` and the rest `S:editor`,
//! over API-key scopes `system:read`, `jobs:read` and `jobs:write`. The
//! permission table has no `system:read`, so reads here take
//! [`Permission::JobRead`] and writes take [`Permission::JobWrite`] — which is
//! the `jobs:read`/`jobs:write` split the same section specifies, and the same
//! bar the `/jobs` routes already apply to the identical rows. The residual gap
//! is recorded in `HANDOFF.md` rather than papered over: `JobRead` is a viewer
//! permission, so §4.24's `S:editor` on the *listings* is finer than the current
//! matrix can express.

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use tp_app::AppCtx;
use tp_db::WorkspaceScope;
use tp_db::queue::{JobFilter, JobRow, JobStatus, KindStat, QueueStats};
use tp_domain::auth::Permission;
use tp_domain::ids::JobId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ApiResult, ErrorCode};
use crate::extract::idempotency::IdempotentAction;
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(stats))
        .routes(routes!(items))
        .routes(routes!(requeue_item))
        .routes(routes!(cancel_item))
        .routes(routes!(dead_letters))
        .routes(routes!(replay_dead_letter))
}

/// Reading the queue: the same bar `GET /jobs` applies to the identical rows.
const READ: Permission = Permission::JobRead;

/// Acting on the queue. Requeue, cancel and replay re-run work that sends mail,
/// spends provider credit or writes leads, so they are editor-and-up.
const WRITE: Permission = Permission::JobWrite;

// A viewer may read the queue and may not act on it. If these ever collapse to
// one permission, every mutation below silently becomes viewer-reachable, so the
// distinction is pinned at compile time rather than in a test that a future edit
// could delete.
const _: () = assert!(
    !matches!(READ, Permission::JobWrite),
    "the queue's read permission must not be its write permission"
);
const _: () = assert!(
    !matches!(WRITE, Permission::JobRead),
    "the queue's write permission must not be its read permission"
);

/// One queue row, as an operator sees it.
///
/// Deliberately wider than the `job` object of design-api.md §1.10: this is the
/// operator view, and `lock_key`, `locked_by` and `run_after` are the three
/// fields that answer "why is this stuck".
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct QueueItem {
    /// Always `"queue_item"`.
    pub object: &'static str,
    /// The job id.
    pub id: String,
    /// The job kind.
    pub kind: String,
    /// `queued` | `running` | `succeeded` | `failed` | `cancelled` | `expired` |
    /// `dead_lettered`.
    pub state: String,
    /// Lower runs first.
    pub priority: i16,
    /// The serialisation key — `mailbox:<id>`, `campaign:<id>`, `domain:<name>`.
    /// This is what tells an operator *which* mailbox is blocking a queue.
    pub lock_key: Option<String>,
    /// The worker instance holding it, if any. Matches an id in
    /// `GET /queue/stats`'s `workers`.
    pub locked_by: Option<String>,
    /// Attempts started, including the one running now.
    pub attempts: i32,
    /// The ceiling before dead-lettering.
    pub max_attempts: i32,
    /// Reschedules that did not consume an attempt.
    pub snoozes: i32,
    /// Not eligible before this.
    pub run_after: DateTime<Utc>,
    /// When the lease runs out, if it is running.
    pub lease_expires_at: Option<DateTime<Utc>>,
    /// The structured failure of the last attempt.
    pub last_error: Option<serde_json::Value>,
    /// When it was enqueued.
    pub created_at: DateTime<Utc>,
    /// When it first started.
    pub started_at: Option<DateTime<Utc>>,
    /// When it reached a terminal state.
    pub finished_at: Option<DateTime<Utc>>,
}

impl From<&JobRow> for QueueItem {
    fn from(row: &JobRow) -> Self {
        Self {
            object: "queue_item",
            id: row.id.to_string(),
            kind: row.kind.clone(),
            state: row.status.as_str().to_owned(),
            priority: row.priority,
            lock_key: row.lock_key.clone(),
            locked_by: row.locked_by.map(|id| id.to_string()),
            attempts: row.attempts,
            max_attempts: row.max_attempts,
            snoozes: row.snoozes,
            run_after: row.run_at,
            lease_expires_at: row.lease_expires_at,
            last_error: row.last_error.clone(),
            created_at: row.created_at,
            started_at: row.started_at,
            finished_at: row.finished_at,
        }
    }
}

/// Depth and latency for one kind.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct KindDepth {
    /// The job kind.
    pub kind: String,
    /// Queued and due now.
    pub queued: i64,
    /// Running.
    pub running: i64,
    /// Queued for later — a scheduled send is not a backlog.
    pub deferred: i64,
    /// Attempts exhausted.
    pub failed: i64,
    /// Dead-lettered or quarantined.
    pub dead: i64,
    /// How long the oldest due-and-unclaimed job has waited. The real backlog
    /// signal; depth alone cannot tell a burst from a stall.
    pub oldest_queued_age_seconds: f64,
    /// End-to-end p95 over the finished rows still in the hot table.
    pub p95_latency_seconds: f64,
}

impl From<&KindStat> for KindDepth {
    fn from(stat: &KindStat) -> Self {
        Self {
            kind: stat.kind.clone(),
            queued: stat.queued,
            running: stat.running,
            deferred: stat.deferred,
            failed: stat.failed,
            dead: stat.dead,
            oldest_queued_age_seconds: stat.oldest_queued_age_seconds,
            p95_latency_seconds: stat.p95_latency_seconds,
        }
    }
}

/// One worker process.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct Worker {
    /// The instance id, which is what `locked_by` on a stuck item points at.
    pub id: String,
    /// Where it runs.
    pub hostname: String,
    /// The build it runs. A fleet mid-rollout shows two versions here.
    pub version: String,
    /// `run` or `worker`.
    pub mode: String,
    /// When it last reported.
    pub last_heartbeat_at: DateTime<Utc>,
    /// Jobs claimed since it started.
    pub claimed: i64,
    /// Its concurrency ceiling.
    pub concurrency: i32,
    /// Draining on purpose, as opposed to wedged.
    pub shutting_down: bool,
}

/// Connection headroom.
#[derive(Debug, Clone, Copy, serde::Serialize, utoipa::ToSchema)]
pub struct DbHeadroom {
    /// Backends connected to this database.
    pub connections_used: i64,
    /// The server's `max_connections`.
    pub connections_max: i64,
}

/// `GET /queue/stats`.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct QueueStatsResponse {
    /// Always `"queue_stats"`.
    pub object: &'static str,
    /// When this was measured.
    pub measured_at: DateTime<Utc>,
    /// Depth and latency per kind.
    pub by_kind: Vec<KindDepth>,
    /// The workers that have reported in the last quarter of an hour.
    pub workers: Vec<Worker>,
    /// Session advisory locks held by the scheduler.
    pub advisory_locks_held: i64,
    /// Connection headroom.
    pub db: DbHeadroom,
}

impl From<QueueStats> for QueueStatsResponse {
    fn from(stats: QueueStats) -> Self {
        Self {
            object: "queue_stats",
            measured_at: stats.measured_at,
            by_kind: stats.by_kind.iter().map(KindDepth::from).collect(),
            workers: stats
                .workers
                .into_iter()
                .map(|worker| Worker {
                    id: worker.id.to_string(),
                    hostname: worker.hostname,
                    version: worker.version,
                    mode: worker.mode,
                    last_heartbeat_at: worker.last_heartbeat_at,
                    claimed: worker.claimed,
                    concurrency: worker.concurrency,
                    shutting_down: worker.shutting_down,
                })
                .collect(),
            advisory_locks_held: stats.db.advisory_locks_held,
            db: DbHeadroom {
                connections_used: stats.db.connections_used,
                connections_max: stats.db.connections_max,
            },
        }
    }
}

/// Queue depth, worker fleet and connection headroom.
#[utoipa::path(
    get,
    path = "/queue/stats",
    tag = "queue",
    responses(
        (status = 200, description = "Queue statistics", body = QueueStatsResponse),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit reading jobs"),
    ),
)]
async fn stats(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
) -> ApiResult<axum::Json<QueueStatsResponse>> {
    scoped.tenant.require(scoped.principal(), READ)?;
    let stats = tp_db::queue::inspect::stats(ctx.pool(), &scoped.tenant.scope, ctx.now()).await?;
    Ok(axum::Json(QueueStatsResponse::from(stats)))
}

/// The filters `GET /queue/items` and `GET /queue/dead_letters` accept.
#[derive(Debug, Clone, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ItemQuery {
    /// Restrict to one job kind.
    pub kind: Option<String>,
    /// Restrict to one state.
    pub state: Option<String>,
    /// Only jobs whose `lock_key` is `mailbox:<id>`.
    pub mailbox_id: Option<String>,
    /// Only jobs whose `lock_key` is `campaign:<id>`.
    pub campaign_id: Option<String>,
}

impl ItemQuery {
    /// Turn the query into a database filter.
    ///
    /// `mailbox_id` and `campaign_id` become a `lock_key` prefix, because that
    /// is the convention the queue serialises on: `mailbox:<uuid>`.
    fn to_filter(&self, statuses: Vec<JobStatus>) -> ApiResult<JobFilter> {
        if self.mailbox_id.is_some() && self.campaign_id.is_some() {
            return Err(ApiError::with_detail(
                ErrorCode::ConflictingParameters,
                "supply either `mailbox_id` or `campaign_id`; a job serialises on one lock key",
            ));
        }
        let statuses = match self.state.as_deref() {
            None => statuses,
            Some(state) => vec![JobStatus::parse(state).ok_or_else(|| {
                ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    format!(
                        "`{state}` is not a job state. Accepted: queued, running, succeeded, \
                         failed, cancelled, expired, dead_lettered"
                    ),
                )
            })?],
        };

        Ok(JobFilter {
            kinds: self.kind.clone().into_iter().collect(),
            statuses,
            created_after: None,
            created_before: None,
            lock_key_prefix: self
                .mailbox_id
                .as_ref()
                .map(|id| format!("mailbox:{id}"))
                .or_else(|| self.campaign_id.as_ref().map(|id| format!("campaign:{id}"))),
        })
    }

    /// The fingerprint the cursor is bound to, so a filter change invalidates it.
    fn fingerprint(&self) -> String {
        filter_fingerprint(&[
            ("kind", self.kind.as_deref().unwrap_or_default()),
            ("state", self.state.as_deref().unwrap_or_default()),
            ("mailbox_id", self.mailbox_id.as_deref().unwrap_or_default()),
            (
                "campaign_id",
                self.campaign_id.as_deref().unwrap_or_default(),
            ),
        ])
    }
}

/// The only sort a queue listing accepts, so a cursor cannot be replayed against
/// a different ordering.
pub(crate) const SORT: &str = "created_at";

/// Read one page of jobs and render it as queue items.
async fn page(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    query: &ItemQuery,
    statuses: Vec<JobStatus>,
    pagination: &Pagination,
) -> ApiResult<ListResponse<QueueItem>> {
    let fingerprint = query.fingerprint();
    let rows = fetch_page(
        ctx,
        scope,
        &query.to_filter(statuses)?,
        pagination,
        &fingerprint,
    )
    .await?;
    let items: Vec<QueueItem> = rows.iter().map(QueueItem::from).collect();
    pagination.into_page(items, SORT, &fingerprint, |item| {
        (
            vec![serde_json::Value::String(item.created_at.to_rfc3339())],
            JobId::parse(&item.id).map_or_else(|_| uuid::Uuid::nil(), |id| id.as_uuid()),
        )
    })
}

/// Decode the cursor, bind it to this query, and read `limit + 1` rows.
///
/// Shared with [`crate::v1::jobs`], which renders the same rows as the narrower
/// `job` object of design-api.md §1.10.
pub(crate) async fn fetch_page(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    filter: &JobFilter,
    pagination: &Pagination,
    fingerprint: &str,
) -> ApiResult<Vec<JobRow>> {
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let cursor = pagination.cursor(sort, fingerprint)?;
    let after = cursor.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|at| (at.with_timezone(&Utc), cursor.id))
    });
    let rows = tp_db::queue::inspect::list_jobs(
        ctx.pool(),
        scope,
        filter,
        after,
        pagination.fetch_limit(),
    )
    .await?;
    Ok(rows)
}

/// Everything on the queue, newest first.
#[utoipa::path(
    get,
    path = "/queue/items",
    tag = "queue",
    params(ItemQuery),
    responses(
        (status = 200, description = "A page of queue items"),
        (status = 400, description = "Unknown state, or conflicting filters"),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit reading jobs"),
    ),
)]
async fn items(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ItemQuery>,
) -> ApiResult<axum::Json<ListResponse<QueueItem>>> {
    scoped.tenant.require(scoped.principal(), READ)?;
    let page = page(&ctx, &scoped.tenant.scope, &query, Vec::new(), &pagination).await?;
    Ok(axum::Json(page))
}

/// Everything that failed for good, newest first.
#[utoipa::path(
    get,
    path = "/queue/dead_letters",
    tag = "queue",
    params(ItemQuery),
    responses(
        (status = 200, description = "A page of dead letters"),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit reading jobs"),
    ),
)]
async fn dead_letters(
    State(ctx): State<AppCtx>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ItemQuery>,
) -> ApiResult<axum::Json<ListResponse<QueueItem>>> {
    scoped.tenant.require(scoped.principal(), READ)?;
    let statuses = vec![
        JobStatus::Failed,
        JobStatus::Expired,
        JobStatus::DeadLettered,
    ];
    let page = page(&ctx, &scoped.tenant.scope, &query, statuses, &pagination).await?;
    Ok(axum::Json(page))
}

/// `POST /queue/items/{id}/requeue`.
#[derive(Debug, Clone, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct RequeueRequest {
    /// When it should next be eligible. Defaults to now.
    pub run_after: Option<DateTime<Utc>>,
}

impl tp_domain::Validate for RequeueRequest {
    fn validate(&self) -> Result<(), tp_domain::DomainError> {
        // Nothing to reject. A `run_after` in the past means "as soon as
        // possible", which is a legitimate thing to ask for, and one far in the
        // future is the operator's business.
        Ok(())
    }
}

/// Put an item back on the queue.
#[utoipa::path(
    post,
    path = "/queue/items/{id}/requeue",
    tag = "queue",
    params(("id" = String, Path, description = "Job id")),
    request_body = RequeueRequest,
    responses(
        (status = 200, description = "Requeued", body = QueueItem),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit acting on jobs"),
        (status = 404, description = "No such job in this workspace"),
        (status = 409, description = "It is running, or it already succeeded"),
    ),
)]
async fn requeue_item(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<String>,
    ValidJson(body): ValidJson<RequeueRequest>,
) -> ApiResult<axum::Json<QueueItem>> {
    scoped.tenant.require(scoped.principal(), WRITE)?;
    let scope = scoped.tenant.scope;
    let id = parse_job_id(&id)?;
    let now = ctx.now();
    let run_at = body.run_after.unwrap_or(now);

    match tp_db::queue::inspect::requeue(ctx.pool(), &scope, id, run_at).await? {
        Some(row) => {
            let _ = tp_db::queue::notify::wake(ctx.pool(), &row.kind, true, row.run_at, now).await;
            Ok(axum::Json(QueueItem::from(&row)))
        }
        None => Err(not_found_or_conflict(&ctx, &scope, id).await),
    }
}

/// Stop an item.
#[utoipa::path(
    post,
    path = "/queue/items/{id}/cancel",
    tag = "queue",
    params(("id" = String, Path, description = "Job id")),
    responses(
        (status = 204, description = "Cancelled, or cancellation requested on a running job"),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit acting on jobs"),
        (status = 404, description = "No such job in this workspace"),
        (status = 409, description = "It has already finished"),
    ),
)]
async fn cancel_item(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<String>,
) -> ApiResult<axum::response::Response> {
    scoped.tenant.require(scoped.principal(), WRITE)?;
    let scope = scoped.tenant.scope;
    let id = parse_job_id(&id)?;
    match tp_db::queue::inspect::cancel(ctx.pool(), &scope, id, ctx.now()).await? {
        tp_db::queue::inspect::Cancellation::Unavailable => {
            Err(not_found_or_conflict(&ctx, &scope, id).await)
        }
        // Both "it never started" and "a running job was asked to stop" are 204.
        // A running job is **not** killed: interrupting a send mid-SMTP is
        // exactly what design-backend §9.4 exists to avoid.
        _ => Ok(axum::http::StatusCode::NO_CONTENT.into_response()),
    }
}

/// Replay a dead letter with a fresh attempt budget.
///
/// `Idem: req` (design-api.md §1.8). The job on the other end of this is a send,
/// an import or an export, and replaying it twice runs it twice — the header
/// exists precisely so an operator hammering a stuck queue does not turn one
/// dead letter into two executions. There is no request body, so the claim is
/// [`IdempotentAction`] and the fingerprint is the method, the path and the job
/// id in it.
///
/// The structural half is `inspect::replay` itself, which only moves a row out
/// of `dead_lettered`; a second replay of a job already requeued finds nothing
/// to move and answers `409`.
#[utoipa::path(
    post,
    path = "/queue/dead_letters/{id}/replay",
    tag = "queue",
    params(("id" = String, Path, description = "Job id")),
    responses(
        (status = 202, description = "Queued again", body = QueueItem),
        (status = 401, description = "No authenticated workspace"),
        (status = 403, description = "Your role does not permit acting on jobs"),
        (status = 404, description = "No such dead letter in this workspace"),
        (status = 409, description = "Already replayed, or that key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn replay_dead_letter(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<String>,
    IdempotentAction { plan }: IdempotentAction,
) -> ApiResult<axum::response::Response> {
    scoped.tenant.require(scoped.principal(), WRITE)?;
    let scope = scoped.tenant.scope;
    // The claim is keyed on a workspace. `Scoped` resolves one before the
    // handler runs, so this is a plain read rather than a fallible unwrap.
    let workspace_id = scoped.tenant.workspace_id;
    let id = parse_job_id(&id)?;

    // Two handles rather than one: `run_scoped` borrows a pool for the claim's
    // own short transactions, and the work moves a context of its own so the
    // claim is never held open across it.
    let pool = ctx.pool().clone();
    plan.run_scoped(&pool, &scope, workspace_id, move || async move {
        let now = ctx.now();
        match tp_db::queue::inspect::replay(ctx.pool(), &scope, id, now).await? {
            Some(row) => {
                // A courtesy. The poll would find it within one interval
                // regardless, which is why a failed NOTIFY is not an error here.
                let _ =
                    tp_db::queue::notify::wake(ctx.pool(), &row.kind, true, row.run_at, now).await;
                let payload = serde_json::to_value(QueueItem::from(&row))
                    .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
                Ok((axum::http::StatusCode::ACCEPTED, payload))
            }
            None => Err(not_found_or_conflict(&ctx, &scope, id).await),
        }
    })
    .await
}

/// Parse a path id, rejecting anything that is not a uuid.
pub(crate) fn parse_job_id(raw: &str) -> ApiResult<JobId> {
    JobId::parse(raw).map_err(|_| {
        // 404, not 400: an id that cannot exist and an id that belongs to
        // somebody else must be indistinguishable, or the response confirms
        // which ids are real.
        ApiError::with_detail(ErrorCode::NotFound, "no job with that id")
    })
}

/// Tell `404` from `409` **after** the write refused, never before.
///
/// Checking first would be a time-of-check/time-of-use race with the worker; this
/// way the write is authoritative and the extra read only decides which error to
/// render.
pub(crate) async fn not_found_or_conflict(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    id: JobId,
) -> ApiError {
    match tp_db::queue::inspect::get_job(ctx.pool(), scope, id).await {
        Ok(Some(row)) => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            format!(
                "that job is `{}`, and this action does not apply to a job in that state",
                row.status
            ),
        ),
        // Absent, or in another workspace, which RLS makes the same thing.
        Ok(None) => ApiError::with_detail(ErrorCode::NotFound, "no job with that id"),
        Err(error) => ApiError::from(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::{Request, StatusCode};
    use tower::ServiceExt as _;

    async fn call(uri: &str) -> (StatusCode, serde_json::Value) {
        let response = crate::router(crate::test_support::ctx(), None)
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("body reads");
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn the_queue_is_never_readable_without_a_resolved_workspace() {
        // An unauthenticated caller must refuse rather than fall back to a
        // system-scoped read across every tenant.
        //
        // NOTE ON WHAT THIS DOES *NOT* PROVE. This assertion held while the
        // module was completely unreachable, because the old `OperatorScope`
        // read a `WorkspaceScope` out of the request extensions and nothing in
        // the process ever put one there — so an authorized owner got the same
        // `401` as an anonymous stranger and this test called that success.
        // It is kept because "anonymous gets 401" is still worth pinning, and
        // paired with `every_route_names_the_permission_it_requires` below,
        // which is the half that fails if the surface goes dead again.
        for uri in [
            "/api/v1/queue/stats",
            "/api/v1/queue/items",
            "/api/v1/queue/dead_letters",
        ] {
            let (status, body) = call(uri).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} must not be public");
            assert_eq!(body["code"], "unauthenticated");
        }
    }

    #[test]
    fn every_route_names_the_permission_it_requires() {
        // The regression guard for the dead-surface bug. A handler that takes a
        // scope it can never be handed compiles and answers `401` forever; one
        // that takes `Scoped`/`ScopedGuarded` and calls `require` cannot, because
        // both come from the tenancy extractor every other module uses.
        let source = include_str!("queue.rs");
        for (handler, extractor, permission) in [
            ("async fn stats", "scoped: Scoped,", "READ"),
            ("async fn items", "scoped: Scoped,", "READ"),
            ("async fn dead_letters", "scoped: Scoped,", "READ"),
            ("async fn requeue_item", "scoped: ScopedGuarded,", "WRITE"),
            ("async fn cancel_item", "scoped: ScopedGuarded,", "WRITE"),
            (
                "async fn replay_dead_letter",
                "scoped: ScopedGuarded,",
                "WRITE",
            ),
        ] {
            let body = source
                .split(handler)
                .nth(1)
                .expect("the handler is present");
            let head = &body[..body.len().min(600)];
            assert!(
                head.contains(extractor),
                "{handler} must take `{extractor}` — the extractor that actually resolves a \
                 workspace. Reading a scope from request extensions makes the route unreachable."
            );
            assert!(
                head.contains(&format!("require(scoped.principal(), {permission})")),
                "{handler} must require {permission} before it touches the queue"
            );
        }
    }

    #[test]
    fn no_handler_resolves_its_workspace_from_the_request_extensions() {
        let source = include_str!("queue.rs");
        // Assembled at runtime so these assertions are not themselves the match
        // they are hunting for.
        let from_extensions = format!("get::<{}>", "WorkspaceScope");
        let dead_extractor = format!("struct {}", "OperatorScope");
        assert!(
            !source.contains(&from_extensions),
            "nothing in the process inserts a WorkspaceScope into an extension map, so a \
             handler that reads one back can only ever answer 401"
        );
        assert!(
            !source.contains(&dead_extractor),
            "the extractor that made this whole module unreachable must not come back"
        );
    }

    #[test]
    fn a_viewer_may_read_the_queue_and_may_not_act_on_it() {
        use tp_domain::auth::{Role, allows};

        assert!(
            allows(Role::Viewer, READ),
            "reading the queue is diagnostic; a VA who cannot see why a send is stuck \
             cannot work"
        );
        assert!(
            !allows(Role::Viewer, WRITE),
            "requeue, cancel and replay re-run work that sends mail and spends credit"
        );
        assert!(
            allows(Role::Editor, WRITE),
            "design-api.md §4.24 says S:editor"
        );
    }

    #[tokio::test]
    async fn the_endpoints_appear_in_the_openapi_document() {
        let (_, spec) = call("/api/v1/openapi.json").await;
        for path in [
            "/queue/stats",
            "/queue/items",
            "/queue/dead_letters",
            "/queue/items/{id}/requeue",
            "/queue/items/{id}/cancel",
            "/queue/dead_letters/{id}/replay",
        ] {
            assert!(
                spec["paths"][path].is_object(),
                "{path} is missing from the generated document"
            );
        }
    }

    #[test]
    fn an_unknown_state_is_rejected_rather_than_silently_matching_nothing() {
        let query = ItemQuery {
            state: Some("pending".to_owned()),
            ..ItemQuery::default()
        };
        let error = query
            .to_filter(Vec::new())
            .expect_err("`pending` is not one of ours");
        assert_eq!(error.code(), ErrorCode::InvalidEnumValue);
    }

    #[test]
    fn two_lock_key_filters_at_once_are_a_conflict_and_not_an_intersection() {
        // A job holds exactly one lock key, so `mailbox_id` and `campaign_id`
        // together can only ever return nothing. Silently returning an empty
        // page would read as "there is no work" to an operator debugging a stuck
        // queue.
        let query = ItemQuery {
            mailbox_id: Some("a".to_owned()),
            campaign_id: Some("b".to_owned()),
            ..ItemQuery::default()
        };
        let error = query.to_filter(Vec::new()).expect_err("mutually exclusive");
        assert_eq!(error.code(), ErrorCode::ConflictingParameters);
    }

    #[test]
    fn a_mailbox_filter_becomes_the_lock_key_prefix_the_queue_serialises_on() {
        let query = ItemQuery {
            mailbox_id: Some("0190f2ab-0000-7000-8000-000000000000".to_owned()),
            ..ItemQuery::default()
        };
        let filter = query.to_filter(Vec::new()).expect("valid filter");
        assert_eq!(
            filter.lock_key_prefix.as_deref(),
            Some("mailbox:0190f2ab-0000-7000-8000-000000000000")
        );
    }

    #[test]
    fn changing_a_filter_changes_the_cursor_fingerprint() {
        let first = ItemQuery {
            kind: Some("send.email".to_owned()),
            ..ItemQuery::default()
        };
        let second = ItemQuery {
            kind: Some("dns.check".to_owned()),
            ..ItemQuery::default()
        };
        assert_ne!(
            first.fingerprint(),
            second.fingerprint(),
            "a cursor must not survive a filter change; the page it points at is different"
        );
    }

    #[test]
    fn a_malformed_id_is_a_404_and_not_a_400() {
        // A 400 would confirm the difference between "not a uuid" and "not
        // yours", which is a small enumeration oracle.
        let error = parse_job_id("not-a-uuid").expect_err("rejected");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }

    #[test]
    fn a_queue_item_exposes_the_fields_that_answer_why_is_this_stuck() {
        let row = JobRow {
            id: JobId::new(),
            kind: "send.email".to_owned(),
            workspace_id: None,
            lock_key: Some("mailbox:abc".to_owned()),
            dedupe_key: None,
            priority: 20,
            run_at: Utc::now(),
            status: JobStatus::Running,
            attempts: 2,
            max_attempts: 3,
            snoozes: 1,
            lease_seconds: 180,
            lease_expires_at: Some(Utc::now()),
            locked_by: Some(uuid::Uuid::nil()),
            cancel_requested: false,
            outcome: None,
            payload: serde_json::json!({}),
            result: None,
            last_error: Some(serde_json::json!({"code": "smtp_deferred"})),
            trace_id: None,
            enqueued_by: None,
            created_at: Utc::now(),
            started_at: Some(Utc::now()),
            finished_at: None,
        };
        let item = QueueItem::from(&row);
        assert_eq!(item.lock_key.as_deref(), Some("mailbox:abc"));
        assert_eq!(item.locked_by, Some(uuid::Uuid::nil().to_string()));
        assert_eq!(item.state, "running");
        assert_eq!(item.snoozes, 1);
        assert!(item.last_error.is_some());
    }
}
