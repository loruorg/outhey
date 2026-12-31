//! `agents`, `agent_approvals` and the kill switch.
//!
//! # What this surface is shaped to make easy
//!
//! Reviewing, and stopping. Every response that shows a draft also shows what
//! the guardrails said about it, and the queue is ordered oldest-first because
//! an ageing draft is the problem — not the newest one.
//!
//! # What it deliberately does not offer
//!
//! A way to create an autonomous agent. `POST /agents` has no `mode` field:
//! a new agent is in review mode, and autonomy is a separate, acknowledged,
//! per-label grant that expires. There is also no endpoint that sends a draft
//! without either a reviewer or a live grant.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::agent::{AgentError, AgentPolicy, AgentService, AutonomyDecision};
use tp_db::repo::thread::agent::{AgentDraftRow, AgentMode, AgentRow, NewAgent};
use tp_domain::auth::Permission;
use tp_domain::ids::{
    AgentDraftId, AgentId, AgentKillSwitchId, LeadLabelId, ThreadId, UserId, WorkspaceId,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::Idempotent;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_agents, create_agent))
        .routes(routes!(set_agent_enabled))
        .routes(routes!(set_agent_mode))
        .routes(routes!(agent_metrics))
        .routes(routes!(agent_activity))
        // One call, because both live at `/agents/{id}/autonomy` and axum
        // refuses two method routers on one path.
        .routes(routes!(autonomy_status, grant_autonomy))
        .routes(routes!(list_approvals))
        .routes(routes!(approve_draft))
        .routes(routes!(reject_draft))
        .routes(routes!(draft_guardrails))
        .routes(routes!(engage_kill_switch))
        .routes(routes!(release_kill_switch))
}

/// Turn an agent failure into a problem document.
fn map_agent(error: AgentError) -> ApiError {
    match error {
        AgentError::Db(db) => ApiError::from(db),
        AgentError::NotFound => ApiError::new(ErrorCode::NotFound),
        AgentError::KillSwitchEngaged => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "agent sending is stopped by a kill switch",
        ),
        AgentError::AlreadyReviewed => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "that draft has already been reviewed",
        ),
        AgentError::AcknowledgementRequired => ApiError::with_detail(
            ErrorCode::RiskAcknowledgementRequired,
            "switching an agent to autonomous mode requires an explicit acknowledgement",
        ),
        AgentError::Model(model) => {
            ApiError::with_detail(ErrorCode::LlmUnconfigured, model.to_string())
        }
    }
}

/// The `agent` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AgentView {
    /// Always `"agent"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AgentId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `reply`, `sales`, `deliverability`, `lead_finder`.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// Name.
    pub name: String,
    /// `review`, `autonomous_scoped`, `paused`. A new agent is always `review`.
    pub mode: String,
    /// Whether it runs at all.
    pub enabled: bool,
    /// Weekends off.
    pub business_days_only: bool,
    /// Replies to one thread without a human in between.
    pub max_replies_per_thread: i32,
    /// Below this, an autonomous agent escalates instead of sending.
    pub confidence_threshold: f64,
    /// Which provider, when one is configured. Bring-your-own-key is the only
    /// model; there is no vendor-managed inference path.
    pub model_provider: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
    /// The hash of every behaviour-changing field, recorded on every draft it
    /// produces, so "what was this agent configured to do when it sent that" is
    /// answerable.
    pub config_hash: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

impl AgentView {
    fn new(row: &AgentRow) -> Self {
        Self {
            object: "agent",
            id: row.id,
            workspace_id: row.workspace_id,
            agent_type: row.agent_type.clone(),
            name: row.name.clone(),
            mode: row.mode.clone(),
            enabled: row.enabled,
            business_days_only: row.business_days_only,
            max_replies_per_thread: row.max_replies_per_thread,
            confidence_threshold: row.confidence_threshold,
            model_provider: row.model_provider.clone(),
            model_id: row.model_id.clone(),
            config_hash: row.config_hash.clone(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A list of agents.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AgentListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The agents.
    pub data: Vec<AgentView>,
}

/// Query for `GET /agents`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct AgentQuery {
    /// One type.
    #[serde(rename = "type")]
    pub agent_type: Option<String>,
}

/// The configured agents.
#[utoipa::path(
    get,
    path = "/agents",
    tag = "agents",
    params(AgentQuery),
    responses((status = 200, description = "Agents", body = AgentListResponse)),
)]
async fn list_agents(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<AgentQuery>,
) -> Result<Json<AgentListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = tp_db::repo::thread::agent::list_agents(
        &mut conn,
        scoped.tenant.workspace_id,
        query.agent_type.as_deref(),
    )
    .await?;
    Ok(Json(AgentListResponse {
        object: "list",
        data: rows.iter().map(AgentView::new).collect(),
    }))
}

/// `POST /agents`.
///
/// There is no `mode` field, and that is deliberate: a new agent is in review
/// mode, full stop. Autonomy is earned per label, acknowledged explicitly, and
/// expires.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateAgentRequest {
    /// `reply`, `sales`, `deliverability`, `lead_finder`.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// A name the operator will recognise.
    pub name: String,
    /// Only act on these labels. Empty means any.
    #[schema(value_type = Vec<String>, format = Uuid)]
    #[serde(default)]
    pub only_trigger_label_ids: Vec<LeadLabelId>,
    /// Never act on these. Evaluated last, and always wins.
    #[schema(value_type = Vec<String>, format = Uuid)]
    #[serde(default)]
    pub never_trigger_label_ids: Vec<LeadLabelId>,
    /// Weekends off. Defaults to true.
    pub business_days_only: Option<bool>,
    /// Answer follow-ups as well as first replies.
    pub handle_follow_ups: Option<bool>,
    /// Below this, an autonomous agent escalates instead of sending.
    pub confidence_threshold: Option<f64>,
    /// Hard stop on reported spend, in micros.
    pub monthly_spend_cap_micros: Option<i64>,
    /// Which provider.
    pub model_provider: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
}

/// Create an agent — disabled, and in review mode.
#[utoipa::path(
    post,
    path = "/agents",
    tag = "agents",
    request_body = CreateAgentRequest,
    responses(
        (status = 201, description = "Created", body = AgentView),
        (status = 422, description = "Invalid fields"),
    ),
)]
async fn create_agent(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateAgentRequest>,
) -> Result<(StatusCode, Json<AgentView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "an agent name must be between 1 and 80 characters",
        ));
    }
    if !matches!(
        body.agent_type.as_str(),
        "reply" | "sales" | "deliverability" | "lead_finder"
    ) {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            "unknown agent type",
        ));
    }
    let workspace = scoped.tenant.workspace_id;
    let new = NewAgent {
        id: AgentId::new(),
        workspace_id: workspace,
        agent_type: body.agent_type.clone(),
        name: name.to_owned(),
        campaign_ids: Vec::new(),
        only_trigger_label_ids: body.only_trigger_label_ids.clone(),
        never_trigger_label_ids: body.never_trigger_label_ids.clone(),
        business_days_only: body.business_days_only.unwrap_or(true),
        handle_follow_ups: body.handle_follow_ups.unwrap_or(false),
        confidence_threshold: body.confidence_threshold.unwrap_or(0.75).clamp(0.0, 1.0),
        monthly_token_cap: None,
        monthly_spend_cap_micros: body.monthly_spend_cap_micros,
        model_provider: body.model_provider.clone(),
        model_id: body.model_id.clone(),
        brief_id: None,
        knowledge: serde_json::Value::Object(serde_json::Map::new()),
        config_hash: config_hash(&body),
        created_by: scoped.tenant.scope.actor().user_id(),
    };
    let id = new.id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    tp_db::repo::thread::agent::insert_agent(&mut conn, &new).await?;
    let row = tp_db::repo::thread::agent::find_agent(&mut conn, workspace, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok((StatusCode::CREATED, Json(AgentView::new(&row))))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct EnableRequest {
    pub enabled: bool,
}

/// Stop or start a reply agent without changing its review mode.
#[utoipa::path(
    put,
    path = "/agents/{id}/enabled",
    tag = "agents",
    params(("id" = String, Path, description = "The agent ID")),
    request_body = EnableRequest,
    responses(
        (status = 200, description = "Updated", body = AgentView),
        (status = 404, description = "No reply agent with this ID"),
        (status = 409, description = "The reply model is off"),
    ),
)]
async fn set_agent_enabled(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentId>,
    ReqJson(body): ReqJson<EnableRequest>,
) -> Result<Json<AgentView>, ApiError> {
    use tp_db::repo::thread::agent;
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let scope = &scoped.tenant.scope;
    if body.enabled {
        let status = tp_app::services::ai::AiService::new(state.ctx.clone())
            .model_status(scope, workspace)
            .await
            .map_err(super::ai::map_ai_error)?;
        if status.limit_resets_at.is_some() {
            return Err(ApiError::with_detail(
                ErrorCode::RateLimited,
                "The instance reached its monthly model request limit. Try again next month.",
            ));
        }
        if !status.configured || status.provider.as_deref() != Some("openrouter") {
            return Err(ApiError::with_detail(
                ErrorCode::InvalidStateTransition,
                "Set an OpenRouter key and model before you enable drafts.",
            ));
        }
    }
    let mut tx = scope.begin(state.ctx.pool()).await?;
    let mut row = agent::find_agent(&mut tx, workspace, id)
        .await?
        .filter(|row| row.agent_type == "reply")
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    if body.enabled
        && (row.mode != "review"
            || row
                .model_provider
                .as_deref()
                .is_some_and(|name| name != "openrouter"))
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "Use review mode and OpenRouter to enable drafts.",
        ));
    }
    if !agent::set_enabled(&mut tx, workspace, id, body.enabled).await? {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    row.enabled = body.enabled;
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(Json(AgentView::new(&row)))
}

/// Hash the fields that change behaviour.
///
/// Recorded on every draft and every action, so a bad reply can be tied to the
/// exact configuration that produced it rather than to whatever the agent looks
/// like today.
fn config_hash(body: &CreateAgentRequest) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(body.agent_type.as_bytes());
    hasher.update(body.name.as_bytes());
    for label in &body.only_trigger_label_ids {
        hasher.update(label.as_uuid().as_bytes());
    }
    for label in &body.never_trigger_label_ids {
        hasher.update(label.as_uuid().as_bytes());
    }
    hasher.update(
        body.confidence_threshold
            .unwrap_or(0.75)
            .to_le_bytes()
            .as_slice(),
    );
    hasher.update(body.model_provider.clone().unwrap_or_default().as_bytes());
    hasher.update(body.model_id.clone().unwrap_or_default().as_bytes());
    // Hand-rolled hex rather than a dependency: `tp-api` does not link `hex`,
    // and one format loop on the agent-creation path is not worth a manifest
    // change to a file another package owns.
    hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut out, byte| {
            use std::fmt::Write as _;
            // `write!` into the accumulator rather than `format!` per byte: one
            // allocation for the whole digest instead of one per octet.
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// `POST /agents/{id}/mode`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SetModeRequest {
    /// `review`, `autonomous_scoped` or `paused`.
    pub mode: String,
    /// Required for `autonomous_scoped`, and logged. Autonomy is never a
    /// checkbox somebody could tick by accident.
    #[serde(default)]
    pub acknowledge_autonomy: bool,
}

/// Change an agent's mode.
#[utoipa::path(
    post,
    path = "/agents/{id}/mode",
    tag = "agents",
    params(("id" = String, Path, description = "The agent id")),
    request_body = SetModeRequest,
    responses(
        (status = 204, description = "Changed"),
        (status = 422, description = "Autonomy needs an explicit acknowledgement"),
    ),
)]
async fn set_agent_mode(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentId>,
    ReqJson(body): ReqJson<SetModeRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let mode = AgentMode::parse(&body.mode)
        .ok_or_else(|| ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown agent mode"))?;
    AgentService::new(state.ctx.clone())
        .set_mode(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            mode,
            body.acknowledge_autonomy,
        )
        .await
        .map_err(map_agent)?;
    Ok(StatusCode::NO_CONTENT)
}

/// What an agent did over a window.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AgentMetricsResponse {
    /// Always `"agent_metrics"`.
    pub object: &'static str,
    /// The window, so a number is never read without its period.
    pub days: i64,
    /// Threads it was handed.
    pub triggered: i64,
    /// Drafts it produced.
    pub drafted: i64,
    /// Drafts a human approved.
    pub approved: i64,
    /// Drafts that went out.
    pub sent: i64,
    /// Drafts a human rejected.
    pub rejected: i64,
    /// Times it handed the thread back.
    pub escalated: i64,
    /// Times a hard guardrail refused it. The number that matters most, and the
    /// reason the log exists.
    pub blocked: i64,
    /// Tokens consumed.
    pub tokens: i64,
    /// Reported spend, in micros.
    pub cost_micros: i64,
}

/// Query for the metrics and activity endpoints.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct WindowQuery {
    /// How many days back. Defaults to 30.
    pub days: Option<i64>,
    /// Page size for the activity feed.
    pub limit: Option<i64>,
}

/// Counted, never estimated.
#[utoipa::path(
    get,
    path = "/agents/{id}/metrics",
    tag = "agents",
    params(("id" = String, Path, description = "The agent id"), WindowQuery),
    responses((status = 200, description = "Metrics", body = AgentMetricsResponse)),
)]
async fn agent_metrics(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AgentId>,
    Query(query): Query<WindowQuery>,
) -> Result<Json<AgentMetricsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let days = query.days.unwrap_or(30).clamp(1, 365);
    let metrics = AgentService::new(state.ctx.clone())
        .metrics(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            days,
        )
        .await
        .map_err(map_agent)?;
    Ok(Json(AgentMetricsResponse {
        object: "agent_metrics",
        days,
        triggered: metrics.triggered,
        drafted: metrics.drafted,
        approved: metrics.approved,
        sent: metrics.sent,
        rejected: metrics.rejected,
        escalated: metrics.escalated,
        blocked: metrics.blocked,
        tokens: metrics.tokens,
        cost_micros: metrics.cost_micros,
    }))
}

/// One line of the audit log.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AgentActionView {
    /// What happened.
    pub action: String,
    /// How it ended.
    pub outcome: String,
    /// The thread it concerned.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub thread_id: Option<ThreadId>,
    /// The draft it concerned.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub agent_draft_id: Option<AgentDraftId>,
    /// The agent's configuration at the time.
    pub agent_config_hash: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
    /// Structured detail.
    pub detail: serde_json::Value,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// A page of the audit log.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AgentActivityResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Newest first.
    pub data: Vec<AgentActionView>,
}

/// The audit log — including everything that was stopped.
#[utoipa::path(
    get,
    path = "/agents/{id}/activity",
    tag = "agents",
    params(("id" = String, Path, description = "The agent id"), WindowQuery),
    responses((status = 200, description = "Activity", body = AgentActivityResponse)),
)]
async fn agent_activity(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AgentId>,
    Query(query): Query<WindowQuery>,
) -> Result<Json<AgentActivityResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = tp_db::repo::thread::agent::list_actions(
        &mut conn,
        scoped.tenant.workspace_id,
        id,
        None,
        query.limit.unwrap_or(100).clamp(1, 200),
    )
    .await?;
    Ok(Json(AgentActivityResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| AgentActionView {
                action: row.action,
                outcome: row.outcome,
                thread_id: row.thread_id,
                agent_draft_id: row.agent_draft_id,
                agent_config_hash: row.agent_config_hash,
                model_id: row.model_id,
                detail: row.detail,
                occurred_at: row.occurred_at,
            })
            .collect(),
    }))
}

/// The measured state of the autonomy gate.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AutonomyStatusResponse {
    /// Always `"autonomy_status"`.
    pub object: &'static str,
    /// Approvals counted on this label in the window.
    pub approvals: i64,
    /// How many of those rewrote the draft rather than nodding it through.
    pub heavy_edits: i64,
    /// Guardrail failures in the window. The gate requires zero.
    pub guardrail_hits: i64,
    /// `earned`, `needs_more_approvals`, `too_many_heavy_edits`,
    /// `guardrail_fired`.
    pub decision: String,
    /// What is still missing, in words the editor can render directly.
    pub detail: String,
}

/// Query for the autonomy endpoints.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct AutonomyQuery {
    /// Which label the agent wants autonomy on.
    #[param(value_type = String, format = Uuid)]
    pub label_id: LeadLabelId,
    /// Admin override, logged as `override` rather than `earned`, and expiring
    /// on the same clock.
    #[serde(default)]
    pub allow_override: bool,
}

/// Describe a decision for the editor.
fn describe(decision: &AutonomyDecision) -> (String, String) {
    match decision {
        AutonomyDecision::Earned => (
            "earned".to_owned(),
            "every gate passed on your own measured data".to_owned(),
        ),
        AutonomyDecision::NeedsMoreApprovals { have, need } => (
            "needs_more_approvals".to_owned(),
            format!("{have} approvals on this label; {need} are needed"),
        ),
        AutonomyDecision::TooManyHeavyEdits { rate, allowed } => (
            "too_many_heavy_edits".to_owned(),
            format!(
                "{:.0}% of approvals rewrote the draft; the gate allows {:.0}%",
                rate * 100.0,
                allowed * 100.0
            ),
        ),
        AutonomyDecision::GuardrailFired { hits } => (
            "guardrail_fired".to_owned(),
            format!("{hits} guardrail hits in the window; the gate requires zero"),
        ),
    }
}

/// Where the autonomy gate stands, without granting anything.
#[utoipa::path(
    get,
    path = "/agents/{id}/autonomy",
    tag = "agents",
    params(("id" = String, Path, description = "The agent id"), AutonomyQuery),
    responses((status = 200, description = "Gate status", body = AutonomyStatusResponse)),
)]
async fn autonomy_status(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AgentId>,
    Query(query): Query<AutonomyQuery>,
) -> Result<Json<AutonomyStatusResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let (evidence, decision) = AgentService::new(state.ctx.clone())
        .autonomy_status(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            query.label_id,
        )
        .await
        .map_err(map_agent)?;
    let (name, detail) = describe(&decision);
    Ok(Json(AutonomyStatusResponse {
        object: "autonomy_status",
        approvals: evidence.approvals,
        heavy_edits: evidence.heavy_edits,
        guardrail_hits: evidence.guardrail_hits,
        decision: name,
        detail,
    }))
}

/// Grant autonomy on one label, when the gate passes.
#[utoipa::path(
    post,
    path = "/agents/{id}/autonomy",
    tag = "agents",
    params(("id" = String, Path, description = "The agent id"), AutonomyQuery),
    responses(
        (status = 200, description = "Decision", body = AutonomyStatusResponse),
        (status = 404, description = "No such agent here"),
    ),
)]
async fn grant_autonomy(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentId>,
    Query(query): Query<AutonomyQuery>,
) -> Result<Json<AutonomyStatusResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let service = AgentService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    let decision = service
        .grant_autonomy(workspace, actor, id, query.label_id, query.allow_override)
        .await
        .map_err(map_agent)?;
    let (evidence, _) = service
        .autonomy_status(workspace, actor, id, query.label_id)
        .await
        .map_err(map_agent)?;
    let (name, detail) = describe(&decision);
    Ok(Json(AutonomyStatusResponse {
        object: "autonomy_status",
        approvals: evidence.approvals,
        heavy_edits: evidence.heavy_edits,
        guardrail_hits: evidence.guardrail_hits,
        decision: name,
        detail,
    }))
}

/// One draft awaiting review.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DraftView {
    /// Always `"agent_draft"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AgentDraftId,
    /// Which agent.
    #[schema(value_type = String, format = Uuid)]
    pub agent_id: AgentId,
    /// Which thread.
    #[schema(value_type = String, format = Uuid)]
    pub thread_id: ThreadId,
    /// `pending`, `approved`, `sent`, `rejected`, `escalated`, `blocked`,
    /// `expired`, `superseded`.
    pub status: String,
    /// The draft exactly as generated, before any human edit.
    pub generated_body_html: String,
    pub generated_body_text: Option<String>,
    /// What was actually sent, once something was.
    pub final_body_html: Option<String>,
    /// How far the human moved it, in words.
    pub edit_distance: Option<i32>,
    /// Whether that counts as a rewrite rather than a nod.
    pub heavily_edited: bool,
    /// The model's own confidence.
    pub confidence: Option<f64>,
    /// Why it was handed back, when it was.
    pub escalation_reason: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
    /// The agent's configuration when it was drafted.
    pub agent_config_hash: String,
    /// Who reviewed it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub reviewer_user_id: Option<UserId>,
    /// The undo window, once approved.
    pub undo_until: Option<DateTime<Utc>>,
    /// When it was drafted.
    pub created_at: DateTime<Utc>,
}

impl DraftView {
    fn new(row: &AgentDraftRow) -> Self {
        Self {
            object: "agent_draft",
            id: row.id,
            agent_id: row.agent_id,
            thread_id: row.thread_id,
            status: row.status.clone(),
            generated_body_html: row.generated_body_html.clone(),
            generated_body_text: row.generated_body_text.clone(),
            final_body_html: row.final_body_html.clone(),
            edit_distance: row.edit_distance,
            heavily_edited: row.heavily_edited,
            confidence: row.confidence,
            escalation_reason: row.escalation_reason.clone(),
            model_id: row.model_id.clone(),
            agent_config_hash: row.agent_config_hash.clone(),
            reviewer_user_id: row.reviewer_user_id,
            undo_until: row.undo_until,
            created_at: row.created_at,
        }
    }
}

/// The review queue.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DraftListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Oldest first: an ageing draft is the problem, not the newest one.
    pub data: Vec<DraftView>,
}

/// Query for `GET /agent_approvals`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ApprovalQuery {
    /// `pending` (the default), `escalated`, `blocked`, `sent`, `rejected`.
    pub status: Option<String>,
    /// Page size.
    pub limit: Option<i64>,
}

/// Drafts waiting for a human.
#[utoipa::path(
    get,
    path = "/agent_approvals",
    tag = "agents",
    params(ApprovalQuery),
    responses((status = 200, description = "Drafts", body = DraftListResponse)),
)]
async fn list_approvals(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ApprovalQuery>,
) -> Result<Json<DraftListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let status = query.status.clone().unwrap_or_else(|| "pending".to_owned());
    let rows = AgentService::new(state.ctx.clone())
        .queue(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            Some(&status),
            query.limit.unwrap_or(50),
        )
        .await
        .map_err(map_agent)?;
    Ok(Json(DraftListResponse {
        object: "list",
        data: rows.iter().map(DraftView::new).collect(),
    }))
}

/// `POST /agent_approvals/{id}/approve`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ApproveRequest {
    /// The body as the reviewer wants it sent. Omitted means "as generated",
    /// which is what makes the sent-unedited share a real measurement.
    pub edited_body_html: Option<String>,
}

impl tp_domain::error::Validate for ApproveRequest {
    /// The body is sanitized where every other outbound body is, on the way to
    /// the MIME writer, so there is no field rule to apply here. The impl exists
    /// because [`Idempotent`] deserializes through `ValidJson`.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        tp_domain::error::ValidationErrors::default().into_result()
    }
}

/// What an approval produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ApproveResponse {
    /// Always `"agent_approval"`.
    pub object: &'static str,
    /// When the undo window closes. The same ten seconds a human send gets:
    /// the reviewer clearing drafts at speed is the person most likely to need
    /// it.
    pub undo_until: DateTime<Utc>,
}

/// Approve a draft, and start the undo window.
///
/// `Idem: req` (design-api.md §1.8). Approving is "sending a message" with a ten
/// second delay bolted on: the retry a reviewer's flaky connection produces must
/// replay the first approval's `undo_until` rather than approve again. Two
/// approvals would also restart the undo window from the later `now`, quietly
/// moving the deadline the reviewer is watching.
///
/// The structural half is `approve` itself refusing any draft that is no longer
/// pending, so even an unkeyed double-click cannot send twice.
#[utoipa::path(
    post,
    path = "/agent_approvals/{id}/approve",
    tag = "agents",
    params(("id" = String, Path, description = "The draft id")),
    request_body = ApproveRequest,
    responses(
        (status = 200, description = "Approved", body = ApproveResponse),
        (status = 409, description = "Already reviewed, a kill switch is engaged, or that key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn approve_draft(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentDraftId>,
    Idempotent { body, plan }: Idempotent<ApproveRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;

    let ctx = state.ctx.clone();
    let workspace_id = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let undo_until = AgentService::new(ctx)
                .approve(workspace_id, actor, id, body.edited_body_html.as_deref())
                .await
                .map_err(map_agent)?;
            let payload = serde_json::to_value(ApproveResponse {
                object: "agent_approval",
                undo_until,
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// `POST /agent_approvals/{id}/reject`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RejectRequest {
    /// Why. Stored, and read back when tuning the agent.
    pub reason: Option<String>,
}

/// Reject a draft.
#[utoipa::path(
    post,
    path = "/agent_approvals/{id}/reject",
    tag = "agents",
    params(("id" = String, Path, description = "The draft id")),
    request_body = RejectRequest,
    responses(
        (status = 204, description = "Rejected"),
        (status = 409, description = "Already reviewed"),
    ),
)]
async fn reject_draft(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentDraftId>,
    ReqJson(body): ReqJson<RejectRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    AgentService::new(state.ctx.clone())
        .reject(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            body.reason.as_deref(),
        )
        .await
        .map_err(map_agent)?;
    Ok(StatusCode::NO_CONTENT)
}

/// One validator's verdict on one draft.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GuardrailView {
    /// Which validator.
    pub validator: String,
    /// `hard_block` or `soft_flag`.
    pub class: String,
    /// Whether the draft passed it.
    pub passed: bool,
    /// The text that tripped it.
    pub evidence_span: Option<String>,
}

/// Every check that ran against one draft.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GuardrailListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Passes included: "the guardrails ran" has to be checkable from the rows
    /// rather than asserted in a document.
    pub data: Vec<GuardrailView>,
}

/// What the guardrails said about a draft.
#[utoipa::path(
    get,
    path = "/agent_approvals/{id}/guardrails",
    tag = "agents",
    params(("id" = String, Path, description = "The draft id")),
    responses((status = 200, description = "Checks", body = GuardrailListResponse)),
)]
async fn draft_guardrails(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AgentDraftId>,
) -> Result<Json<GuardrailListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let rows = AgentService::new(state.ctx.clone())
        .guardrails_for(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_agent)?;
    Ok(Json(GuardrailListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| GuardrailView {
                validator: row.validator,
                class: row.class,
                passed: row.passed,
                evidence_span: row.evidence_span,
            })
            .collect(),
    }))
}

/// `POST /agents/kill_switch`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct KillSwitchRequest {
    /// One agent, or omit for every agent in the workspace.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub agent_id: Option<AgentId>,
    /// Free text, shown on the banner.
    pub reason: Option<String>,
}

/// What engaging the switch produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct KillSwitchResponse {
    /// Always `"agent_kill_switch"`.
    pub object: &'static str,
    /// The switch, so it can be released.
    #[schema(value_type = String, format = Uuid)]
    pub id: AgentKillSwitchId,
}

/// Stop agent sending, now.
///
/// One index probe stands between every agent send and the wire, and it reads
/// this. There is no cached copy: a kill switch that takes effect in a minute
/// is not a kill switch.
#[utoipa::path(
    post,
    path = "/agents/kill_switch",
    tag = "agents",
    request_body = KillSwitchRequest,
    responses(
        (status = 201, description = "Engaged", body = KillSwitchResponse),
        (status = 409, description = "A switch is already live at this scope"),
    ),
)]
async fn engage_kill_switch(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<KillSwitchRequest>,
) -> Result<(StatusCode, Json<KillSwitchResponse>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let id = AgentService::new(state.ctx.clone())
        .engage_kill_switch(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            body.agent_id,
            "operator",
            body.reason.as_deref(),
            serde_json::Value::Object(serde_json::Map::new()),
        )
        .await
        .map_err(map_agent)?;
    Ok((
        StatusCode::CREATED,
        Json(KillSwitchResponse {
            object: "agent_kill_switch",
            id,
        }),
    ))
}

/// Release a kill switch.
#[utoipa::path(
    delete,
    path = "/agents/kill_switch/{id}",
    tag = "agents",
    params(("id" = String, Path, description = "The kill switch id")),
    responses(
        (status = 204, description = "Released"),
        (status = 404, description = "No live switch with that id"),
    ),
)]
async fn release_kill_switch(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AgentKillSwitchId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    AgentService::new(state.ctx.clone())
        .release_kill_switch(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_agent)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The policy the agent surface runs under, for the settings screen.
#[must_use]
pub fn default_policy() -> AgentPolicy {
    AgentPolicy::default()
}
