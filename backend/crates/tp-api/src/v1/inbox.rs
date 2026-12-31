//! `/inbox/*` — the rails, the unmatched queue, and the operator's rules.
//!
//! Attached from [`super`] with `#[path]`, because `v1/mod.rs` is WP-01's
//! registration file and declares no `inbox` module. Paths are written in full,
//! so this file owns the whole `/inbox` URL space.
//!
//! # Why the counts are one endpoint
//!
//! The rail renders on every inbox load. Six separate count queries would be
//! six round trips for a number that is only useful all together, so this is
//! one call and one scan.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use tp_app::services::inbox::InboxService;
use tp_db::repo::thread::{self, NewRule};
use tp_domain::auth::Permission;
use tp_domain::ids::{ClassificationRuleId, LeadLabelId, ThreadId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::threads::{MatchCandidateView, map_inbox};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(inbox_counts))
        .routes(routes!(inbox_changes))
        .routes(routes!(unmatched_candidates))
        .routes(routes!(list_rules, create_rule))
        .routes(routes!(rule_proposals))
        .routes(routes!(set_rule_enabled))
}

fn should_reload(notice: &tp_app::EventNotice, workspace: uuid::Uuid) -> bool {
    notice.is_resync()
        || (notice.workspace_id == Some(workspace)
            && matches!(
                notice.kind.as_str(),
                "message.received" | "thread.classified" | "thread.changed" | "automation.ran"
            ))
}

/// The response only signals a change. The subsequent read checks current access
/// and filters. Each wait ends before the router timeout and holds no connection.
#[utoipa::path(
    get, path = "/inbox/changes", tag = "inbox",
    responses((status = 200, description = "Refresh the inbox"),
              (status = 204, description = "No change during the wait"))
)]
async fn inbox_changes(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<StatusCode, ApiError> {
    use tp_app::events::Received;
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let workspace = scoped.tenant.workspace_id.as_uuid();
    let mut listener = state.ctx.bus().subscribe();
    let change = async {
        loop {
            match listener.recv().await {
                Received::Event(event) if !should_reload(&event, workspace) => {}
                Received::Closed => return StatusCode::NO_CONTENT,
                Received::Event(_) | Received::Lagged { .. } => return StatusCode::OK,
            }
        }
    };
    Ok(
        tokio::time::timeout(std::time::Duration::from_secs(20), change)
            .await
            .unwrap_or(StatusCode::NO_CONTENT),
    )
}

#[test]
fn only_the_right_inbox_receives_a_change() {
    let workspace = uuid::Uuid::now_v7();
    let other = uuid::Uuid::now_v7();
    let change = tp_app::EventNotice::new(workspace, "thread.changed", other);
    assert!(should_reload(&change, workspace));
    assert!(!should_reload(&change, other));
    assert!(!should_reload(
        &tp_app::EventNotice::new(workspace, "deal_created", other),
        workspace
    ));
    assert!(should_reload(&tp_app::EventNotice::resync(), workspace));
}

/// The rail counts.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InboxCountsResponse {
    /// Always `"inbox_counts"`.
    pub object: &'static str,
    /// The queue that empties.
    pub needs_you: i64,
    /// Assigned to you.
    pub mine: i64,
    /// Nobody owns it.
    pub unassigned: i64,
    /// Sleeping.
    pub snoozed: i64,
    /// Inbound we could not attach — visible and resolvable, never dropped.
    pub unmatched: i64,
    /// Everything live.
    pub total: i64,
}

/// Every rail count, in one call.
#[utoipa::path(
    get,
    path = "/inbox/counts",
    tag = "inbox",
    responses((status = 200, description = "Counts", body = InboxCountsResponse)),
)]
async fn inbox_counts(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<InboxCountsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let counts = InboxService::new(state.ctx.clone())
        .counts(scoped.tenant.workspace_id, scoped.tenant.scope.actor())
        .await
        .map_err(map_inbox)?;
    Ok(Json(InboxCountsResponse {
        object: "inbox_counts",
        needs_you: counts.needs_you,
        mine: counts.mine,
        unassigned: counts.unassigned,
        snoozed: counts.snoozed,
        unmatched: counts.unmatched,
        total: counts.total,
    }))
}

/// The guesses for one unmatched thread.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CandidateListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Best first. Empty means the ladder found nothing at all, which is a
    /// real answer and not an error — the thread is still here, still visible,
    /// and a human can attach it in one call.
    pub data: Vec<MatchCandidateView>,
}

/// Who we think an unmatched thread is from.
#[utoipa::path(
    get,
    path = "/inbox/unmatched/{id}/candidates",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses((status = 200, description = "Candidates", body = CandidateListResponse)),
)]
async fn unmatched_candidates(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ThreadId>,
) -> Result<Json<CandidateListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = thread::match_candidates(&mut conn, scoped.tenant.workspace_id, id).await?;
    Ok(Json(CandidateListResponse {
        object: "list",
        data: rows.iter().map(MatchCandidateView::new).collect(),
    }))
}

/// One operator-owned classification rule.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RuleView {
    /// Always `"classification_rule"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ClassificationRuleId,
    /// What the operator called it.
    pub name: String,
    /// Whether it runs.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// `phrase`, `header`, `sender_domain`, `sender_address`, `subject`.
    pub match_kind: String,
    /// The pattern.
    pub pattern: String,
    /// What it does.
    pub action: String,
    /// The label it sets.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub label_id: Option<LeadLabelId>,
    /// `manual`, `proposed_from_corrections`, `shipped_default`.
    pub source: String,
    /// How many corrections proposed it. Counted, never estimated.
    pub proposed_from_count: i32,
    /// How many times it has fired.
    pub match_count: i32,
}

/// A list of rules.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RuleListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// In priority order.
    pub data: Vec<RuleView>,
}

/// The rules, in the order they run.
#[utoipa::path(
    get,
    path = "/inbox/rules",
    tag = "inbox",
    responses((status = 200, description = "Rules", body = RuleListResponse)),
)]
async fn list_rules(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<RuleListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = thread::list_rules(&mut conn, scoped.tenant.workspace_id, false).await?;
    Ok(Json(RuleListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| RuleView {
                object: "classification_rule",
                id: row.id,
                name: row.name.clone(),
                enabled: row.enabled,
                priority: row.priority,
                match_kind: row.match_kind.clone(),
                pattern: row.pattern.clone(),
                action: row.action.clone(),
                label_id: row.label_id,
                source: row.source.clone(),
                proposed_from_count: row.proposed_from_count,
                match_count: row.match_count,
            })
            .collect(),
    }))
}

/// `POST /inbox/rules`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateRuleRequest {
    /// A name the operator will recognise in six months.
    pub name: String,
    /// `phrase`, `header`, `sender_domain`, `sender_address`, `subject`.
    pub match_kind: String,
    /// The pattern.
    pub pattern: String,
    /// `inbound`, `thread_subject` or `first_inbound`.
    pub applies_to: Option<String>,
    /// `set_label`, `abstain`, `suppress_from_needs_you`, `stop_sequence`,
    /// `never_agent`.
    pub action: String,
    /// The label, required for `set_label`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub label_id: Option<LeadLabelId>,
    /// How many corrections proposed it, when accepting a proposal.
    #[serde(default)]
    pub proposed_from_count: i32,
}

/// Write a rule, or accept a proposed one.
///
/// A rule outranks the model. That is the point: it is deterministic, the
/// operator can read it, and it came either from their hand or from their own
/// corrections. A rule nobody accepted never runs.
#[utoipa::path(
    post,
    path = "/inbox/rules",
    tag = "inbox",
    request_body = CreateRuleRequest,
    responses(
        (status = 201, description = "Created", body = RuleView),
        (status = 422, description = "A `set_label` rule needs a label"),
        (status = 501, description = "Regular-expression rules are not available"),
    ),
)]
async fn create_rule(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateRuleRequest>,
) -> Result<(StatusCode, Json<RuleView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    if body.action == "set_label" && body.label_id.is_none() {
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "a `set_label` rule needs a label",
        ));
    }
    let rule = NewRule {
        id: ClassificationRuleId::new(),
        name: body.name.clone(),
        match_kind: body.match_kind.clone(),
        pattern: body.pattern.clone(),
        applies_to: body
            .applies_to
            .clone()
            .unwrap_or_else(|| "inbound".to_owned()),
        action: body.action.clone(),
        label_id: body.label_id,
        source: if body.proposed_from_count > 0 {
            "proposed_from_corrections".to_owned()
        } else {
            "manual".to_owned()
        },
        proposed_from_count: body.proposed_from_count.max(0),
        created_by: scoped.tenant.scope.actor().user_id(),
    };
    let view = RuleView {
        object: "classification_rule",
        id: rule.id,
        name: rule.name.clone(),
        enabled: true,
        priority: 100,
        match_kind: rule.match_kind.clone(),
        pattern: rule.pattern.clone(),
        action: rule.action.clone(),
        label_id: rule.label_id,
        source: rule.source.clone(),
        proposed_from_count: rule.proposed_from_count,
        match_count: 0,
    };
    InboxService::new(state.ctx.clone())
        .create_rule(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            rule,
        )
        .await
        .map_err(map_inbox)?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// A rule the operator's own corrections justify.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RuleProposalView {
    /// The phrase every one of those corrections shared.
    pub trigger_phrase: String,
    /// Where they agreed the label should be.
    #[schema(value_type = String, format = Uuid)]
    pub to_label_id: LeadLabelId,
    /// How many corrections. This number is counted from the operator's own
    /// data and the UI states that; it is not a benchmark and not a claim.
    pub correction_count: i64,
}

/// A list of proposals.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RuleProposalListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Most-corrected first.
    pub data: Vec<RuleProposalView>,
}

/// Rules worth proposing, from the operator's own corrections.
#[utoipa::path(
    get,
    path = "/inbox/rule_proposals",
    tag = "inbox",
    responses((status = 200, description = "Proposals", body = RuleProposalListResponse)),
)]
async fn rule_proposals(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<RuleProposalListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let rows = InboxService::new(state.ctx.clone())
        .rule_proposals(scoped.tenant.workspace_id, scoped.tenant.scope.actor())
        .await
        .map_err(map_inbox)?;
    Ok(Json(RuleProposalListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| RuleProposalView {
                trigger_phrase: row.trigger_phrase,
                to_label_id: row.to_label_id,
                correction_count: row.correction_count,
            })
            .collect(),
    }))
}

/// `POST /inbox/rules/{id}/enabled`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SetRuleEnabledRequest {
    /// Whether it runs.
    pub enabled: bool,
}

/// Switch a rule on or off.
#[utoipa::path(
    post,
    path = "/inbox/rules/{id}/enabled",
    tag = "inbox",
    params(("id" = String, Path, description = "The rule id")),
    request_body = SetRuleEnabledRequest,
    responses(
        (status = 204, description = "Changed"),
        (status = 404, description = "No such rule here"),
    ),
)]
async fn set_rule_enabled(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ClassificationRuleId>,
    ReqJson(body): ReqJson<SetRuleEnabledRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    if thread::set_rule_enabled(&mut conn, scoped.tenant.workspace_id, id, body.enabled).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}
