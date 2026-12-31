//! `/crm/*` — the pipeline for outbound conversations.
//!
//! Attached from [`super`] with `#[path]`, because `v1/mod.rs` is WP-01's
//! registration file and declares no `deals` module. Paths are written in full,
//! so this file owns the `/crm` URL space.
//!
//! # The honest framing, in the API as well as the docs
//!
//! Every deal carries its attribution — campaign, step, variant and the exact
//! reply that started it — and `GET /crm/attribution` is the report a
//! general-purpose CRM cannot produce without an integration project. What is
//! deliberately absent: companies, products, quotes, and any weighted forecast
//! number. Multiplying a guess at a stage probability by a guess at a deal value
//! produces a figure that looks measured and is not.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::crm::{CrmService, MoveSource};
use tp_db::repo::deal::{DealFilter, DealRow, NewDeal, OwnerChange};
use tp_domain::auth::Permission;
use tp_domain::ids::{
    CampaignId, DealId, LeadId, PipelineId, PipelineStageId, SequenceVariantId, ThreadId, UserId,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_pipelines))
        .routes(routes!(list_deals, create_deal))
        .routes(routes!(get_deal, delete_deal))
        .routes(routes!(move_deal))
        .routes(routes!(attribution))
}

/// Turn a pipeline failure into a problem document.
///
/// One mapping, in [`crate::v1::crm`], rather than one per file: a second copy
/// is how the same `CrmError` ends up with two different status codes depending
/// on which handler happened to catch it.
use crate::v1::crm::map_crm;

/// One stage of a pipeline.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StageView {
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: PipelineStageId,
    /// Name.
    pub name: String,
    /// Left to right.
    pub position: i32,
    /// The operator's own estimate. Never used to forecast anything on its own.
    pub probability_pct: i16,
    /// Terminal, won.
    pub is_won: bool,
    /// Terminal, lost.
    pub is_lost: bool,
    /// The one stage automation may create a deal in.
    pub entry_stage: bool,
}

/// A pipeline with its stages.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PipelineView {
    /// Always `"pipeline"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: PipelineId,
    /// Name.
    pub name: String,
    /// The one a new deal lands in when none is named.
    pub is_default: bool,
    /// Whether a positive reply opens a deal without being asked.
    pub auto_create_deals: bool,
    /// Its columns, left to right.
    pub stages: Vec<StageView>,
}

/// A list of pipelines.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PipelineListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The pipelines.
    pub data: Vec<PipelineView>,
}

/// Every pipeline, with its stages.
#[utoipa::path(
    get,
    path = "/crm/pipelines",
    tag = "crm",
    responses((status = 200, description = "Pipelines", body = PipelineListResponse)),
)]
async fn list_pipelines(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<PipelineListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let rows = CrmService::new(state.ctx.clone())
        .pipelines(scoped.tenant.workspace_id, scoped.tenant.scope.actor())
        .await
        .map_err(map_crm)?;
    Ok(Json(PipelineListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|(pipeline, stages)| PipelineView {
                object: "pipeline",
                id: pipeline.id,
                name: pipeline.name,
                is_default: pipeline.is_default,
                auto_create_deals: pipeline.auto_create_deals,
                stages: stages
                    .into_iter()
                    .map(|stage| StageView {
                        id: stage.id,
                        name: stage.name,
                        position: stage.position,
                        probability_pct: stage.probability_pct,
                        is_won: stage.is_won,
                        is_lost: stage.is_lost,
                        entry_stage: stage.entry_stage,
                    })
                    .collect(),
            })
            .collect(),
    }))
}

/// The `deal` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DealView {
    /// Always `"deal"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: DealId,
    /// Its pipeline.
    #[schema(value_type = String, format = Uuid)]
    pub pipeline_id: PipelineId,
    /// Its column.
    #[schema(value_type = String, format = Uuid)]
    pub stage_id: PipelineStageId,
    /// The person.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// What it is called.
    pub title: String,
    /// Minor units.
    pub value_amount: i64,
    /// ISO 4217, lowercase.
    pub value_currency: String,
    /// `open`, `won`, `lost`.
    pub status: String,
    /// Who owns it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// The campaign that produced the reply.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub source_campaign_id: Option<CampaignId>,
    /// Which step.
    pub source_step_index: Option<i32>,
    /// Which variant.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub source_variant_id: Option<SequenceVariantId>,
    /// The conversation.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub source_thread_id: Option<ThreadId>,
    /// `automatic`, `human`, `automation`, `api`.
    pub created_by: String,
    /// When it closed.
    pub closed_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

impl DealView {
    fn new(row: &DealRow) -> Self {
        Self {
            object: "deal",
            id: row.id,
            pipeline_id: row.pipeline_id,
            stage_id: row.stage_id,
            lead_id: row.lead_id,
            title: row.title.clone(),
            value_amount: row.value_amount,
            value_currency: row.value_currency.clone(),
            status: row.status.clone(),
            owner_user_id: row.owner_user_id,
            source_campaign_id: row.source_campaign_id,
            source_step_index: row.source_step_index,
            source_variant_id: row.source_variant_id,
            source_thread_id: row.source_thread_id,
            created_by: row.created_by.clone(),
            closed_at: row.closed_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of deals.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DealListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, newest first.
    pub data: Vec<DealView>,
    /// Whether another page follows. A fact, read from one row more than was
    /// asked for, rather than inferred from a full page.
    pub has_more: bool,
    /// Pass as `cursor` to fetch the next page. `null` at the end.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub next_cursor: Option<DealId>,
}

/// Filters for `GET /crm/deals`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DealQuery {
    /// One pipeline.
    #[param(value_type = Option<String>, format = Uuid)]
    pub pipeline_id: Option<PipelineId>,
    /// One stage.
    #[param(value_type = Option<String>, format = Uuid)]
    pub stage_id: Option<PipelineStageId>,
    /// One owner.
    #[param(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// One lead.
    #[param(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// One campaign — the attribution question.
    #[param(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// `open`, `won` or `lost`.
    pub status: Option<String>,
    /// Title match.
    pub q: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
    /// The id of the last row of the previous page.
    #[param(value_type = Option<String>, format = Uuid)]
    pub cursor: Option<DealId>,
}

/// The deals.
#[utoipa::path(
    get,
    path = "/crm/deals",
    tag = "crm",
    params(DealQuery),
    responses((status = 200, description = "Deals", body = DealListResponse)),
)]
async fn list_deals(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<DealQuery>,
) -> Result<Json<DealListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let filter = DealFilter {
        pipeline_id: query.pipeline_id,
        stage_id: query.stage_id,
        owner_user_id: query.owner_user_id,
        lead_id: query.lead_id,
        campaign_id: query.campaign_id,
        status: query.status.clone(),
        value_min: None,
        value_max: None,
        created_after: None,
        created_before: None,
        query: query.q.clone(),
    };
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::new(ErrorCode::LimitOutOfRange));
    }
    // One more than asked for, so `has_more` is a fact rather than a guess.
    let rows = CrmService::new(state.ctx.clone())
        .list(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            &filter,
            query.cursor,
            limit.saturating_add(1).min(200),
        )
        .await
        .map_err(map_crm)?;
    let wanted = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > wanted;
    let data: Vec<DealView> = rows.iter().take(wanted).map(DealView::new).collect();
    let next_cursor = if has_more {
        data.last().map(|deal| deal.id)
    } else {
        None
    };
    Ok(Json(DealListResponse {
        object: "list",
        data,
        has_more,
        next_cursor,
    }))
}

/// `POST /crm/deals`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateDealRequest {
    /// Which pipeline.
    #[schema(value_type = String, format = Uuid)]
    pub pipeline_id: PipelineId,
    /// Which column.
    #[schema(value_type = String, format = Uuid)]
    pub stage_id: PipelineStageId,
    /// The person.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// What to call it.
    pub title: String,
    /// Minor units.
    #[serde(default)]
    pub value_amount: i64,
    /// ISO 4217, lowercase. Defaults to `usd`.
    pub value_currency: Option<String>,
    /// Who owns it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// The conversation it came from, when there is one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub source_thread_id: Option<ThreadId>,
    /// The campaign that produced it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub source_campaign_id: Option<CampaignId>,
}

impl tp_domain::error::Validate for CreateDealRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if !(1..=240).contains(&self.title.trim().chars().count()) {
            errors.push(tp_domain::error::FieldError::new(
                "/title",
                "length",
                "a deal title is between 1 and 240 characters",
            ));
        }
        if self.value_amount < 0 {
            errors.push(tp_domain::error::FieldError::new(
                "/value_amount",
                "min_value",
                "a deal value cannot be negative",
            ));
        }
        if self
            .value_currency
            .as_deref()
            .is_some_and(|code| code.len() != 3 || !code.bytes().all(|b| b.is_ascii_lowercase()))
        {
            errors.push(tp_domain::error::FieldError::new(
                "/value_currency",
                "format",
                "value_currency is a lowercase three-letter ISO 4217 code",
            ));
        }
        errors.into_result()
    }
}

/// Open a deal by hand.
///
/// `Idem: yes` (design-api.md §4.18) — accepted, never demanded, and the body
/// of this function says the same thing. The header said `req` while the code
/// said `optional` for long enough that the only test asserting either was
/// never run; whichever is right, they now agree.
///
/// The argument for tightening it is on the record: a retried create opens a
/// second deal for the same conversation, `deal_auto_uidx` only covers
/// `created_by = 'automatic'`, so nothing structural stops it, and a board with
/// two cards for one prospect is a board nobody trusts. What holds it at `yes`
/// is that §4.18 says `yes`, no shipped client posts here, and unlike
/// `/move` a duplicate is visible on the board and deletable — not a silent
/// second interval in an audit trail.
#[utoipa::path(
    post,
    path = "/crm/deals",
    tag = "crm",
    request_body = CreateDealRequest,
    responses(
        (status = 201, description = "Created", body = DealView),
        (status = 409, description = "This key is in flight, or was used on a different body"),
        (status = 422, description = "Missing or invalid fields"),
    ),
)]
async fn create_deal(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateDealRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    let new = NewDeal {
        id: DealId::new(),
        workspace_id: workspace,
        pipeline_id: body.pipeline_id,
        stage_id: body.stage_id,
        lead_id: body.lead_id,
        title: body.title.trim().to_owned(),
        value_amount: body.value_amount.max(0),
        value_currency: body
            .value_currency
            .unwrap_or_else(|| "usd".to_owned())
            .to_lowercase(),
        owner_user_id: body.owner_user_id,
        source_campaign_id: body.source_campaign_id,
        source_step_index: None,
        source_variant_id: None,
        source_thread_id: body.source_thread_id,
        first_reply: None,
        created_by: "human".to_owned(),
    };
    let ctx = state.ctx.clone();
    // `Idem: yes` (design-api.md §4.18): the key is accepted, never demanded.
    // On the claimed path `run_optional` uses `run_scoped`, because
    // `CrmService::create` opens its own transaction and holding a second
    // pooled connection across it stalls the pool.
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let service = CrmService::new(ctx);
            let id = service
                .create(workspace, actor, new)
                .await
                .map_err(map_crm)?;
            let row = service.get(workspace, actor, id).await.map_err(map_crm)?;
            serde_json::to_value(DealView::new(&row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

/// One deal.
#[utoipa::path(
    get,
    path = "/crm/deals/{id}",
    tag = "crm",
    params(("id" = String, Path, description = "The deal id")),
    responses(
        (status = 200, description = "The deal", body = DealView),
        (status = 404, description = "No such deal here"),
    ),
)]
async fn get_deal(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<DealId>,
) -> Result<Json<DealView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let row = CrmService::new(state.ctx.clone())
        .get(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_crm)?;
    Ok(Json(DealView::new(&row)))
}

/// Delete a deal.
#[utoipa::path(
    delete,
    path = "/crm/deals/{id}",
    tag = "crm",
    params(("id" = String, Path, description = "The deal id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such deal here"),
    ),
)]
async fn delete_deal(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DealId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    CrmService::new(state.ctx.clone())
        .delete(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_crm)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /crm/deals/{id}/move`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct MoveDealRequest {
    /// Where to.
    #[schema(value_type = String, format = Uuid)]
    pub stage_id: PipelineStageId,
    /// Why, for the history row.
    pub note: Option<String>,
}

impl tp_domain::error::Validate for MoveDealRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if self
            .note
            .as_deref()
            .is_some_and(|note| note.chars().count() > 2_000)
        {
            errors.push(tp_domain::error::FieldError::new(
                "/note",
                "length",
                "a move note is at most 2000 characters",
            ));
        }
        errors.into_result()
    }
}

/// Move a deal to another stage.
///
/// **A human action, and the request records it as one.** `MoveSource::Human`
/// is hard-coded here rather than taken from the body: the service refuses any
/// non-human source for any stage but the entry one, and a caller able to name
/// its own source could route a classifier's guess around that refusal. A
/// classification that suggests "meeting booked" surfaces in the inbox as a
/// suggestion; it becomes a stage change only when a person calls this.
///
/// `Idem: req` (design-api.md §4.18). The move writes a stage-history interval
/// and emits `deal_stage_changed` — plus `deal_won` or `deal_lost` on a
/// terminal column — so a retry that executed twice would put two intervals and
/// two webhook deliveries into a subscriber's CRM.
///
/// [`Idempotent`], not [`MaybeIdempotent`], and the difference is the whole
/// protection. Nothing below de-duplicates: [`CrmService::move_to_stage`] does
/// not compare the deal's current stage with the requested one, so a second
/// execution appends a second interval — a zero-length one, closing the first
/// at the same instant — and emits `deal_stage_changed` again. A client that
/// posted, timed out and retried therefore corrupted the stage-duration report
/// and delivered the same close twice to whatever subscribes to `deal_won`.
/// The `422` a keyless request earns names the header, so the caller learns
/// this before it discovers it on a flaky connection.
#[utoipa::path(
    post,
    path = "/crm/deals/{id}/move",
    tag = "crm",
    params(("id" = String, Path, description = "The deal id")),
    request_body = MoveDealRequest,
    responses(
        (status = 200, description = "Moved", body = DealView),
        (status = 404, description = "No such deal or stage here"),
        (status = 409, description = "This key is in flight, or was used on a different body"),
        (status = 422, description = "No Idempotency-Key, or that stage belongs to another \
                                      pipeline"),
    ),
)]
async fn move_deal(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DealId>,
    Idempotent { body, plan }: Idempotent<MoveDealRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let ctx = state.ctx.clone();
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    // `run_scoped`, not `run`: `move_to_stage` opens its own transaction, and
    // holding the claim's connection across it spends two pooled connections
    // per in-flight request.
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        move || async move {
            let row = CrmService::new(ctx)
                .move_to_stage(
                    workspace,
                    actor,
                    id,
                    body.stage_id,
                    MoveSource::Human,
                    body.note.as_deref(),
                )
                .await
                .map_err(map_crm)?;
            let view = serde_json::to_value(DealView::new(&row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, view))
        },
    )
    .await
}

/// What one campaign produced.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AttributionView {
    /// The campaign. `null` groups every deal with no campaign attribution.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// Deals it started. Counted from rows, never estimated.
    pub deals: i64,
    /// Of those, how many closed won.
    pub won: i64,
    /// The value of the won ones, in minor units, as the operator entered it.
    pub won_value: i64,
}

/// The attribution report.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AttributionResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Most deals first.
    pub data: Vec<AttributionView>,
    /// How many days the window covers, so the number is never read without
    /// its period.
    pub days: i64,
}

/// Query for `GET /crm/attribution`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct AttributionQuery {
    /// How many days back. Defaults to 90.
    pub days: Option<i64>,
}

/// Deals grouped by the campaign that produced the reply.
#[utoipa::path(
    get,
    path = "/crm/attribution",
    tag = "crm",
    params(AttributionQuery),
    responses((status = 200, description = "Attribution", body = AttributionResponse)),
)]
async fn attribution(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<AttributionQuery>,
) -> Result<Json<AttributionResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AnalyticsRead)?;
    let days = query.days.unwrap_or(90).clamp(1, 3650);
    let rows = CrmService::new(state.ctx.clone())
        .attribution(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            days,
        )
        .await
        .map_err(map_crm)?;
    Ok(Json(AttributionResponse {
        object: "list",
        days,
        data: rows
            .into_iter()
            .map(|row| AttributionView {
                campaign_id: row.campaign_id,
                deals: row.deals,
                won: row.won,
                won_value: row.won_value,
            })
            .collect(),
    }))
}

/// The owner-change shape a `PATCH` uses. Re-exported so the frontend types
/// generated from the OpenAPI document have a name for it.
pub type DealOwnerChange = OwnerChange;
