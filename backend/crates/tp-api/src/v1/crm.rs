//! `/crm/*` — the parts of the outbound pipeline that shape a board.
//!
//! [`super::threads::deals`] owns reading and writing individual deals. This
//! module owns the board itself: building a pipeline, reordering its columns,
//! retiring one, the per-stage rollups the board header shows, a deal's stage
//! history, and the bulk actions a multi-select performs.
//!
//! # What automation may do to a board
//!
//! Open a deal in the entry stage. Nothing else. A reply classifier that
//! decides a meeting was booked is a model asserting a fact about the world,
//! and a pipeline that reports meetings nobody booked is worse than no
//! pipeline. So `POST /crm/deals/{id}/move` records `human` as the source, and
//! [`tp_app::services::crm::CrmService::move_to_stage`] refuses any non-human
//! source for any stage but the entry one. Classification-driven transitions
//! reach a person as a suggestion; the person confirms them here.

mod agenda;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::crm::{
    CrmError, CrmService, NewPipeline, NewStage, PipelineChange, StageChange,
};
use tp_db::repo::deal::OwnerChange;
use tp_domain::auth::Permission;
use tp_domain::error::{FieldError, Validate, ValidationErrors};
use tp_domain::ids::{DealId, PipelineId, PipelineStageId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::{Idempotent, MaybeIdempotent, Plan};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_pipeline))
        .routes(routes!(update_pipeline, archive_pipeline))
        .routes(routes!(pipeline_board))
        .routes(routes!(update_deal))
        .routes(routes!(deal_history))
        .routes(routes!(bulk_deals))
        .merge(agenda::routes())
}

/// Turn a pipeline failure into a problem document.
///
/// Shared with [`super::threads::deals`] rather than duplicated, so a new
/// [`CrmError`] variant cannot pick up two different status codes depending on
/// which file happened to handle it.
pub(crate) fn map_crm(error: CrmError) -> ApiError {
    match error {
        CrmError::Db(db) => ApiError::from(db),
        CrmError::NotFound => ApiError::new(ErrorCode::NotFound),
        CrmError::NoEntryStage => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "a pipeline needs at least one stage, and its first stage is the entry stage",
        ),
        CrmError::AutomationMayNotAdvance => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "automation may open a deal in the entry stage and nothing else; moving a deal \
             forward is a human action",
        ),
        CrmError::StageMismatch => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "that stage belongs to a different pipeline",
        ),
        CrmError::PipelineNotEmpty => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "this pipeline still holds deals; pass ?move_deals_to= a pipeline to move them into, \
             because deleting them would erase the attribution that justified the spend",
        ),
    }
}

/// A three-letter lowercase ISO 4217 code, which is what the column check is.
fn currency_is_shaped(value: &str) -> bool {
    value.len() == 3 && value.bytes().all(|byte| byte.is_ascii_lowercase())
}

// ═════════════════════════════════════════════════════════════════════════════
// Building a pipeline
// ═════════════════════════════════════════════════════════════════════════════

/// One column of a pipeline being created.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateStageRequest {
    /// Column name, 1–80 characters, unique within the pipeline.
    pub name: String,
    /// The operator's own estimate, 0–100. Recorded, displayed, and never
    /// multiplied by a deal value to manufacture a forecast.
    #[serde(default)]
    pub probability_pct: i16,
    /// Terminal, won.
    #[serde(default)]
    pub is_won: bool,
    /// Terminal, lost.
    #[serde(default)]
    pub is_lost: bool,
}

/// `POST /crm/pipelines`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreatePipelineRequest {
    /// Name, unique per workspace, 1–120 characters.
    pub name: String,
    /// Whether a positive, high-confidence reply may open a deal here without
    /// being asked. Defaults to `true`.
    pub auto_create_deals: Option<bool>,
    /// Make it the workspace default. Ignored when a default already exists —
    /// `pipeline_default_uidx` allows exactly one, and silently demoting the
    /// current default would move where automation puts deals.
    #[serde(default)]
    pub is_default: bool,
    /// What a fresh deal starts at, in minor units. Defaults to `0`.
    #[serde(default)]
    pub default_value_amount: i64,
    /// ISO 4217, lowercase. Defaults to `usd`.
    pub default_currency: Option<String>,
    /// The columns, left to right. **The first one is the entry stage** — the
    /// only column automation may create a deal in — so it may not be terminal.
    pub stages: Vec<CreateStageRequest>,
}

impl Validate for CreatePipelineRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = ValidationErrors::default();
        if !(1..=120).contains(&self.name.trim().chars().count()) {
            errors.push(FieldError::new(
                "/name",
                "length",
                "a pipeline name is between 1 and 120 characters",
            ));
        }
        if self.default_value_amount < 0 {
            errors.push(FieldError::new(
                "/default_value_amount",
                "min_value",
                "a starting value cannot be negative",
            ));
        }
        if self
            .default_currency
            .as_deref()
            .is_some_and(|code| !currency_is_shaped(code))
        {
            errors.push(FieldError::new(
                "/default_currency",
                "format",
                "default_currency is a lowercase three-letter ISO 4217 code",
            ));
        }
        if self.stages.is_empty() {
            errors.push(FieldError::new(
                "/stages",
                "min_items",
                "a pipeline needs at least one stage",
            ));
        }
        if self.stages.len() > 40 {
            errors.push(FieldError::new(
                "/stages",
                "max_items",
                "a board with more than 40 columns is a spreadsheet",
            ));
        }
        for (index, stage) in self.stages.iter().enumerate() {
            if !(1..=80).contains(&stage.name.trim().chars().count()) {
                errors.push(FieldError::new(
                    format!("/stages/{index}/name"),
                    "length",
                    "a stage name is between 1 and 80 characters",
                ));
            }
            if !(0..=100).contains(&stage.probability_pct) {
                errors.push(FieldError::new(
                    format!("/stages/{index}/probability_pct"),
                    "range",
                    "probability_pct is between 0 and 100",
                ));
            }
            if stage.is_won && stage.is_lost {
                errors.push(FieldError::new(
                    format!("/stages/{index}"),
                    "conflict",
                    "a stage cannot be both won and lost",
                ));
            }
            if index == 0 && (stage.is_won || stage.is_lost) {
                errors.push(FieldError::new(
                    "/stages/0",
                    "conflict",
                    "the first stage is the entry stage, the one column automation may open a \
                     deal in; making it terminal would let a reply classifier close deals",
                ));
            }
        }
        errors.into_result()
    }
}

/// Build a pipeline.
///
/// `Idem: yes` (design-api.md §4.18) — accepted, never demanded, which is what
/// the body of this function has always done; the header used to say `req` and
/// disagree with it. A retried create without a key trips `pipeline_name_uidx`
/// and hands back a `409` for a request that had already succeeded, which is
/// unhelpful but not destructive — the unique index is the structural guard the
/// header would only duplicate.
#[utoipa::path(
    post,
    path = "/crm/pipelines",
    tag = "crm",
    request_body = CreatePipelineRequest,
    responses(
        (status = 201, description = "Created", body = PipelineDetailView),
        (status = 409, description = "That name is taken, or this key is in flight"),
        (status = 422, description = "Invalid shape"),
    ),
)]
async fn create_pipeline(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreatePipelineRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let new = NewPipeline {
        name: body.name.trim().to_owned(),
        auto_create_deals: body.auto_create_deals.unwrap_or(true),
        is_default: body.is_default,
        default_value_amount: body.default_value_amount,
        default_currency: body
            .default_currency
            .unwrap_or_else(|| "usd".to_owned())
            .to_lowercase(),
        stages: body
            .stages
            .iter()
            .map(|stage| NewStage {
                name: stage.name.trim().to_owned(),
                probability_pct: stage.probability_pct,
                is_won: stage.is_won,
                is_lost: stage.is_lost,
            })
            .collect(),
    };

    let ctx = state.ctx.clone();
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    // `Idem: yes` (design-api.md §4.18): the key is accepted, never demanded.
    // `run_optional` runs under the claim when one was offered and plainly when
    // it was not; on the claimed path it uses `run_scoped`, because the service
    // opens its own transaction and holding a second pooled connection across
    // it stalls the pool under load.
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let service = CrmService::new(ctx);
            let id = service
                .create_pipeline(workspace, actor, &new)
                .await
                .map_err(map_crm)?;
            let (pipeline, stages) = service
                .pipeline(workspace, actor, id)
                .await
                .map_err(map_crm)?;
            let view = PipelineDetailView::new(&pipeline, &stages);
            serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

/// One stage, as the board renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PipelineStageView {
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: PipelineStageId,
    /// Name.
    pub name: String,
    /// Left to right, from zero.
    pub position: i32,
    /// The operator's estimate.
    pub probability_pct: i16,
    /// Terminal, won.
    pub is_won: bool,
    /// Terminal, lost.
    pub is_lost: bool,
    /// The one column automation may open a deal in.
    pub entry_stage: bool,
}

/// A pipeline and its columns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PipelineDetailView {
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
    /// What a fresh deal starts at, minor units.
    pub default_value_amount: i64,
    /// ISO 4217, lowercase.
    pub default_currency: String,
    /// Columns, left to right.
    pub stages: Vec<PipelineStageView>,
}

impl PipelineDetailView {
    fn new(
        pipeline: &tp_db::repo::deal::PipelineRow,
        stages: &[tp_db::repo::deal::PipelineStageRow],
    ) -> Self {
        Self {
            object: "pipeline",
            id: pipeline.id,
            name: pipeline.name.clone(),
            is_default: pipeline.is_default,
            auto_create_deals: pipeline.auto_create_deals,
            default_value_amount: pipeline.default_value_amount,
            default_currency: pipeline.default_currency.clone(),
            stages: stages
                .iter()
                .map(|stage| PipelineStageView {
                    id: stage.id,
                    name: stage.name.clone(),
                    position: stage.position,
                    probability_pct: stage.probability_pct,
                    is_won: stage.is_won,
                    is_lost: stage.is_lost,
                    entry_stage: stage.entry_stage,
                })
                .collect(),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Editing and retiring a pipeline
// ═════════════════════════════════════════════════════════════════════════════

/// One stage edit. Absent fields are unchanged.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct UpdateStageRequest {
    /// Which column.
    #[schema(value_type = String, format = Uuid)]
    pub id: PipelineStageId,
    /// New name.
    pub name: Option<String>,
    /// New position, left to right from zero. Send every stage's position when
    /// reordering; a partial reorder is refused rather than half-applied.
    pub position: Option<i32>,
    /// New estimate, 0–100.
    pub probability_pct: Option<i16>,
}

/// `PATCH /crm/pipelines/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct UpdatePipelineRequest {
    /// New name.
    pub name: Option<String>,
    /// Turn auto-creation on or off.
    pub auto_create_deals: Option<bool>,
    /// New starting value, minor units.
    pub default_value_amount: Option<i64>,
    /// New currency, lowercase ISO 4217.
    pub default_currency: Option<String>,
    /// Stage renames, reorders and probability edits. `is_won`, `is_lost` and
    /// `entry_stage` are deliberately not editable: flipping them under deals
    /// that already sit in the column rewrites what those deals mean.
    #[serde(default)]
    pub stages: Vec<UpdateStageRequest>,
}

impl Validate for UpdatePipelineRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = ValidationErrors::default();
        if self
            .name
            .as_deref()
            .is_some_and(|name| !(1..=120).contains(&name.trim().chars().count()))
        {
            errors.push(FieldError::new(
                "/name",
                "length",
                "a pipeline name is between 1 and 120 characters",
            ));
        }
        if self.default_value_amount.is_some_and(|value| value < 0) {
            errors.push(FieldError::new(
                "/default_value_amount",
                "min_value",
                "a starting value cannot be negative",
            ));
        }
        if self
            .default_currency
            .as_deref()
            .is_some_and(|code| !currency_is_shaped(code))
        {
            errors.push(FieldError::new(
                "/default_currency",
                "format",
                "default_currency is a lowercase three-letter ISO 4217 code",
            ));
        }
        for (index, stage) in self.stages.iter().enumerate() {
            if stage
                .name
                .as_deref()
                .is_some_and(|name| !(1..=80).contains(&name.trim().chars().count()))
            {
                errors.push(FieldError::new(
                    format!("/stages/{index}/name"),
                    "length",
                    "a stage name is between 1 and 80 characters",
                ));
            }
            if stage
                .position
                .is_some_and(|value| !(0..1_000).contains(&value))
            {
                errors.push(FieldError::new(
                    format!("/stages/{index}/position"),
                    "range",
                    "a stage position is between 0 and 999",
                ));
            }
            if stage
                .probability_pct
                .is_some_and(|value| !(0..=100).contains(&value))
            {
                errors.push(FieldError::new(
                    format!("/stages/{index}/probability_pct"),
                    "range",
                    "probability_pct is between 0 and 100",
                ));
            }
        }
        errors.into_result()
    }
}

/// Rename a pipeline, retune its defaults, reorder its columns.
#[utoipa::path(
    patch,
    path = "/crm/pipelines/{id}",
    tag = "crm",
    params(("id" = String, Path, description = "The pipeline id")),
    request_body = UpdatePipelineRequest,
    responses(
        (status = 200, description = "Updated", body = PipelineDetailView),
        (status = 404, description = "No such pipeline here"),
        (status = 422, description = "Invalid shape, or a stage from another pipeline"),
    ),
)]
async fn update_pipeline(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<PipelineId>,
    ReqJson(body): ReqJson<UpdatePipelineRequest>,
) -> Result<Json<PipelineDetailView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let change = PipelineChange {
        name: body.name.map(|name| name.trim().to_owned()),
        auto_create_deals: body.auto_create_deals,
        default_value_amount: body.default_value_amount,
        default_currency: body.default_currency.map(|code| code.to_lowercase()),
        stages: body
            .stages
            .into_iter()
            .map(|stage| StageChange {
                id: stage.id,
                name: stage.name.map(|name| name.trim().to_owned()),
                position: stage.position,
                probability_pct: stage.probability_pct,
            })
            .collect(),
    };
    let service = CrmService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    service
        .update_pipeline(workspace, actor, id, &change)
        .await
        .map_err(map_crm)?;
    let (pipeline, stages) = service
        .pipeline(workspace, actor, id)
        .await
        .map_err(map_crm)?;
    Ok(Json(PipelineDetailView::new(&pipeline, &stages)))
}

/// `DELETE /crm/pipelines/{id}` query.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ArchivePipelineQuery {
    /// Where to move the deals this pipeline still holds. Required when it
    /// holds any: deleting them would erase the attribution chain that is the
    /// reason the pipeline exists.
    #[param(value_type = Option<String>, format = Uuid)]
    pub move_deals_to: Option<PipelineId>,
}

/// Retire a pipeline.
///
/// The pipeline is archived rather than row-deleted, so the deals that passed
/// through it keep a resolvable `pipeline_id`. An archived pipeline no longer
/// appears in `GET /crm/pipelines` and is never the workspace default.
#[utoipa::path(
    delete,
    path = "/crm/pipelines/{id}",
    tag = "crm",
    params(("id" = String, Path, description = "The pipeline id"), ArchivePipelineQuery),
    responses(
        (status = 204, description = "Archived"),
        (status = 404, description = "No such pipeline here"),
        (status = 409, description = "It still holds deals and no destination was named"),
    ),
)]
async fn archive_pipeline(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<PipelineId>,
    Query(query): Query<ArchivePipelineQuery>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    CrmService::new(state.ctx.clone())
        .archive_pipeline(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            query.move_deals_to,
        )
        .await
        .map_err(map_crm)?;
    Ok(StatusCode::NO_CONTENT)
}

// ═════════════════════════════════════════════════════════════════════════════
// The board
// ═════════════════════════════════════════════════════════════════════════════

/// One column of the board header.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BoardColumnView {
    /// The stage.
    #[schema(value_type = String, format = Uuid)]
    pub stage_id: PipelineStageId,
    /// Its name, so the board renders without a second request.
    pub name: String,
    /// Left to right.
    pub position: i32,
    /// The operator's estimate, echoed for display only.
    pub probability_pct: i16,
    /// Terminal, won.
    pub is_won: bool,
    /// Terminal, lost.
    pub is_lost: bool,
    /// The one column automation may open a deal in.
    pub entry_stage: bool,
    /// Open deals sitting in it. Counted from rows.
    pub deal_count: i64,
    /// The sum of their `value_amount`, in minor units, exactly as operators
    /// typed it. Not weighted by `probability_pct`.
    pub value_total: i64,
}

/// The board header.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BoardView {
    /// Always `"pipeline_board"`.
    pub object: &'static str,
    /// The pipeline.
    #[schema(value_type = String, format = Uuid)]
    pub pipeline_id: PipelineId,
    /// The currency every total below is denominated in — the pipeline's
    /// default. Deals carrying a different currency are counted but their value
    /// is excluded from `value_total`, because summing across currencies at an
    /// invented rate is the kind of number this product does not print.
    pub currency: String,
    /// Every column, including the empty ones, left to right.
    pub columns: Vec<BoardColumnView>,
    /// Open deals across the whole board.
    pub open_deals: i64,
    /// The sum of the columns' `value_total`. Stated, never forecast.
    pub open_value_total: i64,
}

/// The per-stage rollups the board view needs.
///
/// One request renders a board: the columns in order, how many open deals sit
/// in each, and what they add up to. There is deliberately no weighted-pipeline
/// figure — multiplying an operator's guess at a stage probability by their
/// guess at a deal value produces something that looks measured and is not.
#[utoipa::path(
    get,
    path = "/crm/pipelines/{id}/board",
    tag = "crm",
    params(("id" = String, Path, description = "The pipeline id")),
    responses(
        (status = 200, description = "The board", body = BoardView),
        (status = 404, description = "No such pipeline here"),
    ),
)]
async fn pipeline_board(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<PipelineId>,
) -> Result<Json<BoardView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let service = CrmService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    let (pipeline, stages) = service
        .pipeline(workspace, actor, id)
        .await
        .map_err(map_crm)?;
    let summaries = service.board(workspace, actor, id).await.map_err(map_crm)?;

    // Zero-filled from the stages rather than from the rollup, so an empty
    // column renders as an empty column instead of disappearing off the board.
    let columns: Vec<BoardColumnView> = stages
        .iter()
        .map(|stage| {
            let found = summaries.iter().find(|row| row.stage_id == stage.id);
            BoardColumnView {
                stage_id: stage.id,
                name: stage.name.clone(),
                position: stage.position,
                probability_pct: stage.probability_pct,
                is_won: stage.is_won,
                is_lost: stage.is_lost,
                entry_stage: stage.entry_stage,
                deal_count: found.map_or(0, |row| row.deal_count),
                value_total: found.map_or(0, |row| row.value_total),
            }
        })
        .collect();
    let open_deals = columns.iter().map(|column| column.deal_count).sum();
    let open_value_total = columns.iter().fold(0_i64, |total, column| {
        total.saturating_add(column.value_total)
    });

    Ok(Json(BoardView {
        object: "pipeline_board",
        pipeline_id: id,
        currency: pipeline.default_currency.clone(),
        columns,
        open_deals,
        open_value_total,
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Editing a deal
// ═════════════════════════════════════════════════════════════════════════════

/// `PATCH /crm/deals/{id}`.
///
/// `stage_id` is deliberately absent: a stage change is `POST
/// /crm/deals/{id}/move`, because it writes a history row and emits
/// `deal_stage_changed`, and a field on a `PATCH` would make that machinery
/// look optional.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct UpdateDealRequest {
    /// New title.
    pub title: Option<String>,
    /// New value, minor units.
    pub value_amount: Option<i64>,
    /// Hand it to this person.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// Explicitly unassign. Sent instead of `owner_user_id`, not alongside it:
    /// "leave it alone", "hand it to this person" and "nobody owns this" are
    /// three different requests, and a null would confuse the last two.
    #[serde(default)]
    pub clear_owner: bool,
    /// Why it was lost, recorded when a human closes it that way.
    pub lost_reason: Option<String>,
}

impl Validate for UpdateDealRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = ValidationErrors::default();
        if self
            .title
            .as_deref()
            .is_some_and(|title| !(1..=240).contains(&title.trim().chars().count()))
        {
            errors.push(FieldError::new(
                "/title",
                "length",
                "a deal title is between 1 and 240 characters",
            ));
        }
        if self.value_amount.is_some_and(|value| value < 0) {
            errors.push(FieldError::new(
                "/value_amount",
                "min_value",
                "a deal value cannot be negative",
            ));
        }
        if self.clear_owner && self.owner_user_id.is_some() {
            errors.push(FieldError::new(
                "/clear_owner",
                "conflict",
                "send owner_user_id or clear_owner, not both",
            ));
        }
        if self
            .lost_reason
            .as_deref()
            .is_some_and(|reason| reason.chars().count() > 500)
        {
            errors.push(FieldError::new(
                "/lost_reason",
                "length",
                "a lost reason is at most 500 characters",
            ));
        }
        errors.into_result()
    }
}

/// Edit the fields a human edits on the board.
#[utoipa::path(
    patch,
    path = "/crm/deals/{id}",
    tag = "crm",
    params(("id" = String, Path, description = "The deal id")),
    request_body = UpdateDealRequest,
    responses(
        (status = 200, description = "Updated", body = DealDetailView),
        (status = 404, description = "No such deal here"),
        (status = 422, description = "Invalid shape"),
    ),
)]
async fn update_deal(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<DealId>,
    ReqJson(body): ReqJson<UpdateDealRequest>,
) -> Result<Json<DealDetailView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let owner = if body.clear_owner {
        OwnerChange::Cleared
    } else {
        body.owner_user_id
            .map_or(OwnerChange::Unchanged, OwnerChange::To)
    };
    let service = CrmService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    service
        .update(
            workspace,
            actor,
            id,
            body.title.as_deref().map(str::trim),
            body.value_amount,
            owner,
            body.lost_reason.as_deref(),
        )
        .await
        .map_err(map_crm)?;
    let row = service.get(workspace, actor, id).await.map_err(map_crm)?;
    Ok(Json(DealDetailView::new(&row)))
}

/// A deal, with everything the board needs to render one card.
///
/// The `attribution` block is the point: campaign, step, variant and the exact
/// reply. It is what a general-purpose CRM cannot reconstruct after the fact,
/// and it is the same block every `deal.*` webhook carries, so a handoff to a
/// real CRM maps one to one without a translation layer.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct DealDetailView {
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
    pub lead_id: Option<tp_domain::ids::LeadId>,
    /// What it is called.
    pub title: String,
    /// Minor units, exactly as an operator typed it.
    pub value_amount: i64,
    /// ISO 4217, lowercase.
    pub value_currency: String,
    /// `open`, `won` or `lost`. Follows the stage's terminality rather than
    /// being set separately, so a deal parked in `Won` with `status: "open"` is
    /// unrepresentable.
    pub status: String,
    /// Who owns it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
    /// When it is expected to close, when somebody said so.
    pub expected_close_on: Option<chrono::NaiveDate>,
    /// When it closed.
    pub closed_at: Option<DateTime<Utc>>,
    /// Why it was lost.
    pub lost_reason: Option<String>,
    /// `automatic`, `human`, `automation` or `api`.
    pub created_by: String,
    /// What produced it.
    pub attribution: AttributionBlock,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The chain from spend to revenue, carried on every deal and every event.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AttributionBlock {
    /// The campaign that produced the reply.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<tp_domain::ids::CampaignId>,
    /// Which step of the sequence.
    pub step_index: Option<i32>,
    /// Which variant.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub variant_id: Option<tp_domain::ids::SequenceVariantId>,
    /// The conversation.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub thread_id: Option<tp_domain::ids::ThreadId>,
    /// The exact reply that started it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub first_reply_message_id: Option<tp_domain::ids::MessageId>,
}

impl DealDetailView {
    fn new(row: &tp_db::repo::deal::DealRow) -> Self {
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
            expected_close_on: row.expected_close_on,
            closed_at: row.closed_at,
            lost_reason: row.lost_reason.clone(),
            created_by: row.created_by.clone(),
            attribution: AttributionBlock {
                campaign_id: row.source_campaign_id,
                step_index: row.source_step_index,
                variant_id: row.source_variant_id,
                thread_id: row.source_thread_id,
                first_reply_message_id: row.first_reply_message_id,
            },
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Stage history
// ═════════════════════════════════════════════════════════════════════════════

/// One interval a deal spent in one column.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StageHistoryView {
    /// The stage.
    #[schema(value_type = String, format = Uuid)]
    pub stage_id: PipelineStageId,
    /// Where it came from.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub from_stage_id: Option<PipelineStageId>,
    /// When it arrived.
    pub entered_at: DateTime<Utc>,
    /// When it left. `null` while it is still there.
    pub left_at: Option<DateTime<Utc>>,
    /// `human`, `api`, `automation` or `classification`. The last two can only
    /// ever appear on the entry stage, which is what makes "who decided this
    /// was won" answerable rather than a matter of trust.
    pub source: String,
}

/// A deal's stage history.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct StageHistoryResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// Oldest first.
    pub data: Vec<StageHistoryView>,
}

/// Where a deal has been, and who moved it.
#[utoipa::path(
    get,
    path = "/crm/deals/{id}/history",
    tag = "crm",
    params(("id" = String, Path, description = "The deal id")),
    responses(
        (status = 200, description = "The history", body = StageHistoryResponse),
        (status = 404, description = "No such deal here"),
    ),
)]
async fn deal_history(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<DealId>,
) -> Result<Json<StageHistoryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let service = CrmService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    // Read the deal first: a history request for a deal in another workspace
    // must be a `404`, not an empty list that leaks whether the id exists.
    service.get(workspace, actor, id).await.map_err(map_crm)?;
    let rows = service
        .history(workspace, actor, id)
        .await
        .map_err(map_crm)?;
    Ok(Json(StageHistoryResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| StageHistoryView {
                stage_id: row.stage_id,
                from_stage_id: row.from_stage_id,
                entered_at: row.entered_at,
                left_at: row.left_at,
                source: row.source,
            })
            .collect(),
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Bulk
// ═════════════════════════════════════════════════════════════════════════════

/// What a bulk request may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkAction {
    /// Move every named deal to `params.stage_id`.
    Move,
    /// Hand every named deal to `params.owner_user_id`, or to nobody when it is
    /// absent.
    SetOwner,
    /// Delete every named deal.
    Delete,
}

/// The arguments a bulk action takes.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkParams {
    /// For `move`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub stage_id: Option<PipelineStageId>,
    /// For `set_owner`. Absent means unassign.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub owner_user_id: Option<UserId>,
}

/// `POST /crm/deals/bulk`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkDealsRequest {
    /// The deals, 1–500 of them.
    #[schema(value_type = Vec<String>)]
    pub ids: Vec<DealId>,
    /// What to do.
    pub action: BulkAction,
    /// Its arguments.
    #[serde(default)]
    pub params: BulkParams,
}

impl Validate for BulkDealsRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = ValidationErrors::default();
        if self.ids.is_empty() {
            errors.push(FieldError::new(
                "/ids",
                "min_items",
                "name at least one deal",
            ));
        }
        if self.ids.len() > 500 {
            errors.push(FieldError::new(
                "/ids",
                "max_items",
                "a bulk action covers at most 500 deals; page the rest",
            ));
        }
        if self.action == BulkAction::Move && self.params.stage_id.is_none() {
            errors.push(FieldError::new(
                "/params/stage_id",
                "required",
                "a move names the stage to move to",
            ));
        }
        errors.into_result()
    }
}

/// What a bulk action did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkResultView {
    /// Always `"bulk_result"`.
    pub object: &'static str,
    /// How many were asked for.
    pub requested: i64,
    /// How many rows actually changed. Lower than `requested` when some ids
    /// belong to another workspace or no longer exist — reported rather than
    /// rounded up, so a partial result is visible instead of implied.
    pub affected: i64,
}

/// Move, reassign or delete many deals at once.
///
/// `Idem: req` (design-api.md §4.18). A retried bulk delete that ran twice
/// would report zero the second time and leave the caller unable to tell a
/// no-op from a failure, and a retried bulk `move` appends a second
/// stage-history interval to every deal in the list at once — the single-move
/// damage multiplied by five hundred.
///
/// [`Idempotent`], not [`MaybeIdempotent`]: `web/src/components/crm/api.ts`
/// posts here through `apiAction`, which mints a key on every call, so
/// demanding one costs the shipped client nothing.
///
/// A bulk `move` is a human action for the same reason a single move is: the
/// source recorded on every history row is `human`, and nothing here accepts a
/// classification as the mover.
#[utoipa::path(
    post,
    path = "/crm/deals/bulk",
    tag = "crm",
    request_body = BulkDealsRequest,
    responses(
        (status = 200, description = "Done", body = BulkResultView),
        (status = 404, description = "No such stage here"),
        (status = 409, description = "This key is in flight, or was used on a different body"),
        (status = 422, description = "No Idempotency-Key, or an invalid shape"),
    ),
)]
async fn bulk_deals(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<BulkDealsRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let ctx = state.ctx.clone();
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    let requested = i64::try_from(body.ids.len()).unwrap_or(i64::MAX);

    // `run_scoped`, not `run`: each service call opens its own transaction.
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace,
        move || async move {
            let service = CrmService::new(ctx);
            let affected = match body.action {
                BulkAction::Move => {
                    // `Validate` already refused a missing stage; this is the
                    // arm's own honest failure path rather than an `unwrap` on
                    // a check made somewhere else.
                    let Some(stage_id) = body.params.stage_id else {
                        return Err(ApiError::with_detail(
                            ErrorCode::ValidationFailed,
                            "a move names the stage to move to",
                        ));
                    };
                    service
                        .move_bulk(workspace, actor, &body.ids, stage_id)
                        .await
                        .map_err(map_crm)?
                }
                BulkAction::SetOwner => service
                    .set_owner_bulk(workspace, actor, &body.ids, body.params.owner_user_id)
                    .await
                    .map_err(map_crm)?,
                BulkAction::Delete => service
                    .delete_bulk(workspace, actor, &body.ids)
                    .await
                    .map_err(map_crm)?,
            };
            let view = BulkResultView {
                object: "bulk_result",
                requested,
                affected: i64::try_from(affected).unwrap_or(i64::MAX),
            };
            let body =
                serde_json::to_value(view).map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, body))
        },
    )
    .await
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn stage(name: &str, won: bool, lost: bool) -> CreateStageRequest {
        CreateStageRequest {
            name: name.to_owned(),
            probability_pct: 10,
            is_won: won,
            is_lost: lost,
        }
    }

    fn pipeline(stages: Vec<CreateStageRequest>) -> CreatePipelineRequest {
        CreatePipelineRequest {
            name: "Outbound".to_owned(),
            auto_create_deals: None,
            is_default: false,
            default_value_amount: 0,
            default_currency: None,
            stages,
        }
    }

    #[test]
    fn a_pipeline_needs_at_least_one_column() {
        let error = pipeline(Vec::new()).validate().expect_err("no stages");
        assert!(error.to_string().contains("at least one stage"));
    }

    #[test]
    fn the_entry_stage_may_not_be_terminal() {
        // The whole guardrail in one assertion: the first column is the one
        // automation may open a deal in, so a terminal first column would let a
        // reply classifier close deals it has no way of knowing about.
        let error = pipeline(vec![stage("Won", true, false)])
            .validate()
            .expect_err("a terminal entry stage is refused");
        assert!(error.to_string().contains("entry stage"));
    }

    #[test]
    fn a_stage_cannot_be_won_and_lost_at_once() {
        let error = pipeline(vec![
            stage("Replied", false, false),
            stage("Both", true, true),
        ])
        .validate()
        .expect_err("won and lost together is refused");
        assert!(error.to_string().contains("both won and lost"));
    }

    #[test]
    fn a_well_formed_pipeline_validates() {
        pipeline(vec![
            stage("Replied", false, false),
            stage("Meeting booked", false, false),
            stage("Won", true, false),
            stage("Lost", false, true),
        ])
        .validate()
        .expect("a normal outbound board is valid");
    }

    #[test]
    fn a_currency_must_be_three_lowercase_letters() {
        assert!(currency_is_shaped("usd"));
        assert!(currency_is_shaped("eur"));
        assert!(!currency_is_shaped("USD"));
        assert!(!currency_is_shaped("us"));
        assert!(!currency_is_shaped("dollars"));
    }

    #[test]
    fn a_bulk_move_without_a_stage_is_refused() {
        let request = BulkDealsRequest {
            ids: vec![DealId::new()],
            action: BulkAction::Move,
            params: BulkParams::default(),
        };
        let error = request.validate().expect_err("a move needs a stage");
        assert!(error.to_string().contains("stage to move to"));
    }

    #[test]
    fn a_bulk_action_needs_at_least_one_id() {
        let request = BulkDealsRequest {
            ids: Vec::new(),
            action: BulkAction::Delete,
            params: BulkParams::default(),
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn set_owner_with_no_user_is_a_valid_unassign() {
        // Three-state ownership at the API edge: absent means "nobody owns
        // this", which is a real request rather than a malformed one.
        let request = BulkDealsRequest {
            ids: vec![DealId::new()],
            action: BulkAction::SetOwner,
            params: BulkParams::default(),
        };
        request.validate().expect("unassigning is a valid request");
    }

    #[test]
    fn every_crm_error_maps_to_a_status_a_client_can_act_on() {
        assert_eq!(map_crm(CrmError::NotFound).code(), ErrorCode::NotFound);
        assert_eq!(
            map_crm(CrmError::StageMismatch).code(),
            ErrorCode::ValidationFailed
        );
        assert_eq!(
            map_crm(CrmError::AutomationMayNotAdvance).code(),
            ErrorCode::InvalidStateTransition
        );
        assert_eq!(
            map_crm(CrmError::PipelineNotEmpty).code(),
            ErrorCode::InvalidStateTransition
        );
    }
}
