//! `leads` endpoints — the grid, the writes, the import lifecycle, and the
//! endpoint that answers **"why is this lead not here?"**.
//!
//! # The two surfaces that make this different
//!
//! - `GET /leads/explain?email=…` returns every import row that ever carried an
//!   address, the reason each was dropped, whether that reason is recoverable,
//!   and the suppression entry if one applies. An address that was never
//!   imported still gets an answer; a dropped one gets the name of the bucket
//!   it fell into and the row number to click into.
//! - `POST /leads/import` stages and reconciles but **writes nothing**. The
//!   balance sheet is returned, the operator confirms it, and only then does
//!   `POST /leads/imports/{id}/confirm` write leads. A shortfall is visible
//!   before the write rather than discovered after it.
//!
//! # Pagination
//!
//! Keyset everywhere. `GET /leads` returns an opaque `next_cursor` minted for
//! the sort it was served under; replaying it against a different sort is
//! `400 cursor_mismatch` rather than a silently wrong page. `OFFSET` appears
//! nowhere in this file or below it.
//!
//! # The upload shape
//!
//! `csv` arrives as a string in the JSON body. `multipart/form-data` is the
//! shape design-api.md §4.11.5 documents for the browser upload; wiring a
//! multipart reader to this same service call is a thin adapter and belongs
//! with the HTTP edge, which owns body limits and streaming.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::lead::{
    Explanation, LeadError, LeadService, MAX_PAGE_SIZE, query_from_parts,
};
use tp_db::repo::import_batch::{ImportBatchRow, NewBatch, Phase};
use tp_db::repo::lead::{
    LeadCursor, LeadInput, LeadRow, WriteMode, host_of_website, normalize_email, registrable_domain,
};
use tp_db::repo::segment;
use tp_domain::auth::Permission;
use tp_domain::ids::{ImportBatchId, LeadId, LeadListId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::{Idempotent, IdempotentAction};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_leads, create_lead))
        .routes(routes!(search_leads))
        .routes(routes!(explain_lead))
        .routes(routes!(restore_leads))
        .routes(routes!(get_lead, patch_lead, delete_lead))
        .routes(routes!(preview_import))
        .routes(routes!(start_import))
        .routes(routes!(get_import))
        .routes(routes!(get_reconciliation))
        .routes(routes!(set_bucket))
        .routes(routes!(confirm_import))
        .routes(routes!(revert_import))
        .routes(routes!(import_rows))
        .routes(routes!(download_rejects))
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// The `lead` object (design-api.md §4.11.1).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LeadView {
    /// Always `"lead"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: LeadId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The address, as supplied.
    pub email: Option<String>,
    /// The current verification verdict.
    pub email_status: String,
    /// What asserted it — `bounce` outranks any provider.
    pub email_status_source: String,
    /// The `risky:*` refinement.
    pub email_status_sub: Option<String>,
    /// When it was last checked.
    pub email_checked_at: Option<DateTime<Utc>>,
    /// Given name.
    pub first_name: Option<String>,
    /// Family name.
    pub last_name: Option<String>,
    /// Job title.
    pub title: Option<String>,
    /// Company.
    pub company_name: Option<String>,
    /// Registrable company domain — what company-level suppression matches on.
    pub company_domain: Option<String>,
    /// Website.
    pub website: Option<String>,
    /// Where they are.
    pub location: LocationView,
    /// IANA zone.
    pub timezone: Option<String>,
    /// How the zone was resolved, so per-lead timezone sending is never a
    /// black box.
    pub timezone_source: String,
    /// Lists this lead is on.
    #[schema(value_type = Vec<String>)]
    pub list_ids: Vec<uuid::Uuid>,
    /// Custom fields.
    #[schema(value_type = Object)]
    pub custom_fields: serde_json::Value,
    /// Engagement rollup.
    pub engagement: EngagementView,
    /// Whether a suppression applies.
    pub suppressed: bool,
    /// Set when the lead is in the recycle bin.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Why it was recycled — never absent when `deleted_at` is set.
    pub delete_reason_code: Option<String>,
    /// Until when it can be restored.
    pub recoverable_until: Option<DateTime<Utc>>,
    /// Optimistic-concurrency version.
    pub row_version: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Where a lead is.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LocationView {
    /// City.
    pub city: Option<String>,
    /// State or region.
    pub state: Option<String>,
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
}

/// What has happened to this lead.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EngagementView {
    /// Sends.
    pub sent: i32,
    /// Opens.
    pub opened: i32,
    /// Clicks.
    pub clicked: i32,
    /// Replies.
    pub replied: i32,
    /// Bounces.
    pub bounced: i32,
    /// Last touch.
    pub last_contacted_at: Option<DateTime<Utc>>,
}

impl LeadView {
    fn new(row: &LeadRow) -> Self {
        Self {
            object: "lead",
            id: row.id,
            workspace_id: row.workspace_id,
            email: row.email.clone(),
            email_status: row.email_status.clone(),
            email_status_source: row.email_status_source.clone(),
            email_status_sub: row.email_status_sub.clone(),
            email_checked_at: row.email_checked_at,
            first_name: row.first_name.clone(),
            last_name: row.last_name.clone(),
            title: row.title.clone(),
            company_name: row.company_name.clone(),
            company_domain: row.company_domain.clone(),
            website: row.website.clone(),
            location: LocationView {
                city: row.city.clone(),
                state: row.state.clone(),
                country: row.country.clone(),
            },
            timezone: row.timezone_tz.clone(),
            timezone_source: row.timezone_source.clone(),
            list_ids: row.list_ids.clone(),
            custom_fields: row.custom.clone(),
            engagement: EngagementView {
                sent: row.sent_count,
                opened: row.open_count,
                clicked: row.click_count,
                replied: row.reply_count,
                bounced: row.bounce_count,
                last_contacted_at: row.last_contacted_at,
            },
            suppressed: row.suppressed_at.is_some(),
            deleted_at: row.deleted_at,
            delete_reason_code: row.delete_reason_code.clone(),
            recoverable_until: row.recoverable_until,
            row_version: row.row_version,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of leads.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LeadListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<LeadView>,
    /// The cursor for the next page, or `null` at the end.
    pub next_cursor: Option<String>,
    /// How many rows match, when the caller asked for a count.
    pub total: Option<i64>,
    /// `exact` or `planner_estimate`. **Always present when `total` is**, so a
    /// screen never renders an estimate as if it were exact.
    pub total_source: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// The grid
// ─────────────────────────────────────────────────────────────────────────────

/// Query parameters for `GET /leads` (design-api.md §4.11.2).
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct LeadQueryParams {
    /// Only leads on this list.
    #[param(value_type = Option<String>)]
    pub list_id: Option<LeadListId>,
    /// Verification status filter, comma-separated.
    pub email_status: Option<String>,
    /// Substring match across email, name and company.
    pub q: Option<String>,
    /// `true` for suppressed only, `false` for the rest.
    pub suppressed: Option<bool>,
    /// `created_at` | `email` | `company_name` | `last_contacted_at`.
    pub sort: Option<String>,
    /// `asc` | `desc`.
    pub order: Option<String>,
    /// An opaque cursor from a previous page.
    pub cursor: Option<String>,
    /// Page size, 1–500.
    pub limit: Option<i64>,
    /// Whether to compute a count. Off by default: a count is a second query.
    pub include_total: Option<bool>,
}

/// The leads in this workspace.
#[utoipa::path(
    get,
    path = "/leads",
    tag = "leads",
    params(LeadQueryParams),
    responses(
        (status = 200, description = "A page of leads", body = LeadListResponse),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_leads(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<LeadQueryParams>,
) -> Result<Json<LeadListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    if let Some(raw) = params.cursor.as_deref()
        && LeadCursor::parse(raw).is_none()
    {
        return Err(ApiError::new(ErrorCode::CursorInvalid));
    }
    let query = query_from_parts(
        params.list_id,
        params
            .email_status
            .as_deref()
            .map(|value| value.split(',').map(str::trim).map(str::to_owned).collect())
            .unwrap_or_default(),
        params.q.clone(),
        params.suppressed,
        params.sort.as_deref(),
        params.order.as_deref(),
        params.cursor.as_deref(),
        params.limit,
    );

    let service = LeadService::new(state.ctx.clone());
    let page = service
        .list(&scoped.tenant.scope, scoped.tenant.workspace_id, &query)
        .await?;
    let (total, total_source) = if params.include_total.unwrap_or(false) {
        let count = service
            .count(&scoped.tenant.scope, scoped.tenant.workspace_id, &query)
            .await?;
        (Some(count.value), Some(count.source.as_str().to_owned()))
    } else {
        (None, None)
    };

    Ok(Json(LeadListResponse {
        object: "list",
        data: page.rows.iter().map(LeadView::new).collect(),
        next_cursor: page.next_cursor.as_ref().map(LeadCursor::to_token),
        total,
        total_source,
    }))
}

/// `POST /leads/search` — the filter tree of design-api.md §4.11.4.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SearchRequest {
    /// The filter tree.
    #[schema(value_type = Object)]
    pub filter: serde_json::Value,
    /// Sort column.
    pub sort: Option<String>,
    /// Sort direction.
    pub order: Option<String>,
    /// Page size.
    pub limit: Option<i64>,
    /// Page boundary.
    pub cursor: Option<String>,
    /// Whether to compute a count.
    pub include_total: Option<bool>,
}

/// Search leads with the compound filter tree.
///
/// The same tree is accepted by every bulk verb. Depth ≤ 4 and ≤ 50 conditions,
/// refused with `422 filter_too_complex` — a stated bound beats a slow query
/// that ties up a connection.
#[utoipa::path(
    post,
    path = "/leads/search",
    tag = "leads",
    request_body = SearchRequest,
    responses(
        (status = 200, description = "A page of leads", body = LeadListResponse),
        (status = 422, description = "The filter was refused"),
    ),
)]
async fn search_leads(
    State(state): State<AppState>,
    scoped: Scoped,
    ReqJson(body): ReqJson<SearchRequest>,
) -> Result<Json<LeadListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let node: segment::FilterNode = serde_json::from_value(body.filter)
        .map_err(|error| ApiError::field("/filter", "invalid_filter", error.to_string()))?;
    let compiled = segment::compile(&node).map_err(filter_error)?;

    let mut query = query_from_parts(
        None,
        Vec::new(),
        None,
        None,
        body.sort.as_deref(),
        body.order.as_deref(),
        body.cursor.as_deref(),
        body.limit,
    );
    query.filter = Some(compiled);

    let service = LeadService::new(state.ctx.clone());
    let page = service
        .list(&scoped.tenant.scope, scoped.tenant.workspace_id, &query)
        .await?;
    let (total, total_source) = if body.include_total.unwrap_or(false) {
        let count = service
            .count(&scoped.tenant.scope, scoped.tenant.workspace_id, &query)
            .await?;
        (Some(count.value), Some(count.source.as_str().to_owned()))
    } else {
        (None, None)
    };
    Ok(Json(LeadListResponse {
        object: "list",
        data: page.rows.iter().map(LeadView::new).collect(),
        next_cursor: page.next_cursor.as_ref().map(LeadCursor::to_token),
        total,
        total_source,
    }))
}

fn filter_error(error: segment::FilterError) -> ApiError {
    match error {
        segment::FilterError::TooDeep | segment::FilterError::TooManyConditions => {
            ApiError::with_detail(ErrorCode::FilterTooComplex, error.to_string())
        }
        other => ApiError::field("/filter", "invalid_filter", other.to_string()),
    }
}

/// One lead.
#[utoipa::path(
    get,
    path = "/leads/{id}",
    tag = "leads",
    params(("id" = String, Path, description = "The lead id")),
    responses(
        (status = 200, description = "The lead", body = LeadView),
        (status = 404, description = "No such lead here"),
    ),
)]
async fn get_lead(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<LeadId>,
) -> Result<Json<LeadView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = LeadService::new(state.ctx.clone())
        .find(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(LeadView::new(&row)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Writes
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /leads` and `PATCH /leads/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateLeadRequest {
    /// The address. Ignored on `PATCH`.
    pub email: Option<String>,
    /// Given name.
    pub first_name: Option<String>,
    /// Family name.
    pub last_name: Option<String>,
    /// Job title.
    pub title: Option<String>,
    /// Company.
    pub company_name: Option<String>,
    /// Website, which also derives `company_domain`.
    pub website: Option<String>,
    /// City.
    pub city: Option<String>,
    /// State or region.
    pub state: Option<String>,
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// IANA zone.
    pub timezone: Option<String>,
    /// Lists to add it to.
    #[schema(value_type = Option<Vec<String>>)]
    pub list_ids: Option<Vec<LeadListId>>,
    /// Custom fields.
    #[schema(value_type = Option<Object>)]
    pub custom_fields: Option<serde_json::Value>,
    /// Lawful basis for contacting this person.
    pub consent_basis: Option<String>,
}

impl CreateLeadRequest {
    fn into_input(self, source_kind: &str) -> Result<(LeadInput, Vec<LeadListId>), ApiError> {
        let mut input = LeadInput::new(source_kind);
        if let Some(raw) = self
            .email
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            let email = normalize_email(raw)
                .map_err(|error| ApiError::field("/email", "invalid_email", error.to_string()))?;
            input.email = Some(email);
        }
        input.first_name = self.first_name;
        input.last_name = self.last_name;
        input.title = self.title;
        input.company_name = self.company_name;
        input.city = self.city;
        input.state = self.state;
        input.country = self
            .country
            .map(|value| value.trim().to_uppercase())
            .filter(|value| value.len() == 2);
        input.timezone_tz = self.timezone;
        if input.timezone_tz.is_some() {
            input.timezone_source = Some("explicit".to_owned());
        }
        input.consent_basis = self.consent_basis;
        input.company_domain = self
            .website
            .as_deref()
            .and_then(host_of_website)
            .or_else(|| {
                input
                    .email
                    .as_ref()
                    .and_then(|email| registrable_domain(&email.domain))
            });
        input.website = self.website;

        if let Some(serde_json::Value::Object(custom)) = self.custom_fields {
            for (key, value) in custom {
                if !segment::is_custom_field_key(&key) {
                    return Err(ApiError::field(
                        format!("/custom_fields/{key}"),
                        "invalid_key",
                        "a custom field key is lowercase, starts with a letter, and contains \
                         only letters, digits and underscores",
                    ));
                }
                input.custom.insert(key, value);
            }
        }
        Ok((input, self.list_ids.unwrap_or_default()))
    }
}

/// Create a lead.
///
/// A suppressed address is refused with `422 email_suppressed` — checked here
/// **and** again at send time, because the list's last word has to win.
#[utoipa::path(
    post,
    path = "/leads",
    tag = "leads",
    request_body = CreateLeadRequest,
    responses(
        (status = 201, description = "The lead", body = LeadView),
        (status = 409, description = "A lead with this address already exists"),
        (status = 422, description = "The address is suppressed or invalid"),
    ),
)]
async fn create_lead(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateLeadRequest>,
) -> Result<(StatusCode, Json<LeadView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let (mut input, lists) = body.into_input("api")?;
    if input.email.is_none() {
        return Err(ApiError::field(
            "/email",
            "required",
            "a lead needs an address",
        ));
    }
    input.created_by_user_id = acting_person(scoped.principal());

    let row = LeadService::new(state.ctx.clone())
        .create(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &input,
            &lists,
            acting_person(scoped.principal()),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(LeadView::new(&row))))
}

/// Update a lead.
///
/// Only the fields present are written. The address is deliberately not
/// editable here: changing it changes the lead's identity and would orphan
/// every suppression decision already made about it.
#[utoipa::path(
    patch,
    path = "/leads/{id}",
    tag = "leads",
    params(("id" = String, Path, description = "The lead id")),
    request_body = CreateLeadRequest,
    responses(
        (status = 200, description = "The lead", body = LeadView),
        (status = 404, description = "No such lead here"),
    ),
)]
async fn patch_lead(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadId>,
    ReqJson(body): ReqJson<CreateLeadRequest>,
) -> Result<Json<LeadView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let mut request = body;
    request.email = None;
    let (input, _) = request.into_input("api")?;

    let row = LeadService::new(state.ctx.clone())
        .update(&scoped.tenant.scope, scoped.tenant.workspace_id, id, &input)
        .await?;
    Ok(Json(LeadView::new(&row)))
}

/// Move a lead to the recycle bin.
///
/// Never a hard delete: the lead is recoverable for the recycle window and the
/// reason is stored, so "why is this lead not here" keeps working afterwards.
#[utoipa::path(
    delete,
    path = "/leads/{id}",
    tag = "leads",
    params(("id" = String, Path, description = "The lead id")),
    responses(
        (status = 204, description = "Recycled"),
        (status = 404, description = "No such lead here"),
    ),
)]
async fn delete_lead(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let recycled = LeadService::new(state.ctx.clone())
        .recycle(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &[id],
            "RECYCLED",
        )
        .await?;
    if recycled == 0 {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /leads/restore`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RestoreRequest {
    /// Which leads.
    #[schema(value_type = Vec<String>)]
    pub lead_ids: Vec<LeadId>,
}

/// What came back, and what did not.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RestoreResponse {
    /// Always `"restore_result"`.
    pub object: &'static str,
    /// The leads that came back.
    #[schema(value_type = Vec<String>)]
    pub restored: Vec<LeadId>,
    /// The ones that did not, each with a reason — never a smaller number with
    /// no explanation.
    pub refused: Vec<RefusedRestore>,
}

/// One lead that could not be restored.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RefusedRestore {
    /// Which lead.
    #[schema(value_type = String)]
    pub lead_id: LeadId,
    /// Why.
    pub reason: &'static str,
}

/// Restore recycled leads.
#[utoipa::path(
    post,
    path = "/leads/restore",
    tag = "leads",
    request_body = RestoreRequest,
    responses((status = 200, description = "What came back", body = RestoreResponse)),
)]
async fn restore_leads(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<RestoreRequest>,
) -> Result<Json<RestoreResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let restored = LeadService::new(state.ctx.clone())
        .restore(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &body.lead_ids,
        )
        .await?;
    let refused = body
        .lead_ids
        .iter()
        .filter(|id| !restored.contains(id))
        .map(|id| RefusedRestore {
            lead_id: *id,
            reason: "past its recovery window, already live, or erased",
        })
        .collect();
    Ok(Json(RestoreResponse {
        object: "restore_result",
        restored,
        refused,
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// "Why is this lead not here?"
// ─────────────────────────────────────────────────────────────────────────────

/// Query for `GET /leads/explain`.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct ExplainParams {
    /// The address to explain.
    pub email: String,
}

/// The answer.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ExplanationView {
    /// Always `"lead_explanation"`.
    pub object: &'static str,
    /// The address, normalised.
    pub email: String,
    /// A one-line answer.
    pub headline: String,
    /// The lead, if there is one — including a recycled one.
    pub lead: Option<LeadView>,
    /// The suppression that applies, if any.
    pub suppression: Option<SuppressionSummary>,
    /// Every import row that ever carried this address, newest first.
    pub events: Vec<ExplanationEventView>,
}

/// The suppression that applies.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SuppressionSummary {
    /// `email` | `hash` | `domain` | `company`.
    pub entry_type: String,
    /// The stored reason.
    pub reason: String,
    /// The matched value, when there is a plaintext one.
    pub value: Option<String>,
    /// Whether it is an instance-level entry, which no workspace can override.
    pub instance_level: bool,
}

/// One thing that happened to an address.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ExplanationEventView {
    /// Which import.
    #[schema(value_type = String)]
    pub import_batch_id: ImportBatchId,
    /// Which row of it — clickable straight into the ledger.
    pub row_number: i64,
    /// What happened.
    pub outcome: String,
    /// The `drop_reason` code.
    pub reason_code: Option<String>,
    /// Its label.
    pub reason_label: Option<String>,
    /// The sentence explaining it.
    pub explanation: Option<String>,
    /// Whether the row can be re-run from staging.
    pub is_recoverable: bool,
    /// Free-form detail.
    pub detail: Option<String>,
    /// A one-click fix.
    pub suggested_fix: Option<String>,
    /// The lead it collided with.
    #[schema(value_type = Option<String>)]
    pub existing_lead_id: Option<LeadId>,
    /// When.
    pub at: DateTime<Utc>,
}

fn explanation_view(explanation: &Explanation) -> ExplanationView {
    ExplanationView {
        object: "lead_explanation",
        email: explanation.email.clone(),
        headline: explanation.headline(),
        lead: explanation.lead.as_ref().map(LeadView::new),
        suppression: explanation
            .suppression
            .as_ref()
            .map(|hit| SuppressionSummary {
                entry_type: hit.entry_type.clone(),
                reason: hit.reason.clone(),
                value: hit.value.clone(),
                instance_level: hit.instance_level,
            }),
        events: explanation
            .events
            .iter()
            .map(|event| ExplanationEventView {
                import_batch_id: event.import_batch_id,
                row_number: event.row_number,
                outcome: event.outcome.clone(),
                reason_code: event.reason_code.clone(),
                reason_label: event.reason_label.clone(),
                explanation: event.explanation.clone(),
                is_recoverable: event.is_recoverable,
                detail: event.detail.clone(),
                suggested_fix: event.suggested_fix.clone(),
                existing_lead_id: event.existing_lead_id,
                at: event.at,
            })
            .collect(),
    }
}

/// **Why is this lead not here?**
///
/// Answers for any address, whether or not a lead exists: every import row that
/// carried it, the reason each was dropped, whether that reason is recoverable,
/// and the suppression entry if one applies.
#[utoipa::path(
    get,
    path = "/leads/explain",
    tag = "leads",
    params(ExplainParams),
    responses(
        (status = 200, description = "Everything this workspace knows", body = ExplanationView),
        (status = 422, description = "That is not a valid address"),
    ),
)]
async fn explain_lead(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(params): Query<ExplainParams>,
) -> Result<Json<ExplanationView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let explanation = LeadService::new(state.ctx.clone())
        .explain(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &params.email,
        )
        .await?;
    Ok(Json(explanation_view(&explanation)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Import
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /leads/import/preview`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PreviewRequest {
    /// The file body, as text.
    pub csv: String,
    /// How many sample rows to return. Default 5.
    pub sample_rows: Option<usize>,
}

/// What was detected, all of it editable.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PreviewResponse {
    /// Always `"import_preview"`.
    pub object: &'static str,
    /// The delimiter that was detected.
    pub detected_delimiter: String,
    /// The header row.
    pub columns: Vec<String>,
    /// The suggested mapping — a suggestion, never an application.
    #[schema(value_type = Object)]
    pub suggested_mapping: serde_json::Value,
    /// The first few rows, exactly as read.
    #[schema(value_type = Vec<Object>)]
    pub sample_rows: Vec<serde_json::Value>,
    /// How many rows the sample pass saw.
    pub rows_seen: i64,
    /// How many of them the parser could not read. Never fatal.
    pub unparseable_rows: i64,
}

/// Inspect a file before deciding anything.
#[utoipa::path(
    post,
    path = "/leads/import/preview",
    tag = "leads",
    request_body = PreviewRequest,
    responses((status = 200, description = "What was detected", body = PreviewResponse)),
)]
async fn preview_import(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<PreviewRequest>,
) -> Result<Json<PreviewResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let preview =
        LeadService::new(state.ctx.clone()).preview(&body.csv, body.sample_rows.unwrap_or(5));
    Ok(Json(PreviewResponse {
        object: "import_preview",
        detected_delimiter: preview.delimiter.to_string(),
        columns: preview.columns,
        suggested_mapping: serde_json::to_value(&preview.suggested_mapping)
            .unwrap_or_else(|_| serde_json::json!({})),
        sample_rows: preview
            .sample_rows
            .iter()
            .map(|row| serde_json::to_value(row).unwrap_or_else(|_| serde_json::json!({})))
            .collect(),
        rows_seen: preview.rows_seen,
        unparseable_rows: preview.unparseable_rows,
    }))
}

/// `POST /leads/import`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ImportRequest {
    /// The file body, as text.
    pub csv: String,
    /// The file's name, for the batch record.
    pub file_name: Option<String>,
    /// Column mapping. Omitted means "use the suggestion".
    #[schema(value_type = Option<Object>)]
    pub mapping: Option<serde_json::Value>,
    /// Destination list.
    #[schema(value_type = Option<String>)]
    pub list_id: Option<LeadListId>,
    /// `skip` | `fill_empty` | `overwrite_mapped` | `allow_duplicate`.
    pub dedupe_mode: Option<String>,
    /// `list` | `campaign` | `workspace` | `workspace_and_active_campaigns`.
    pub dedupe_scope: Option<String>,
    /// Lawful basis recorded for the whole batch.
    pub lawful_basis: Option<String>,
    /// Policy rules: `exclude_role_addresses`, `exclude_disposable`,
    /// `recency_window_days`. `skip_suppressed` is deliberately not among them
    /// — suppression cannot be switched off.
    #[schema(value_type = Option<Object>)]
    pub rules: Option<serde_json::Value>,
}

impl tp_domain::error::Validate for ImportRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        // `allow_duplicate` is not a `WriteMode` — it is the instruction to skip
        // deduplication altogether — so it is accepted here and nowhere in
        // `WriteMode::parse`.
        if let Some(mode) = self.dedupe_mode.as_deref()
            && WriteMode::parse(mode).is_none()
            && mode != "allow_duplicate"
        {
            errors.push(tp_domain::error::FieldError::new(
                "/dedupe_mode",
                "invalid_enum_value",
                "one of skip, fill_empty, overwrite_mapped, allow_duplicate",
            ));
        }
        errors.into_result()
    }
}

/// The batch and its counts.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ImportBatchView {
    /// Always `"import_batch"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String)]
    pub id: ImportBatchId,
    /// The human-facing `#118`.
    pub sequence_number: i64,
    /// Where it is in its lifecycle.
    pub state: String,
    /// Whether it has written anything to `lead` yet. `false` until confirmed.
    pub has_written_leads: bool,
    /// Rows in the file.
    pub rows_in_file: i64,
    /// Rows the parser understood.
    pub rows_parsed: i64,
    /// Rows it could not.
    pub rows_unparseable: i64,
    /// Leads created.
    pub rows_created: i64,
    /// Leads updated.
    pub rows_updated: i64,
    /// Rows dropped, every one with a reason.
    pub rows_dropped: i64,
    /// Whether the counts are sampled.
    pub counts_are_estimate: bool,
    /// The custom fields this import will create.
    pub custom_fields_created: Vec<String>,
    /// Until when the whole batch can be reverted.
    pub revertible_until: Option<DateTime<Utc>>,
    /// When the balance sheet was computed.
    pub reconciled_at: Option<DateTime<Utc>>,
    /// When an operator confirmed it.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// When the write finished.
    pub applied_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
}

impl ImportBatchView {
    fn new(row: &ImportBatchRow) -> Self {
        Self {
            object: "import_batch",
            id: row.id,
            sequence_number: row.sequence_number,
            state: row.state.clone(),
            has_written_leads: row.applied_at.is_some(),
            rows_in_file: row.rows_in_file,
            rows_parsed: row.rows_parsed,
            rows_unparseable: row.rows_unparseable,
            rows_created: row.rows_created,
            rows_updated: row.rows_updated,
            rows_dropped: row.rows_dropped,
            counts_are_estimate: row.counts_are_estimate,
            custom_fields_created: row.custom_fields_created.clone(),
            revertible_until: row.revertible_until,
            reconciled_at: row.reconciled_at,
            confirmed_at: row.confirmed_at,
            applied_at: row.applied_at,
            created_at: row.created_at,
        }
    }
}

/// Stage a file and compute the balance sheet.
///
/// **Writes nothing to `lead`.** The batch comes back in `awaiting_review` with
/// its reconciliation stored; `POST /leads/imports/{id}/confirm` is the only
/// path to a write.
///
/// `Idem: req` (design-api.md §1.8). Staging writes no leads, but it does write
/// a batch and every staged row of a file that may hold ten thousand of them, so
/// a retried upload without a key leaves the operator two balance sheets for one
/// file and no way to tell which one they were looking at.
#[utoipa::path(
    post,
    path = "/leads/import",
    tag = "leads",
    request_body = ImportRequest,
    responses(
        (status = 200, description = "The staged batch", body = ImportBatchView),
        (status = 409, description = "That Idempotency-Key is in flight or was used for another request"),
        (status = 422, description = "The file could not be staged, or no Idempotency-Key"),
    ),
)]
async fn start_import(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<ImportRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;

    // `ImportRequest::validate` has already refused an unknown `dedupe_mode`, so
    // the default here is the only branch left to take.
    let dedupe_mode = body.dedupe_mode.unwrap_or_else(|| "fill_empty".to_owned());
    let mapping: Option<std::collections::BTreeMap<String, String>> =
        match body.mapping {
            Some(value) => Some(serde_json::from_value(value).map_err(|error| {
                ApiError::field("/mapping", "invalid_mapping", error.to_string())
            })?),
            None => None,
        };

    let batch = NewBatch {
        source_kind: "file".to_owned(),
        file_name: body.file_name,
        file_bytes: i64::try_from(body.csv.len()).ok(),
        rules: body.rules.unwrap_or_else(|| serde_json::json!({})),
        dedupe_mode,
        dedupe_scope: body.dedupe_scope.unwrap_or_else(|| "workspace".to_owned()),
        lawful_basis: body.lawful_basis.unwrap_or_else(|| "unknown".to_owned()),
        target_lead_list_id: body.list_id,
        created_by_user_id: acting_person(scoped.principal()),
        ..NewBatch::default()
    };

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace_id = scoped.tenant.workspace_id;
    let csv = body.csv;
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let row = LeadService::new(ctx)
                .start_import(&scope, workspace_id, &csv, &batch, mapping)
                .await?;
            let body = serde_json::to_value(ImportBatchView::new(&row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, body))
        },
    )
    .await
}

/// One import batch.
#[utoipa::path(
    get,
    path = "/leads/imports/{id}",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id")),
    responses((status = 200, description = "The batch", body = ImportBatchView)),
)]
async fn get_import(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
) -> Result<Json<ImportBatchView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = tp_db::repo::import_batch::find(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(ImportBatchView::new(&row)))
}

/// One line of the balance sheet.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReconciliationLineView {
    /// `projected` (before the write) | `resolved` (after) | `delta`.
    pub phase: String,
    /// Which section.
    pub section: String,
    /// The `drop_reason` code — never absent in the `dropped` section.
    pub reason_code: Option<String>,
    /// The operator-facing label.
    pub label: String,
    /// How many rows.
    pub row_count: i64,
    /// Whether an operator can flip this bucket inline.
    pub is_policy_choice: bool,
    /// Whether it is currently included.
    pub is_included: bool,
    /// Whether the count is sampled.
    pub count_is_estimate: bool,
    /// Rows scanned so far.
    pub scanned_rows: Option<i64>,
    /// Out of how many.
    pub denominator_rows: Option<i64>,
    /// Display order.
    pub display_order: i32,
}

/// The balance sheet.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ReconciliationResponse {
    /// Always `"reconciliation"`.
    pub object: &'static str,
    /// The lines, in display order.
    pub data: Vec<ReconciliationLineView>,
    /// Whether the arithmetic adds up, recomputed here from the stored lines —
    /// so a sheet that does not balance is visible rather than plausible.
    pub balances: bool,
}

/// The balance sheet an operator confirms.
#[utoipa::path(
    get,
    path = "/leads/imports/{id}/reconciliation",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id")),
    responses((status = 200, description = "The balance sheet", body = ReconciliationResponse)),
)]
async fn get_reconciliation(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
) -> Result<Json<ReconciliationResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let lines = LeadService::new(state.ctx.clone())
        .reconciliation(&scoped.tenant.scope, scoped.tenant.workspace_id, id, None)
        .await?;

    let value_of = |section: &str| -> i64 {
        lines
            .iter()
            .filter(|line| line.phase == Phase::Projected.as_str() && line.section == section)
            .map(|line| line.row_count)
            .sum()
    };
    let balances =
        value_of("created") + value_of("updated") + value_of("dropped") == value_of("candidates");

    Ok(Json(ReconciliationResponse {
        object: "reconciliation",
        data: lines
            .iter()
            .map(|line| ReconciliationLineView {
                phase: line.phase.clone(),
                section: line.section.clone(),
                reason_code: line.reason_code.clone(),
                label: line.label.clone(),
                row_count: line.row_count,
                is_policy_choice: line.is_policy_choice,
                is_included: line.is_included,
                count_is_estimate: line.count_is_estimate,
                scanned_rows: line.scanned_rows,
                denominator_rows: line.denominator_rows,
                display_order: line.display_order,
            })
            .collect(),
        balances,
    }))
}

/// `POST /leads/imports/{id}/buckets/{reason_code}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BucketRequest {
    /// Whether the bucket's rows should be imported after all.
    pub included: bool,
}

/// How many rows the flip put back in play.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BucketResponse {
    /// Always `"bucket_flip"`.
    pub object: &'static str,
    /// The bucket.
    pub reason_code: String,
    /// Whether it is now included.
    pub included: bool,
    /// How many staged rows were re-queued.
    pub rows_restored: u64,
}

/// Flip a policy bucket before confirming.
///
/// Only a bucket the catalogue marks `is_policy_choice` can be flipped, and
/// flipping it back on re-runs exactly the rows it dropped — the file is not
/// re-uploaded.
#[utoipa::path(
    post,
    path = "/leads/imports/{id}/buckets/{reason_code}",
    tag = "leads",
    params(
        ("id" = String, Path, description = "The batch id"),
        ("reason_code" = String, Path, description = "The drop reason"),
    ),
    request_body = BucketRequest,
    responses((status = 200, description = "The flip", body = BucketResponse)),
)]
async fn set_bucket(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, reason_code)): Path<(ImportBatchId, String)>,
    ReqJson(body): ReqJson<BucketRequest>,
) -> Result<Json<BucketResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let restored = LeadService::new(state.ctx.clone())
        .set_bucket_included(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &reason_code,
            body.included,
            acting_person(scoped.principal()),
        )
        .await?;
    Ok(Json(BucketResponse {
        object: "bucket_flip",
        reason_code,
        included: body.included,
        rows_restored: restored,
    }))
}

/// Confirm an import and write the leads.
///
/// `Idem: req` — this is the "bulk lead import commit" of design-api.md §1.8,
/// and the only endpoint in this file that writes `lead` rows in bulk. It takes
/// no request body, so the claim is [`IdempotentAction`]: the fingerprint is the
/// method, the path and the batch id in it.
///
/// The key is the API-surface half. The other half is structural and is what
/// actually makes a lost retry safe: `confirm_import` refuses any batch that is
/// not `awaiting_review` or `held`, so a second confirmation of a batch already
/// applied is a `409` rather than a second write.
#[utoipa::path(
    post,
    path = "/leads/imports/{id}/confirm",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id")),
    responses(
        (status = 200, description = "The applied batch", body = ImportBatchView),
        (status = 409, description = "No reviewed balance sheet, or that key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn confirm_import(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ImportBatchId>,
    IdempotentAction { plan }: IdempotentAction,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace_id = scoped.tenant.workspace_id;
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let row = LeadService::new(ctx)
                .confirm_import(&scope, workspace_id, id)
                .await?;
            let body = serde_json::to_value(ImportBatchView::new(&row))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, body))
        },
    )
    .await
}

/// What a revert undid.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct RevertResponse {
    /// Always `"import_revert"`.
    pub object: &'static str,
    /// How many leads went to the recycle bin.
    pub leads_recycled: u64,
    /// Stated plainly rather than left to be discovered.
    pub note: &'static str,
}

/// Undo an applied import.
#[utoipa::path(
    post,
    path = "/leads/imports/{id}/revert",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id")),
    responses((status = 200, description = "What was undone", body = RevertResponse)),
)]
async fn revert_import(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ImportBatchId>,
) -> Result<Json<RevertResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let recycled = LeadService::new(state.ctx.clone())
        .revert_import(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok(Json(RevertResponse {
        object: "import_revert",
        leads_recycled: recycled,
        note: "leads this import updated keep their values; only the leads it created were \
               recycled",
    }))
}

/// Query for the ledger viewer.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ImportRowParams {
    /// Only the rows in this drop bucket.
    pub reason_code: Option<String>,
    /// Page boundary: the last `row_number` you saw.
    pub after: Option<i64>,
    /// Page size.
    pub limit: Option<i64>,
}

/// One staged row.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ImportRowView {
    /// 1-based line number in the source.
    pub row_number: i64,
    /// The row exactly as read.
    #[schema(value_type = Option<Object>)]
    pub raw: Option<serde_json::Value>,
    /// What happened.
    pub outcome: String,
    /// Why.
    pub reason_code: Option<String>,
    /// Detail.
    pub reason_detail: Option<String>,
    /// A one-click fix.
    pub suggested_fix: Option<String>,
    /// The lead it collided with.
    #[schema(value_type = Option<String>)]
    pub existing_lead_id: Option<LeadId>,
}

/// A page of a batch's dropped rows, or of one bucket.
#[utoipa::path(
    get,
    path = "/leads/imports/{id}/rows",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id"), ImportRowParams),
    responses((status = 200, description = "The rows", body = Vec<ImportRowView>)),
)]
async fn import_rows(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
    Query(params): Query<ImportRowParams>,
) -> Result<Json<Vec<ImportRowView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let rows = LeadService::new(state.ctx.clone())
        .import_rows(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            params.reason_code.as_deref(),
            params.after,
            params.limit.unwrap_or(MAX_PAGE_SIZE).clamp(1, 1_000),
        )
        .await?;
    Ok(Json(
        rows.iter()
            .map(|row| ImportRowView {
                row_number: row.row_number,
                raw: row.raw.clone(),
                outcome: row.outcome.clone(),
                reason_code: row.reason_code.clone(),
                reason_detail: row.reason_detail.clone(),
                suggested_fix: row.suggested_fix.clone(),
                existing_lead_id: row.existing_lead_id,
            })
            .collect(),
    ))
}

/// **Download the rejects file.**
///
/// Every original column byte-for-byte plus `_row_number`, `_reason_code`,
/// `_reason`, `_suggested_fix`, `_existing_lead_id` and `_batch_id`. The
/// underscore columns auto-ignore on re-import, so the operator fixes the file
/// and re-imports it without stripping anything.
#[utoipa::path(
    get,
    path = "/leads/imports/{id}/rejects.csv",
    tag = "leads",
    params(("id" = String, Path, description = "The batch id")),
    responses((status = 200, description = "The rejects CSV", content_type = "text/csv")),
)]
async fn download_rejects(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ImportBatchId>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadExport)?;
    let file = LeadService::new(state.ctx.clone())
        .rejects_file(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await?;
    Ok((
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8".to_owned(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", file.filename),
            ),
        ],
        file.body,
    )
        .into_response())
}

// ─────────────────────────────────────────────────────────────────────────────
// Attribution
// ─────────────────────────────────────────────────────────────────────────────

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** `Principal::user_id()` answers with the key's
/// *minter*, and every destination this module writes is a claim that a human
/// acted: `lead.created_by_user_id`, `lead_list_member.added_by_user_id` (via
/// `LeadService::create`), `import_batch.created_by_user_id`, and
/// `import_reconciliation_line.included_changed_by_user_id` — all four are
/// `references app_user`. A CRM sync running on a key minted in March would
/// otherwise record its minter as having entered every lead it created, and a
/// reconciliation bucket flipped by that key would name them as the person who
/// overrode the drop.
///
/// `None` is the honest answer. `lead.source_kind` already says `"api"`, and the
/// audit log records the credential and its owner separately; that is where an
/// API key's act is attributable.
///
/// **A known residual, not fixable from this module.** `LeadService::create`
/// derives the event actor as `if actor.is_some() { User } else { System }`
/// (`tp_app::services::lead::actor_kind`), so an API-key lead create now emits
/// `lead_created` with `actor_kind = 'system'`. `ActorKind::ApiKey` exists and
/// is the right value; passing it needs a signature change in that service.
/// `'system'` is less wrong than naming an absent person, and still not what
/// happened. `import_batch` and `import_reconciliation_line` have no actor-kind
/// column at all, so for those two the credential cannot be named in the row —
/// only in the audit log.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

impl From<LeadError> for ApiError {
    fn from(error: LeadError) -> Self {
        match error {
            LeadError::Db(error) => Self::from(error),
            LeadError::NotFound => Self::new(ErrorCode::NotFound),
            LeadError::InvalidAddress { detail, .. } => {
                Self::field("/email", "invalid_email", detail)
            }
            LeadError::Suppressed { value, reason } => Self::with_detail(
                ErrorCode::EmailSuppressed,
                format!("`{value}` is on the suppression list ({reason})"),
            ),
            LeadError::Duplicate { existing } => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                format!("a lead with this address already exists: {existing}"),
            ),
            LeadError::Filter(error) => filter_error(error),
            LeadError::CursorMismatch => Self::new(ErrorCode::CursorMismatch),
            LeadError::BatchState { state, action } => Self::with_detail(
                ErrorCode::InvalidStateTransition,
                format!("an import in `{state}` cannot {action}"),
            ),
            LeadError::Rejects(detail) | LeadError::Job(detail) => {
                Self::with_detail(ErrorCode::InternalError, detail)
            }
            // Only reachable on a billing-enabled instance; a self-host's
            // guards short-circuit to unlimited before any read.
            LeadError::Entitlement(error) => {
                Self::with_detail(ErrorCode::QuotaExceeded, error.to_string())
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a test that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn a_key_creates_leads_and_imports_under_nobody_s_name() {
        // `lead.created_by_user_id`, `import_batch.created_by_user_id` and
        // `import_reconciliation_line.included_changed_by_user_id` all claim a
        // person acted. They were filled from `Principal::user_id()`, which for
        // a key names its minter, so a nightly CRM sync entered thousands of
        // leads under a colleague's name. The accessors still differ, and this
        // pins the difference.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right for the audit log"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so the person columns stay null"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually acted"
        );
    }
}
