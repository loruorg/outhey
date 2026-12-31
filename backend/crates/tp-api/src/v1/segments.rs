//! `segments` — the saved filter tree, over HTTP.
//!
//! SPEC.md §7.3 settled the naming: one primitive, `segment`, a saved filter
//! tree, with `lead_list` (static membership) beside it. There is no
//! "salesflow" and no "smart list"; this is the surface for all of them.
//!
//! # The round-trip is the contract
//!
//! What `GET /segments/{id}` returns must recompile to the same filter that
//! `POST /segments` compiled. That is not an aspiration — it is why the stored
//! form is the canonical serialization of the *parsed* tree rather than the
//! bytes the client sent, and `tests/segment_api_filter_roundtrip.rs` asserts
//! it against `CompiledFilter`'s `PartialEq`. A builder whose saved filter is
//! subtly not the filter it showed you is worse than no builder.
//!
//! # A preview count is a count
//!
//! `POST /segments/preview` runs `count(*)` over the matching rows, stopped at
//! a bound. When it stops, the response says so with `at_least: true` and
//! `count_source: "bounded_floor"` — a floor, which is a fact, rather than a
//! planner estimate dressed as a total. The operator reading that number is
//! usually about to do something to those leads.
//!
//! # A private segment belongs to a person, so an API key cannot make one
//!
//! `visibility` is `private` or `workspace`, and `created_by_user_id` is what
//! `private` is private *to*. An API key is a credential, not a person: it has
//! no "my segments" list to put one in. Before this was settled, a key creating
//! a segment wrote its **minter's** id into `created_by_user_id` and defaulted
//! `visibility` to `private` — so the key manufactured a private segment
//! belonging to somebody who never made it, appeared in their list, and could
//! be edited by whoever held the key.
//!
//! Two things follow, and both are deliberate and visible in the API:
//!
//! - `created_by_user_id` is filled through [`acting_person`], so it is **null**
//!   for a key rather than naming the minter;
//! - a key that asks for `visibility: "private"` is refused **422**
//!   `visibility_needs_a_person`, and a key that omits `visibility` gets
//!   `workspace` rather than the session default of `private`. **This narrows
//!   what an API key may do on `POST /segments`** — before, a key could create a
//!   private segment; now it can only create a workspace one. A session is
//!   entirely unaffected, and no other route changed.
//!
//! The alternative — a `private` segment owned by nobody — is a row whose
//! visibility rule has no subject: today it is merely a mislabelled row, because
//! `GET /segments` does not yet filter on `visibility`, and the day that filter
//! is written it becomes a segment that is either invisible to everyone or
//! visible to everyone, depending on how the null is read. Refusing at the door
//! is the version that cannot rot.
//!
//! # Not implemented here
//!
//! `segment.entity` admits `deal` as well as `lead`, and SPEC.md §7.3 plans
//! `/segments?scope=deal` to replace the parity target's "salesflows". The
//! repository's `create` hard-codes `entity = 'lead'` and its `list` filters to
//! it, so deal segments have no storage path yet. Rather than accept a `scope`
//! parameter that silently does nothing, this module does not offer one.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_app::services::segment::{SegmentError, SegmentService, TYPE_CHANGE_SAMPLE, VISIBILITIES};
use tp_db::repo::segment::{
    BoundedCount, FilterError, FilterNode, MAX_FILTER_CONDITIONS, MAX_FILTER_DEPTH,
    PREVIEW_COUNT_LIMIT, SegmentRow,
};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{SegmentId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_segments, create_segment))
        .routes(routes!(preview_segment))
        .routes(routes!(get_segment, patch_segment, delete_segment))
        .routes(routes!(count_segment))
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// A segment's count, with the provenance attached to the number itself.
///
/// Three members rather than one, because a count and its meaning must not be
/// separable: a client that renders `count` without reading `at_least` is a
/// client that shows "50,000 leads" for a segment holding four million.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SegmentCount {
    /// Leads counted.
    pub count: i64,
    /// `true` when the count stopped at [`SegmentCount::limit`], so the real
    /// total is `count` **or more**.
    pub at_least: bool,
    /// `exact` | `bounded_floor`. Never a planner estimate: this endpoint runs
    /// a real query or reports nothing.
    pub count_source: &'static str,
    /// The ceiling the count was stopped at.
    pub limit: i64,
    /// When it was taken.
    pub counted_at: Option<DateTime<Utc>>,
}

impl SegmentCount {
    fn new(count: BoundedCount, limit: i64, counted_at: Option<DateTime<Utc>>) -> Self {
        Self {
            count: count.value,
            at_least: count.at_least,
            count_source: count.source(),
            limit,
            counted_at,
        }
    }

    /// The cached count carried on the row, if there is one.
    ///
    /// A cached count is only ever written when it was exact (the service
    /// refuses to cache a floor), so `at_least` is false whenever this returns
    /// a value.
    fn cached(row: &SegmentRow) -> Option<Self> {
        let value = row.cached_count?;
        Some(Self {
            count: value,
            at_least: false,
            count_source: if row.count_is_estimate {
                "planner_estimate"
            } else {
                "exact"
            },
            limit: PREVIEW_COUNT_LIMIT,
            counted_at: row.counted_at,
        })
    }
}

/// The `segment` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SegmentView {
    /// Always `"segment"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: SegmentId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// `lead`. Deal segments have no storage path yet; see the module note.
    pub entity: String,
    /// The filter tree, in the canonical form that recompiles to the filter
    /// that was saved.
    #[schema(value_type = Object)]
    pub filter: serde_json::Value,
    /// `private` | `workspace`.
    pub visibility: String,
    /// The last stored count, if one was ever exact enough to store.
    pub count: Option<SegmentCount>,
    /// Who saved it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub created_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl SegmentView {
    fn new(row: &SegmentRow) -> Self {
        Self {
            object: "segment",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            description: row.description.clone(),
            entity: row.entity.clone(),
            filter: row.filter.clone(),
            visibility: row.visibility.clone(),
            count: SegmentCount::cached(row),
            created_by_user_id: row.created_by_user_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A preview or refreshed count.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SegmentCountView {
    /// Always `"segment_count"`.
    pub object: &'static str,
    /// The segment, when the count was taken against a saved one.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub segment_id: Option<SegmentId>,
    /// The number and its provenance.
    #[serde(flatten)]
    pub count: SegmentCount,
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /segments`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateSegmentRequest {
    /// Display name, 1–200 characters, unique per workspace.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// The filter tree of design-api.md §4.11.4.
    #[schema(value_type = Object)]
    pub filter: serde_json::Value,
    /// `private` (default) | `workspace`.
    pub visibility: Option<String>,
}

impl Validate for CreateSegmentRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        check_name(&mut errors, &self.name);
        check_description(&mut errors, self.description.as_deref());
        check_visibility(&mut errors, self.visibility.as_deref());
        if !self.filter.is_object() {
            errors.field(
                "/filter",
                "invalid_type",
                "a filter is an object: either a group `{op, conditions}` or a condition \
                 `{field, op, value}`",
            );
        }
        errors.into_result()
    }
}

/// `PATCH /segments/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchSegmentRequest {
    /// New name.
    pub name: Option<String>,
    /// New description.
    pub description: Option<String>,
    /// A replacement filter tree. Replacing it clears the cached count.
    #[schema(value_type = Option<Object>)]
    pub filter: Option<serde_json::Value>,
}

impl Validate for PatchSegmentRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if let Some(name) = self.name.as_deref() {
            check_name(&mut errors, name);
        }
        check_description(&mut errors, self.description.as_deref());
        if self.filter.as_ref().is_some_and(|f| !f.is_object()) {
            errors.field("/filter", "invalid_type", "a filter is an object");
        }
        errors.into_result()
    }
}

/// `POST /segments/preview`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PreviewRequest {
    /// The filter tree to count. Nothing is saved.
    #[schema(value_type = Object)]
    pub filter: serde_json::Value,
    /// The ceiling for the count, 1–1,000,000. Defaults to
    /// `PREVIEW_COUNT_LIMIT` (50,000) — the same threshold the lead grid uses,
    /// so the two surfaces agree about where "a number" becomes "at least a
    /// number".
    pub limit: Option<i64>,
}

impl Validate for PreviewRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if !self.filter.is_object() {
            errors.field("/filter", "invalid_type", "a filter is an object");
        }
        check_limit(&mut errors, self.limit);
        errors.into_result()
    }
}

/// Query parameters for `POST /segments/{id}/count`.
///
/// A query parameter rather than a body: the segment already holds the filter,
/// so the only input is a ceiling, and requiring a JSON body — with its
/// `Content-Type` — for one integer is friction with no payoff.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct CountQuery {
    /// The ceiling for the count, 1–1,000,000.
    pub limit: Option<i64>,
}

fn check_name(errors: &mut ValidationErrors, name: &str) {
    let length = name.trim().chars().count();
    if !(1..=200).contains(&length) {
        errors.field(
            "/name",
            "invalid_length",
            "a segment name is 1–200 characters",
        );
    }
}

fn check_description(errors: &mut ValidationErrors, description: Option<&str>) {
    if description.is_some_and(|text| text.chars().count() > 2_000) {
        errors.field(
            "/description",
            "invalid_length",
            "a description is at most 2,000 characters",
        );
    }
}

fn check_visibility(errors: &mut ValidationErrors, visibility: Option<&str>) {
    if let Some(value) = visibility
        && !VISIBILITIES.contains(&value)
    {
        errors.field(
            "/visibility",
            "invalid_enum_value",
            format!("visibility is one of {VISIBILITIES:?}"),
        );
    }
}

fn check_limit(errors: &mut ValidationErrors, limit: Option<i64>) {
    if let Some(value) = limit
        && !(1..=1_000_000).contains(&value)
    {
        errors.field(
            "/limit",
            "out_of_range",
            "a preview ceiling is 1–1,000,000; the cost of the count is the ceiling",
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort a segment listing accepts, so a cursor cannot be replayed
/// against a different ordering.
const SORT: &str = "updated_at";

/// Query parameters for `GET /segments`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListQuery {
    /// Page size, 1–200. Also accepted: `cursor`, `sort`, `order`.
    pub limit: Option<u32>,
}

/// The saved segments in this workspace.
#[utoipa::path(
    get,
    path = "/segments",
    tag = "segments",
    params(ListQuery),
    responses(
        (status = 200, description = "A page of segments"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_segments(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
) -> Result<Json<ListResponse<SegmentView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let sort = pagination.sort_key(&[SORT], SORT)?;
    // One entity, one visibility rule: the fingerprint is constant today, and
    // it is here so that adding a filter cannot forget to invalidate cursors.
    let fingerprint = filter_fingerprint(&[("entity", "lead")]);
    let after = pagination
        .cursor(sort, &fingerprint)?
        .and_then(|cursor| decode_anchor(&cursor));

    let rows = SegmentService::new(state.ctx.clone())
        .list(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<SegmentView> = rows.iter().map(SegmentView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.updated_at.to_rfc3339())],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// Read `(updated_at, id)` back out of a verified cursor.
fn decode_anchor(cursor: &crate::extract::Cursor) -> Option<(DateTime<Utc>, SegmentId)> {
    let time = cursor
        .keys
        .first()
        .and_then(serde_json::Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc))?;
    Some((time, SegmentId::from_uuid(cursor.id)))
}

/// Save a filter as a segment.
///
/// The tree is compiled before anything is written, so a `201` means the
/// segment runs. A tree over the stated bounds — depth 4, 50 conditions — is
/// `422 filter_too_complex` naming which bound it crossed.
///
/// # Visibility differs by credential, on purpose
///
/// A session may create either visibility, and still defaults to `private`.
/// **An API key may only create a `workspace` segment**: `private` is private to
/// a person, a key is not one, and `created_by_user_id` is null for a key
/// ([`acting_person`]). Omitting `visibility` on a key therefore yields
/// `workspace`, and asking for `private` on a key is `422
/// visibility_needs_a_person` rather than a silently upgraded row. See the
/// module docs for why this is a refusal and not a null.
#[utoipa::path(
    post,
    path = "/segments",
    tag = "segments",
    request_body = CreateSegmentRequest,
    responses(
        (status = 201, description = "The segment", body = SegmentView),
        (status = 409, description = "That name is taken"),
        (
            status = 422,
            description = "The filter was refused, or an API key asked for `visibility: \
                           \"private\"` — a private segment belongs to a person and a key is \
                           not one (`visibility_needs_a_person`)",
        ),
    ),
)]
async fn create_segment(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<CreateSegmentRequest>,
) -> Result<(StatusCode, Json<SegmentView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let node = parse_filter(body.filter)?;
    let owner = acting_person(scoped.principal());
    let visibility = visibility_for(owner, body.visibility.as_deref())?;
    let row = SegmentService::new(state.ctx.clone())
        .create(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            body.name.trim(),
            body.description.as_deref(),
            &node,
            visibility,
            owner,
        )
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(SegmentView::new(&row))))
}

/// One segment.
#[utoipa::path(
    get,
    path = "/segments/{id}",
    tag = "segments",
    params(("id" = String, Path, description = "The segment id")),
    responses(
        (status = 200, description = "The segment", body = SegmentView),
        (status = 404, description = "No such segment here"),
    ),
)]
async fn get_segment(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<SegmentId>,
) -> Result<Json<SegmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = SegmentService::new(state.ctx.clone())
        .find(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(SegmentView::new(&row)))
}

/// Rename a segment, or replace its filter.
#[utoipa::path(
    patch,
    path = "/segments/{id}",
    tag = "segments",
    params(("id" = String, Path, description = "The segment id")),
    request_body = PatchSegmentRequest,
    responses(
        (status = 200, description = "The segment", body = SegmentView),
        (status = 404, description = "No such segment here"),
        (status = 422, description = "The filter was refused"),
    ),
)]
async fn patch_segment(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<SegmentId>,
    ValidJson(body): ValidJson<PatchSegmentRequest>,
) -> Result<Json<SegmentView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let node = match body.filter {
        Some(filter) => Some(parse_filter(filter)?),
        None => None,
    };
    let row = SegmentService::new(state.ctx.clone())
        .update(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.name.as_deref().map(str::trim),
            body.description.as_deref(),
            node.as_ref(),
        )
        .await
        .map_err(map_error)?;
    Ok(Json(SegmentView::new(&row)))
}

/// Delete a segment.
///
/// **The leads it matched are untouched.** A segment is a question, not a
/// container; deleting the question must not delete the answers.
#[utoipa::path(
    delete,
    path = "/segments/{id}",
    tag = "segments",
    params(("id" = String, Path, description = "The segment id")),
    responses(
        (status = 204, description = "Deleted; the leads remain"),
        (status = 404, description = "No such segment here"),
    ),
)]
async fn delete_segment(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<SegmentId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    SegmentService::new(state.ctx.clone())
        .delete(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Count what an **unsaved** filter matches — the builder's live readout.
///
/// A `POST` because the filter is a tree and a tree does not belong in a query
/// string; it writes nothing. `LeadRead` is the permission, not `LeadWrite`.
///
/// The number is a real `count(*)` stopped at `limit`. When it stops,
/// `at_least` is `true` and `count_source` is `"bounded_floor"`. It is never
/// the planner's estimate: an operator reads this number immediately before
/// acting on the rows behind it, and "≈" at that moment is the failure the
/// whole honesty rule exists to prevent.
#[utoipa::path(
    post,
    path = "/segments/preview",
    tag = "segments",
    request_body = PreviewRequest,
    responses(
        (status = 200, description = "The count and its provenance", body = SegmentCountView),
        (status = 422, description = "The filter was refused"),
    ),
)]
async fn preview_segment(
    State(state): State<AppState>,
    scoped: Scoped,
    ValidJson(body): ValidJson<PreviewRequest>,
) -> Result<Json<SegmentCountView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let node = parse_filter(body.filter)?;
    let limit = body.limit.unwrap_or(PREVIEW_COUNT_LIMIT);
    let count = SegmentService::new(state.ctx.clone())
        .preview(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &node,
            limit,
        )
        .await
        .map_err(map_error)?;
    Ok(Json(SegmentCountView {
        object: "segment_count",
        segment_id: None,
        count: SegmentCount::new(count, limit, Some(state.ctx.now())),
    }))
}

/// Recount a saved segment.
///
/// Stores the result only when it was exact — see the service note: the
/// `segment.count_source` column admits `exact`, `planner_estimate` and `hll`,
/// and a truncated real count is none of those, so it is reported and not
/// cached rather than cached under a label that would misdescribe it.
#[utoipa::path(
    post,
    path = "/segments/{id}/count",
    tag = "segments",
    params(("id" = String, Path, description = "The segment id"), CountQuery),
    responses(
        (status = 200, description = "The count and its provenance", body = SegmentCountView),
        (status = 404, description = "No such segment here"),
    ),
)]
async fn count_segment(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<SegmentId>,
    Query(query): Query<CountQuery>,
) -> Result<Json<SegmentCountView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut errors = ValidationErrors::new();
    check_limit(&mut errors, query.limit);
    errors.into_result()?;
    let limit = query.limit.unwrap_or(PREVIEW_COUNT_LIMIT);
    let (row, count) = SegmentService::new(state.ctx.clone())
        .refresh_count(&scoped.tenant.scope, scoped.tenant.workspace_id, id, limit)
        .await
        .map_err(map_error)?;
    Ok(Json(SegmentCountView {
        object: "segment_count",
        segment_id: Some(row.id),
        count: SegmentCount::new(
            count,
            limit,
            row.counted_at.or_else(|| Some(state.ctx.now())),
        ),
    }))
}

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Parse a request's `filter` member into a tree.
///
/// Serde failure is `422` at `/filter` with serde's own message, which names
/// the member it choked on — a caller who is told only "invalid filter" has to
/// bisect their own request to find out where.
fn parse_filter(value: serde_json::Value) -> Result<FilterNode, ApiError> {
    serde_json::from_value(value)
        .map_err(|error| ApiError::field("/filter", "invalid_filter", error.to_string()))
}

/// The filter compiler's refusals, as problem documents.
///
/// The two bound violations get the dedicated `422 filter_too_complex` and say
/// what the bounds are; everything else is a field error at the pointer the
/// error names, so the builder can highlight the offending row.
pub(crate) fn filter_error(error: &FilterError) -> ApiError {
    match error {
        FilterError::TooDeep | FilterError::TooManyConditions => ApiError::with_detail(
            ErrorCode::FilterTooComplex,
            format!(
                "{error}. The bounds are depth {MAX_FILTER_DEPTH} and \
                 {MAX_FILTER_CONDITIONS} conditions — stated so a builder can design \
                 around them, rather than accepted and run slowly."
            ),
        ),
        other => ApiError::field(other.pointer(), "invalid_filter", other.to_string()),
    }
}

/// Map the service's failures onto the catalogue.
pub(crate) fn map_error(error: SegmentError) -> ApiError {
    match error {
        SegmentError::Db(inner) => ApiError::from(inner),
        SegmentError::NotFound => ApiError::new(ErrorCode::NotFound),
        SegmentError::Filter(inner) => filter_error(&inner),
        SegmentError::CorruptFilter(_) => ApiError::with_detail(
            ErrorCode::InternalError,
            "a stored filter can no longer be parsed; it is not being treated as \
             `match everything`",
        )
        .with_source(error),
        SegmentError::TypeChangeUnsafe { field_type, sample } => {
            let mut problem = ApiError::with_detail(
                ErrorCode::TypeChangeUnsafe,
                format!(
                    "at least {} stored value(s) do not cast to `{field_type}`; up to {} are \
                     listed so the change can be corrected rather than guessed at",
                    sample.len(),
                    TYPE_CHANGE_SAMPLE
                ),
            );
            for value in sample {
                problem = problem.with_field_error(tp_domain::FieldError::new(
                    "/type",
                    "uncastable_value",
                    value,
                ));
            }
            problem
        }
        SegmentError::SystemLabel => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "a system label cannot be deleted. It can be renamed and recoloured; the \
             nine built-ins are what reporting and the agent guardrails branch on.",
        ),
        SegmentError::LabelDescriptionRequired => ApiError::with_detail(
            ErrorCode::LabelDescriptionRequired,
            "`ai_auto_apply` turns this label over to the reply classifier, which reads \
             `description` as its definition. Supply one in the same call, or leave \
             auto-apply off.",
        )
        .with_field_error(tp_domain::FieldError::new(
            "/description",
            "required",
            "an auto-applied label needs a description the model can read",
        )),
        SegmentError::BadReassignTarget => ApiError::field(
            "/reassign_to",
            "invalid_reference",
            "the reassignment target must be a different, live label in this workspace",
        ),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Attribution and ownership
// ─────────────────────────────────────────────────────────────────────────────

/// `visibility = 'private'`, per `segment_visibility_chk`.
const PRIVATE: &str = "private";
/// `visibility = 'workspace'`, per `segment_visibility_chk`.
const WORKSPACE: &str = "workspace";

/// The person who made this segment, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and `segment.created_by_user_id` is `references app_user
/// (id)` (`migrations/0092_lead_list_segment.sql:72`).
///
/// This column is more than authorship here, which is why it is worth a note of
/// its own: `visibility = 'private'` is private **to whoever this names**. Filling
/// it from the credential did not merely mislabel the author — it created a
/// private segment *belonging to the key's minter*: a saved filter that shows up
/// as theirs, that they did not write, and that anyone holding the key can
/// rewrite. [`visibility_for`] is the other half of the answer.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

/// The visibility to store, given who is asking.
///
/// **A `private` segment is private to a person, so it needs one.** `owner` is
/// [`acting_person`]'s answer, so it is `None` exactly when an API key is
/// acting:
///
/// - a **session** is unchanged in every case, including the `private` default
///   when the request omits `visibility`;
/// - a **key** that omits `visibility` gets `workspace`, because a private
///   segment with a null owner is private to nobody;
/// - a **key** that asks for `private` is refused `422
///   visibility_needs_a_person`, rather than being silently given `workspace`.
///   Silently widening the visibility of a saved filter is the kind of surprise
///   that is discovered by a colleague reading it.
///
/// This narrows what an API key may do on `POST /segments`, and it is stated in
/// this module's docs, on the handler, and in that route's OpenAPI `422`.
fn visibility_for(owner: Option<UserId>, requested: Option<&str>) -> Result<&str, ApiError> {
    // The request body is validated against `VISIBILITIES` before it reaches
    // here, so `requested` is `private`, `workspace` or absent.
    let visibility = requested.unwrap_or(if owner.is_some() { PRIVATE } else { WORKSPACE });
    if visibility == PRIVATE && owner.is_none() {
        return Err(ApiError::field(
            "/visibility",
            "visibility_needs_a_person",
            "a `private` segment is private to the person who made it, and an API key is not a \
             person — its `created_by_user_id` is null, so there would be nobody for the segment \
             to be private to. Create it with `\"visibility\": \"workspace\"`, or create it from \
             a signed-in session.",
        ));
    }
    Ok(visibility)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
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
    fn a_key_saves_a_segment_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `segment.created_by_user_id` claims — and,
        // through `visibility`, who the segment belongs to.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right to be"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key is not a person, so `created_by_user_id` stays null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually saved it"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn a_key_cannot_create_a_segment_that_is_private_to_nobody() {
        let ana = Some(UserId::new());

        // A session is untouched, default included.
        assert_eq!(
            visibility_for(ana, None).expect("a session may create a private segment"),
            PRIVATE,
            "the session default is still `private`; changing it was not the fix"
        );
        assert_eq!(
            visibility_for(ana, Some(PRIVATE)).expect("explicitly private is fine"),
            PRIVATE
        );
        assert_eq!(
            visibility_for(ana, Some(WORKSPACE)).expect("workspace is fine"),
            WORKSPACE
        );

        // A key gets `workspace` when it says nothing, because a private
        // segment owned by nobody is private to nobody.
        assert_eq!(
            visibility_for(None, None).expect("a key may create a workspace segment"),
            WORKSPACE,
            "a key that omits `visibility` must not fall into the private default"
        );
        assert_eq!(
            visibility_for(None, Some(WORKSPACE)).expect("explicitly workspace is fine"),
            WORKSPACE
        );

        // And is refused rather than silently widened when it asks for private.
        let refused = visibility_for(None, Some(PRIVATE))
            .expect_err("a key asking for a private segment must be refused");
        assert_eq!(refused.code(), ErrorCode::ValidationFailed);
        assert_eq!(
            refused
                .field_errors()
                .first()
                .map(|error| error.code)
                .expect("the refusal names the field"),
            "visibility_needs_a_person",
            "the refusal must say why, not just that"
        );
    }

    #[test]
    fn the_two_visibilities_are_the_ones_the_check_constraint_admits() {
        // `visibility_for` branches on these two by name. If a third is ever
        // added, both branches and `segment_visibility_chk` have to be revisited
        // together, and this is what stops that being noticed in production.
        assert_eq!(
            VISIBILITIES,
            &[PRIVATE, WORKSPACE],
            "a new visibility needs a decision about whether a key may create it"
        );
    }

    /// A fixed instant. Nothing here reads a clock: reaching for the wall clock
    /// in shipping code is banned, and a test that needs "some time" does not
    /// need "now".
    fn fixed_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .expect("a literal timestamp")
            .with_timezone(&Utc)
    }

    fn create(filter: serde_json::Value) -> CreateSegmentRequest {
        CreateSegmentRequest {
            name: "High-fit prospects".to_owned(),
            description: None,
            filter,
            visibility: None,
        }
    }

    #[test]
    fn a_name_outside_the_column_bound_is_refused_before_the_database_sees_it() {
        let mut request = create(serde_json::json!({"field": "title", "op": "is_null"}));
        request.name = "  ".to_owned();
        assert!(request.validate().is_err());
        request.name = "n".repeat(201);
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_filter_that_is_not_an_object_is_a_field_error_not_a_parse_failure() {
        let request = create(serde_json::json!(["field", "title"]));
        let error = request.validate().expect_err("an array is not a filter");
        assert!(error.to_string().contains("filter"));
    }

    #[test]
    fn an_unknown_visibility_is_refused_rather_than_silently_defaulted() {
        let mut request = create(serde_json::json!({"field": "title", "op": "is_null"}));
        request.visibility = Some("public".to_owned());
        assert!(request.validate().is_err());
        request.visibility = Some("workspace".to_owned());
        assert!(request.validate().is_ok());
    }

    #[test]
    fn a_preview_ceiling_is_bounded_because_the_ceiling_is_the_cost() {
        let over = PreviewRequest {
            filter: serde_json::json!({"field": "title", "op": "is_null"}),
            limit: Some(1_000_001),
        };
        assert!(over.validate().is_err());
        let zero = PreviewRequest {
            filter: serde_json::json!({"field": "title", "op": "is_null"}),
            limit: Some(0),
        };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn the_bound_violations_get_the_dedicated_code_and_name_the_bounds() {
        let problem = filter_error(&FilterError::TooDeep);
        let json = problem.to_problem_json();
        assert_eq!(json["code"], "filter_too_complex");
        assert!(
            json["detail"]
                .as_str()
                .is_some_and(|text| text.contains("depth 4") && text.contains("50 conditions")),
            "a bound the caller cannot read is not a bound they can design around"
        );
    }

    #[test]
    fn an_unknown_field_points_at_the_filter_rather_than_being_too_complex() {
        let problem = filter_error(&FilterError::UnknownField("astrology_sign".to_owned()));
        let json = problem.to_problem_json();
        assert_eq!(json["code"], "validation_failed");
        assert_eq!(json["errors"][0]["pointer"], "/filter");
    }

    #[test]
    fn an_unsafe_type_change_carries_the_offending_values() {
        let problem = map_error(SegmentError::TypeChangeUnsafe {
            field_type: "number".to_owned(),
            sample: vec!["eighty-two".to_owned(), "n/a".to_owned()],
        });
        let json = problem.to_problem_json();
        assert_eq!(json["code"], "type_change_unsafe");
        assert_eq!(json["errors"].as_array().map(Vec::len), Some(2));
        assert_eq!(json["errors"][0]["detail"], "eighty-two");
    }

    #[test]
    fn a_cached_count_is_never_reported_as_a_floor() {
        // The service refuses to cache a truncated count, so anything on the
        // row is a whole number. If that ever changes, this is the assertion
        // that has to change with it.
        let row = SegmentRow {
            id: SegmentId::new(),
            workspace_id: WorkspaceId::new(),
            name: "s".to_owned(),
            description: None,
            entity: "lead".to_owned(),
            filter: serde_json::json!({}),
            visibility: "private".to_owned(),
            cached_count: Some(1_234),
            count_is_estimate: false,
            count_source: Some("exact".to_owned()),
            counted_at: None,
            created_by_user_id: None,
            created_at: fixed_time(),
            updated_at: fixed_time(),
        };
        let view = SegmentCount::cached(&row).expect("a cached count");
        assert!(!view.at_least);
        assert_eq!(view.count_source, "exact");
    }
}
