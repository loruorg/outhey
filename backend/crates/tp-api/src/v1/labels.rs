//! `lead_labels` — the classification vocabulary (design-api.md §4.11.7).
//!
//! The paths are `/lead_labels`, not `/labels`: SPEC.md §3.2 keeps `tag` and
//! `lead_label` as different things, and a shorter path here would have made
//! them look like the same one. A tag is free-form metadata on a list or a
//! mailbox; a label is the state a lead is in, it has a polarity, and reporting
//! and the agent guardrails branch on it.
//!
//! # Polarity is immutable
//!
//! Fixed at creation. `PATCH` names the member only to refuse it: a client that
//! flips a label from `positive` to `negative` would silently rewrite every
//! historical reply rate that label ever fed, and answering `200` while
//! ignoring the member is worse than answering `422`.
//!
//! # Deleting a label moves what pointed at it
//!
//! `DELETE /lead_labels/{id}?reassign_to=…` moves every lead and thread onto
//! the target first, in one transaction; without `reassign_to` they become
//! unlabelled. Either way the response says how many moved, because "deleted"
//! on its own is how a tidy-up becomes an incident.
//!
//! # Not implemented here
//!
//! The nine system labels of §4.11.7 (`interested`, `meeting_booked`, …) have a
//! column, a check constraint and a unique index, and **nothing in this repo
//! ever creates them** — no seeding runs at workspace bootstrap. So `is_system`
//! is `false` for every row a fresh instance has, and the "system labels cannot
//! be deleted" rule is enforced but never triggered. The seeding belongs with
//! workspace bootstrap, which this module does not own; it is called out rather
//! than faked with labels invented at read time.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::segment::{MIN_LABEL_DESCRIPTION, SegmentService};
use tp_db::repo::lead_label::{LeadLabelRow, POLARITIES};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{LeadLabelId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::ApiError;
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::segments::map_error;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_labels, create_label))
        .routes(routes!(get_label, patch_label, delete_label))
        .routes(routes!(recount_label))
}

/// The `lead_label` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LeadLabelView {
    /// Always `"lead_label"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: LeadLabelId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace, case-insensitively.
    pub name: String,
    /// The AI-readable definition the reply classifier consumes.
    pub description: Option<String>,
    /// `positive` | `neutral` | `negative`. **Fixed at creation.**
    pub polarity: String,
    /// Whether this is one of the nine built-ins.
    pub is_system: bool,
    /// Which built-in, when it is one.
    pub system_key: Option<String>,
    /// Whether the classifier may apply it unprompted.
    pub ai_auto_apply: bool,
    /// `#rrggbb`.
    pub color: Option<String>,
    /// Sort position in the picker.
    pub display_order: i32,
    /// The cached membership count. Exact when `counted_at` is set — a label's
    /// membership is a `count(*)` over one index, so there is no estimate path
    /// here.
    pub lead_count: i64,
    /// When that count was taken. `null` means it has never been counted, which
    /// is different from "zero".
    pub counted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl LeadLabelView {
    fn new(row: &LeadLabelRow) -> Self {
        Self {
            object: "lead_label",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            description: row.description.clone(),
            polarity: row.polarity.clone(),
            is_system: row.is_system,
            system_key: row.system_key.clone(),
            ai_auto_apply: row.ai_auto_apply,
            color: row.color.clone(),
            display_order: row.display_order,
            lead_count: row.lead_count,
            counted_at: row.counted_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /lead_labels`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateLabelRequest {
    /// Display name, 1–100 characters.
    pub name: String,
    /// The definition the classifier reads. Required when `ai_auto_apply`.
    pub description: Option<String>,
    /// `positive` | `neutral` | `negative`. Required, and it never changes.
    pub polarity: String,
    /// `#rrggbb`, lowercase.
    pub color: Option<String>,
    /// Let the reply classifier apply this label unprompted.
    pub ai_auto_apply: Option<bool>,
    /// Sort position, 0–1000. Defaults to 100.
    pub display_order: Option<i32>,
}

impl Validate for CreateLabelRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        check_name(&mut errors, &self.name);
        if !POLARITIES.contains(&self.polarity.as_str()) {
            errors.field(
                "/polarity",
                "invalid_enum_value",
                format!(
                    "polarity is one of {POLARITIES:?}, and it is fixed at creation: \
                     reporting and the agent guardrails branch on it"
                ),
            );
        }
        check_description(&mut errors, self.description.as_deref());
        check_color(&mut errors, self.color.as_deref());
        check_display_order(&mut errors, self.display_order);
        if self.ai_auto_apply.unwrap_or(false)
            && self
                .description
                .as_deref()
                .is_none_or(|text| text.trim().chars().count() < MIN_LABEL_DESCRIPTION)
        {
            errors.field(
                "/description",
                "required",
                format!(
                    "an auto-applied label needs a description of at least \
                     {MIN_LABEL_DESCRIPTION} characters — the classifier reads it as the \
                     definition of the label, and without one it invents one"
                ),
            );
        }
        errors.into_result()
    }
}

/// `PATCH /lead_labels/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchLabelRequest {
    /// New name.
    pub name: Option<String>,
    /// New description.
    pub description: Option<String>,
    /// Turn auto-apply on or off.
    pub ai_auto_apply: Option<bool>,
    /// New colour.
    pub color: Option<String>,
    /// New sort position.
    pub display_order: Option<i32>,
    /// Present so a client that tries to change polarity is told it cannot,
    /// rather than getting a `200` and no change.
    pub polarity: Option<String>,
}

impl Validate for PatchLabelRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.polarity.is_some() {
            errors.field(
                "/polarity",
                "immutable",
                "polarity is fixed at creation. Changing it would silently rewrite every \
                 reply rate and every agent guardrail decision this label has ever fed. \
                 Create a new label and move the leads onto it.",
            );
        }
        if let Some(name) = self.name.as_deref() {
            check_name(&mut errors, name);
        }
        check_description(&mut errors, self.description.as_deref());
        check_color(&mut errors, self.color.as_deref());
        check_display_order(&mut errors, self.display_order);
        errors.into_result()
    }
}

fn check_name(errors: &mut ValidationErrors, name: &str) {
    let length = name.trim().chars().count();
    if !(1..=100).contains(&length) {
        errors.field(
            "/name",
            "invalid_length",
            "a label name is 1–100 characters",
        );
    }
}

fn check_description(errors: &mut ValidationErrors, description: Option<&str>) {
    if description.is_some_and(|text| text.chars().count() > 2_000) {
        errors.field(
            "/description",
            "invalid_length",
            "a label description is at most 2,000 characters",
        );
    }
}

/// `lead_label_color_chk` is `^#[0-9a-f]{6}$` — lowercase, six digits, no
/// shorthand. Checked here so a malformed colour is a field error rather than a
/// constraint violation surfacing as a 500.
fn check_color(errors: &mut ValidationErrors, color: Option<&str>) {
    let Some(value) = color else { return };
    let legal = value.len() == 7
        && value.starts_with('#')
        && value.get(1..).is_some_and(|body| {
            body.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        });
    if !legal {
        errors.field(
            "/color",
            "invalid_format",
            "a colour is `#rrggbb`, lowercase — no shorthand and no uppercase, so two \
             rows never disagree about the same colour",
        );
    }
}

fn check_display_order(errors: &mut ValidationErrors, display_order: Option<i32>) {
    if let Some(value) = display_order
        && !(0..=1_000).contains(&value)
    {
        errors.field("/display_order", "out_of_range", "display order is 0–1000");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort a label listing accepts — the order the picker renders.
const SORT: &str = "display_order";

/// The labels in this workspace.
#[utoipa::path(
    get,
    path = "/lead_labels",
    tag = "lead_labels",
    responses(
        (status = 200, description = "A page of labels"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_labels(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
) -> Result<Json<ListResponse<LeadLabelView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        let order = cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())?;
        Some((order, LeadLabelId::from_uuid(cursor.id)))
    });

    let rows = SegmentService::new(state.ctx.clone())
        .list_labels(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<LeadLabelView> = rows.iter().map(LeadLabelView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::from(view.display_order)],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// Create a label.
#[utoipa::path(
    post,
    path = "/lead_labels",
    tag = "lead_labels",
    request_body = CreateLabelRequest,
    responses(
        (status = 201, description = "The label", body = LeadLabelView),
        (status = 409, description = "That name is taken"),
        (status = 422, description = "An unknown polarity, or auto-apply with no description"),
    ),
)]
async fn create_label(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<CreateLabelRequest>,
) -> Result<(StatusCode, Json<LeadLabelView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let row = SegmentService::new(state.ctx.clone())
        .create_label(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            body.name.trim(),
            body.description.as_deref().map(str::trim),
            &body.polarity,
            body.color.as_deref(),
            body.ai_auto_apply.unwrap_or(false),
            body.display_order.unwrap_or(100),
        )
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(LeadLabelView::new(&row))))
}

/// One label.
#[utoipa::path(
    get,
    path = "/lead_labels/{id}",
    tag = "lead_labels",
    params(("id" = String, Path, description = "The label id")),
    responses(
        (status = 200, description = "The label", body = LeadLabelView),
        (status = 404, description = "No such label here"),
    ),
)]
async fn get_label(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<LeadLabelId>,
) -> Result<Json<LeadLabelView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = SegmentService::new(state.ctx.clone())
        .find_label(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(LeadLabelView::new(&row)))
}

/// Rename, recolour, or change a label's auto-apply setting.
///
/// System labels reach this endpoint like any other: §4.11.7 says they "can be
/// renamed and recoloured", and only deletion is refused.
#[utoipa::path(
    patch,
    path = "/lead_labels/{id}",
    tag = "lead_labels",
    params(("id" = String, Path, description = "The label id")),
    request_body = PatchLabelRequest,
    responses(
        (status = 200, description = "The label", body = LeadLabelView),
        (status = 404, description = "No such label here"),
        (status = 422, description = "An attempt to change polarity, or auto-apply with no description"),
    ),
)]
async fn patch_label(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadLabelId>,
    ValidJson(body): ValidJson<PatchLabelRequest>,
) -> Result<Json<LeadLabelView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let row = SegmentService::new(state.ctx.clone())
        .update_label(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.name.as_deref().map(str::trim),
            body.description.as_deref().map(str::trim),
            body.ai_auto_apply,
            body.color.as_deref(),
            body.display_order,
        )
        .await
        .map_err(map_error)?;
    Ok(Json(LeadLabelView::new(&row)))
}

/// Query parameters for `DELETE /lead_labels/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeleteLabelQuery {
    /// Move every lead and thread onto this label instead of unlabelling them.
    #[param(value_type = Option<String>, format = Uuid)]
    pub reassign_to: Option<LeadLabelId>,
}

/// What a delete moved.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LabelDeletedView {
    /// Always `"lead_label_deleted"`.
    pub object: &'static str,
    /// Leads moved off the deleted label.
    pub leads_moved: u64,
    /// Threads moved off it.
    pub threads_moved: u64,
    /// Where they went. `null` means they are now unlabelled.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub reassigned_to: Option<LeadLabelId>,
}

/// Delete a label, moving what pointed at it first.
#[utoipa::path(
    delete,
    path = "/lead_labels/{id}",
    tag = "lead_labels",
    params(("id" = String, Path, description = "The label id"), DeleteLabelQuery),
    responses(
        (status = 200, description = "Deleted, with what moved", body = LabelDeletedView),
        (status = 404, description = "No such label here"),
        (status = 409, description = "A system label cannot be deleted"),
        (status = 422, description = "The reassignment target is not usable"),
    ),
)]
async fn delete_label(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadLabelId>,
    Query(query): Query<DeleteLabelQuery>,
) -> Result<Json<LabelDeletedView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let moved = SegmentService::new(state.ctx.clone())
        .delete_label(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.reassign_to,
        )
        .await
        .map_err(map_error)?;
    // A body rather than `204`: how many leads just became unlabelled is the
    // one fact worth having after this call, and a `204` cannot carry it.
    Ok(Json(LabelDeletedView {
        object: "lead_label_deleted",
        leads_moved: moved.leads_moved,
        threads_moved: moved.threads_moved,
        reassigned_to: moved.reassigned_to,
    }))
}

/// Recount a label's leads.
///
/// Exact, always: a `count(*)` over `lead_label_idx`. The cached number on the
/// row exists so a picker can render without a count per label, not because the
/// count is expensive.
#[utoipa::path(
    post,
    path = "/lead_labels/{id}/count",
    tag = "lead_labels",
    params(("id" = String, Path, description = "The label id")),
    responses(
        (status = 200, description = "The label with a fresh count", body = LeadLabelView),
        (status = 404, description = "No such label here"),
    ),
)]
async fn recount_label(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadLabelId>,
) -> Result<Json<LeadLabelView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = SegmentService::new(state.ctx.clone())
        .refresh_label_count(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(LeadLabelView::new(&row)))
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn create() -> CreateLabelRequest {
        CreateLabelRequest {
            name: "Interested".to_owned(),
            description: None,
            polarity: "positive".to_owned(),
            color: None,
            ai_auto_apply: None,
            display_order: None,
        }
    }

    #[test]
    fn polarity_is_required_and_closed() {
        let mut request = create();
        assert!(request.validate().is_ok());
        request.polarity = "great".to_owned();
        let error = request.validate().expect_err("unknown polarity");
        assert!(error.to_string().contains("polarity"));
    }

    #[test]
    fn changing_polarity_is_refused_out_loud_rather_than_ignored() {
        let request = PatchLabelRequest {
            name: None,
            description: None,
            ai_auto_apply: None,
            color: None,
            display_order: None,
            polarity: Some("negative".to_owned()),
        };
        let error = request.validate().expect_err("polarity is immutable");
        assert!(error.to_string().contains("fixed at creation"));
    }

    #[test]
    fn auto_apply_without_a_definition_is_refused_at_the_edge() {
        let mut request = create();
        request.ai_auto_apply = Some(true);
        assert!(request.validate().is_err());
        request.description = Some("short".to_owned());
        assert!(
            request.validate().is_err(),
            "under the floor the check constraint enforces"
        );
        request.description = Some("The reply asks for a call or a price.".to_owned());
        assert!(request.validate().is_ok());
    }

    #[test]
    fn a_colour_must_be_the_exact_shape_the_column_admits() {
        let mut request = create();
        for bad in ["#ABCDEF", "#abc", "abcdef", "#abcdefg", "#ghijkl"] {
            request.color = Some(bad.to_owned());
            assert!(request.validate().is_err(), "{bad} should be refused");
        }
        request.color = Some("#1a2b3c".to_owned());
        assert!(request.validate().is_ok());
    }

    #[test]
    fn a_name_outside_the_column_bound_is_refused_before_the_database_sees_it() {
        let mut request = create();
        request.name = " ".to_owned();
        assert!(request.validate().is_err());
        request.name = "n".repeat(101);
        assert!(request.validate().is_err());
    }
}
