//! `custom_fields` — the declared columns of the lead grid (design-api.md
//! §4.11.7).
//!
//! # This module declares fields; it does not store values
//!
//! A custom field's **value** is a string inside `lead.custom` and is read and
//! written through the lead object: `GET /leads/{id}` returns
//! `custom_fields: {icp_score: "82"}`, and `POST`/`PATCH /leads` write it. There
//! is deliberately no `PUT /custom_fields/{id}/values/{lead_id}` here. A second
//! way to write the same byte is a second thing to keep consistent, and the
//! product has already paid for that mistake elsewhere.
//!
//! What lives here is the *definition*: what the key means, what type it is,
//! what a `select` may hold. Values stay strings on the wire even for typed
//! fields, exactly as §4.11.1 requires, so an unmapped CSV column is never
//! lossy.
//!
//! # A type change is checked against the data, not assumed
//!
//! `PATCH` with a new `type` reads every stored value for that key and refuses
//! with `422 type_change_unsafe` — carrying a sample of the offending values —
//! if any would stop casting. "This might lose data, are you sure?" is not a
//! check; it is a shrug with a confirm button on it.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::segment::SegmentService;
use tp_db::repo::custom_field::{CustomFieldRow, FIELD_TYPES};
use tp_db::repo::segment::is_custom_field_key;
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{CustomFieldId, WorkspaceId};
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
        .routes(routes!(list_fields, create_field))
        .routes(routes!(get_field, patch_field, delete_field))
}

/// The `custom_field` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CustomFieldView {
    /// Always `"custom_field"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: CustomFieldId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The key inside `lead.custom`. **Immutable** — renaming it would orphan
    /// every stored value and every template that references it.
    pub key: String,
    /// Display label.
    pub label: String,
    /// `text` | `number` | `date` | `boolean` | `select` | `url` | `email`.
    #[serde(rename = "type")]
    pub field_type: String,
    /// How the column is filled: `manual` | `provider` | `ai` | `formula` |
    /// `lookup`. Only `manual` can be created through this endpoint.
    pub kind: String,
    /// The option set, for `select`.
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
    /// The value applied when nothing is supplied.
    #[serde(rename = "default")]
    pub default_value: Option<String>,
    /// An import may never overwrite a protected field.
    pub is_protected: bool,
    /// Whether it is archived. An archived key stays reserved: values for it
    /// may still sit inside `lead.custom`, and reusing the key would resurrect
    /// the wrong data.
    pub archived: bool,
    /// When it was archived.
    pub archived_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl CustomFieldView {
    fn new(row: &CustomFieldRow) -> Self {
        Self {
            object: "custom_field",
            id: row.id,
            workspace_id: row.workspace_id,
            key: row.key.clone(),
            label: row.label.clone(),
            field_type: row.field_type.clone(),
            kind: row.kind.clone(),
            options: row.options.clone(),
            default_value: row.default_value.clone(),
            is_protected: row.is_protected,
            archived: row.archived_at.is_some(),
            archived_at: row.archived_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /custom_fields`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateFieldRequest {
    /// `^[a-z][a-z0-9_]{0,63}$`. Immutable once created.
    pub key: String,
    /// Display label, 1–200 characters.
    pub label: String,
    /// One of the seven declared types. Defaults to `text`, which is what an
    /// auto-created key from an unmapped CSV column gets.
    #[serde(rename = "type")]
    pub field_type: Option<String>,
    /// The option set, required and non-empty for `select`.
    pub options: Option<Vec<String>>,
    /// The value applied when nothing is supplied.
    #[serde(rename = "default")]
    pub default_value: Option<String>,
}

impl Validate for CreateFieldRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if !is_custom_field_key(&self.key) {
            errors.field(
                "/key",
                "invalid_format",
                "a custom field key matches ^[a-z][a-z0-9_]{0,63}$ — the same shape the \
                 filter compiler resolves `custom_fields.<key>` against",
            );
        }
        check_label(&mut errors, &self.label);
        let field_type = self.field_type.as_deref().unwrap_or("text");
        check_type(&mut errors, self.field_type.as_deref());
        check_options(&mut errors, field_type, self.options.as_deref(), true);
        errors.into_result()
    }
}

/// `PATCH /custom_fields/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchFieldRequest {
    /// New display label.
    pub label: Option<String>,
    /// A new type. Refused with `422 type_change_unsafe` when a stored value
    /// would stop casting.
    #[serde(rename = "type")]
    pub field_type: Option<String>,
    /// A replacement option set. Narrowing one on a `select` is checked exactly
    /// like a type change.
    pub options: Option<Vec<String>>,
    /// A new default.
    #[serde(rename = "default")]
    pub default_value: Option<String>,
    /// Archive or restore.
    pub archived: Option<bool>,
    /// Present so a client that tries to rename the key learns that it cannot,
    /// instead of getting a `200` and no change.
    pub key: Option<String>,
}

impl Validate for PatchFieldRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.key.is_some() {
            errors.field(
                "/key",
                "immutable",
                "a custom field key cannot be changed: every stored value and every \
                 template that references it is addressed by this key. Create a new \
                 field and migrate the values.",
            );
        }
        if let Some(label) = self.label.as_deref() {
            check_label(&mut errors, label);
        }
        check_type(&mut errors, self.field_type.as_deref());
        // On a PATCH the effective type may be the stored one, which is not
        // visible here — so only the shape of the supplied option set is
        // checked, and the service does the data-aware half.
        if let Some(field_type) = self.field_type.as_deref() {
            check_options(&mut errors, field_type, self.options.as_deref(), true);
        } else {
            check_options(&mut errors, "select", self.options.as_deref(), false);
        }
        errors.into_result()
    }
}

fn check_label(errors: &mut ValidationErrors, label: &str) {
    let length = label.trim().chars().count();
    if !(1..=200).contains(&length) {
        errors.field(
            "/label",
            "invalid_length",
            "a custom field label is 1–200 characters",
        );
    }
}

fn check_type(errors: &mut ValidationErrors, field_type: Option<&str>) {
    if let Some(value) = field_type
        && !FIELD_TYPES.contains(&value)
    {
        errors.field(
            "/type",
            "invalid_enum_value",
            format!("a custom field type is one of {FIELD_TYPES:?}"),
        );
    }
}

/// Option-set rules. `require_for_select` is false on a PATCH that does not
/// name a type, where "no options supplied" simply means "leave them alone".
fn check_options(
    errors: &mut ValidationErrors,
    field_type: &str,
    options: Option<&[String]>,
    require_for_select: bool,
) {
    if let Some(values) = options {
        if values.is_empty() && field_type == "select" {
            errors.field(
                "/options",
                "invalid_length",
                "a `select` field needs at least one option; an empty set is a column \
                 nothing can be set to",
            );
        }
        if values.len() > 500 {
            errors.field(
                "/options",
                "invalid_length",
                "a `select` field holds at most 500 options",
            );
        }
        if values.iter().any(|value| value.trim().is_empty()) {
            errors.field("/options", "invalid_value", "an option cannot be blank");
        }
    } else if field_type == "select" && require_for_select {
        errors.field(
            "/options",
            "required",
            "a `select` field must declare its options",
        );
    }
}

/// Serialize an option list into the JSON array the column stores.
fn options_json(options: Option<&[String]>) -> Option<serde_json::Value> {
    options.map(|values| {
        serde_json::Value::Array(
            values
                .iter()
                .map(|value| serde_json::Value::String(value.clone()))
                .collect(),
        )
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort a custom field listing accepts.
const SORT: &str = "key";

/// Query parameters for `GET /custom_fields`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListFieldsQuery {
    /// Include archived definitions. Off by default: an archived column is one
    /// the operator has already said they do not want to see.
    pub include_archived: Option<bool>,
}

/// The declared custom fields in this workspace.
#[utoipa::path(
    get,
    path = "/custom_fields",
    tag = "custom_fields",
    params(ListFieldsQuery),
    responses(
        (status = 200, description = "A page of custom field definitions"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_fields(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListFieldsQuery>,
) -> Result<Json<ListResponse<CustomFieldView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let include_archived = query.include_archived.unwrap_or(false);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[(
        "include_archived",
        if include_archived { "true" } else { "false" },
    )]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    });

    let rows = SegmentService::new(state.ctx.clone())
        .list_fields(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            include_archived,
            after.as_deref(),
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_error)?;

    let views: Vec<CustomFieldView> = rows.iter().map(CustomFieldView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| {
            (
                vec![serde_json::Value::String(view.key.clone())],
                view.id.as_uuid(),
            )
        },
    )?))
}

/// Declare a custom field.
#[utoipa::path(
    post,
    path = "/custom_fields",
    tag = "custom_fields",
    request_body = CreateFieldRequest,
    responses(
        (status = 201, description = "The definition", body = CustomFieldView),
        (status = 409, description = "That key is already declared, possibly archived"),
        (status = 422, description = "A malformed key, unknown type, or a `select` with no options"),
    ),
)]
async fn create_field(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ValidJson(body): ValidJson<CreateFieldRequest>,
) -> Result<(StatusCode, Json<CustomFieldView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let field_type = body.field_type.as_deref().unwrap_or("text");
    let options = options_json(body.options.as_deref())
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    let row = SegmentService::new(state.ctx.clone())
        .create_field(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &body.key,
            body.label.trim(),
            field_type,
            &options,
            body.default_value.as_deref(),
        )
        .await
        .map_err(map_error)?;
    Ok((StatusCode::CREATED, Json(CustomFieldView::new(&row))))
}

/// One definition.
#[utoipa::path(
    get,
    path = "/custom_fields/{id}",
    tag = "custom_fields",
    params(("id" = String, Path, description = "The custom field id")),
    responses(
        (status = 200, description = "The definition", body = CustomFieldView),
        (status = 404, description = "No such custom field here"),
    ),
)]
async fn get_field(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<CustomFieldId>,
) -> Result<Json<CustomFieldView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let row = SegmentService::new(state.ctx.clone())
        .find_field(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_error)?;
    Ok(Json(CustomFieldView::new(&row)))
}

/// Relabel, retype, re-option or archive a definition.
///
/// A type change is checked against every stored value first. `422
/// type_change_unsafe` carries a sample of the values that would not survive,
/// because "that would lose data" without saying *which* data is not something
/// an operator can act on.
#[utoipa::path(
    patch,
    path = "/custom_fields/{id}",
    tag = "custom_fields",
    params(("id" = String, Path, description = "The custom field id")),
    request_body = PatchFieldRequest,
    responses(
        (status = 200, description = "The definition", body = CustomFieldView),
        (status = 404, description = "No such custom field here"),
        (status = 422, description = "The type change would lose values, which are listed"),
    ),
)]
async fn patch_field(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<CustomFieldId>,
    ValidJson(body): ValidJson<PatchFieldRequest>,
) -> Result<Json<CustomFieldView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let options = options_json(body.options.as_deref());
    let row = SegmentService::new(state.ctx.clone())
        .update_field(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.label.as_deref().map(str::trim),
            body.field_type.as_deref(),
            options.as_ref(),
            body.default_value.as_deref(),
            body.archived,
        )
        .await
        .map_err(map_error)?;
    Ok(Json(CustomFieldView::new(&row)))
}

/// Query parameters for `DELETE /custom_fields/{id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct DeleteFieldQuery {
    /// Also strip the key from every lead's `custom` object.
    ///
    /// **Off by default and irreversible when on.** Dropping the definition
    /// hides the column; dropping the values destroys them, and those are
    /// different decisions.
    pub purge_values: Option<bool>,
}

/// The result of a delete, when values were purged with it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct FieldDeletedView {
    /// Always `"custom_field_deleted"`.
    pub object: &'static str,
    /// How many leads had a value stripped. `0` when `purge_values` was off —
    /// which is the honest report of "the definition went, the data stayed".
    pub values_purged: u64,
}

/// Delete a definition.
#[utoipa::path(
    delete,
    path = "/custom_fields/{id}",
    tag = "custom_fields",
    params(("id" = String, Path, description = "The custom field id"), DeleteFieldQuery),
    responses(
        (status = 200, description = "Deleted, with the number of values purged", body = FieldDeletedView),
        (status = 404, description = "No such custom field here"),
    ),
)]
async fn delete_field(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<CustomFieldId>,
    Query(query): Query<DeleteFieldQuery>,
) -> Result<Json<FieldDeletedView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let purged = SegmentService::new(state.ctx.clone())
        .delete_field(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.purge_values.unwrap_or(false),
        )
        .await
        .map_err(map_error)?;
    // A body rather than `204`: how many rows lost a value is the one fact an
    // operator needs after this call, and a `204` cannot carry it.
    Ok(Json(FieldDeletedView {
        object: "custom_field_deleted",
        values_purged: purged,
    }))
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn create(key: &str) -> CreateFieldRequest {
        CreateFieldRequest {
            key: key.to_owned(),
            label: "ICP score".to_owned(),
            field_type: None,
            options: None,
            default_value: None,
        }
    }

    #[test]
    fn the_key_shape_is_the_one_the_filter_compiler_resolves() {
        // If these two ever disagree, a field can be declared that no filter
        // can reference.
        for key in ["icp_score", "a", "x9_y"] {
            assert!(create(key).validate().is_ok(), "{key} should be legal");
            assert!(is_custom_field_key(key));
        }
        for key in ["ICP", "9lives", "has-dash", "", &"x".repeat(65)] {
            assert!(create(key).validate().is_err(), "{key} should be refused");
            assert!(!is_custom_field_key(key));
        }
    }

    #[test]
    fn a_select_without_options_is_a_column_nothing_can_be_set_to() {
        let mut request = create("tier");
        request.field_type = Some("select".to_owned());
        assert!(request.validate().is_err());
        request.options = Some(vec![]);
        assert!(request.validate().is_err());
        request.options = Some(vec!["A".to_owned(), "B".to_owned()]);
        assert!(request.validate().is_ok());
    }

    #[test]
    fn an_unknown_type_is_refused_rather_than_defaulted_to_text() {
        let mut request = create("icp_score");
        request.field_type = Some("json".to_owned());
        assert!(request.validate().is_err());
    }

    #[test]
    fn renaming_a_key_is_refused_out_loud_rather_than_ignored() {
        // serde would happily drop an unknown member and answer `200`, leaving
        // the caller believing the rename happened.
        let request = PatchFieldRequest {
            label: None,
            field_type: None,
            options: None,
            default_value: None,
            archived: None,
            key: Some("new_key".to_owned()),
        };
        let error = request.validate().expect_err("a key cannot be renamed");
        assert!(error.to_string().contains("key"));
    }

    #[test]
    fn a_patch_that_only_archives_needs_nothing_else() {
        let request = PatchFieldRequest {
            label: None,
            field_type: None,
            options: None,
            default_value: None,
            archived: Some(true),
            key: None,
        };
        assert!(request.validate().is_ok());
    }

    #[test]
    fn options_become_a_json_array_of_strings() {
        let json = options_json(Some(&["A".to_owned(), "B".to_owned()])).expect("some options");
        assert_eq!(json, serde_json::json!(["A", "B"]));
        assert!(options_json(None).is_none());
    }
}
