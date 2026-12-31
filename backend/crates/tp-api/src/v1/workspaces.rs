//! `workspaces` endpoints.
//!
//! Every route below `/workspaces/{workspace_id}` takes the tenancy extractor,
//! so the workspace in the path has been turned into a
//! `tp_db::WorkspaceScope` — with membership verified — before the handler
//! body runs. A route here cannot reach a repository without one; that is the
//! point of the extractor being in the signature rather than in a layer.
//!
//! `GET /workspaces` and `POST /workspaces` are the two exceptions, and both
//! are honest about it: the list is the caller's own memberships, read on a
//! user-scoped connection, and the create mints its own id.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::workspace::{WorkspaceChange, WorkspaceService};
use tp_domain::auth::Role;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{UserId, WorkspaceGroupId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::Idempotent;
use crate::middleware::auth::{Authenticated, Guarded};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_workspaces, create_workspace))
        .routes(routes!(get_workspace, patch_workspace, delete_workspace))
        .routes(routes!(cancel_deletion))
        .routes(routes!(transfer_ownership))
}

/// The `workspace` object (design-api.md §4.3.1).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WorkspaceView {
    /// Always `"workspace"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: WorkspaceId,
    /// Display name.
    pub name: String,
    /// Instance-unique, used in white-label URLs.
    pub slug: String,
    /// IANA zone.
    pub timezone: String,
    /// Two-letter language.
    pub language: String,
    /// The agency group, when there is one.
    #[schema(value_type = String, format = Uuid)]
    pub group_id: Option<WorkspaceGroupId>,
    /// The owner. `member` is authoritative; this column is kept in step by a
    /// trigger.
    #[schema(value_type = String, format = Uuid)]
    pub owner_user_id: UserId,
    /// Default deal value, in minor units.
    pub default_opportunity_value_amount: i64,
    /// ISO 4217, lowercase.
    pub default_opportunity_currency: String,
    /// How many live members it has.
    pub member_count: Option<i64>,
    /// When the hard delete happens, if one is scheduled.
    pub scheduled_deletion_at: Option<DateTime<Utc>>,
    /// The billing tier key.
    pub plan_key: String,
    /// Whether this instance has billing switched on at all.
    pub billing_enabled: bool,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl WorkspaceView {
    fn new(
        row: &tp_db::repo::workspace::WorkspaceRow,
        member_count: Option<i64>,
        billing_enabled: bool,
    ) -> Self {
        Self {
            object: "workspace",
            id: row.id,
            name: row.name.clone(),
            slug: row.slug.clone(),
            timezone: row.timezone.clone(),
            language: row.language.clone(),
            group_id: row.group_id,
            owner_user_id: row.owner_user_id,
            default_opportunity_value_amount: row.default_opportunity_value_amount,
            default_opportunity_currency: row.default_opportunity_currency.clone(),
            member_count,
            scheduled_deletion_at: row.scheduled_deletion_at,
            plan_key: row.plan_key.clone(),
            billing_enabled,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A list of workspaces.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WorkspaceListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, with the caller's role in each.
    pub data: Vec<WorkspaceWithRole>,
}

/// A workspace and the caller's role in it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WorkspaceWithRole {
    /// The workspace.
    #[serde(flatten)]
    pub workspace: WorkspaceView,
    /// The caller's effective role.
    #[schema(value_type = String)]
    pub role: Role,
}

/// The workspaces the caller belongs to.
#[utoipa::path(
    get,
    path = "/workspaces",
    tag = "workspaces",
    responses((status = 200, description = "Workspaces", body = WorkspaceListResponse)),
)]
async fn list_workspaces(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<WorkspaceListResponse>, ApiError> {
    let session = auth.session()?;
    let billing = state.ctx.billing_enabled();
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_for_user(session.user_id, 200)
        .await?;
    Ok(Json(WorkspaceListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|(row, role, _)| WorkspaceWithRole {
                workspace: WorkspaceView::new(&row, None, billing),
                role,
            })
            .collect(),
    }))
}

/// `POST /workspaces`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateWorkspaceRequest {
    /// Display name. The slug is derived from it.
    pub name: String,
    /// IANA zone. Defaults to the instance's.
    pub timezone: Option<String>,
}

/// Create a workspace, with the caller as its owner.
#[utoipa::path(
    post,
    path = "/workspaces",
    tag = "workspaces",
    request_body = CreateWorkspaceRequest,
    responses(
        (status = 201, description = "Created", body = WorkspaceView),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn create_workspace(
    State(state): State<AppState>,
    auth: Guarded,
    ReqJson(body): ReqJson<CreateWorkspaceRequest>,
) -> Result<(StatusCode, Json<WorkspaceView>), ApiError> {
    let session = auth.session()?;
    let row = WorkspaceService::new(state.ctx.clone())
        .create(
            session.user_id,
            &session.user_email,
            &body.name,
            body.timezone.as_deref(),
            &auth.client.meta(),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(WorkspaceView::new(
            &row,
            Some(1),
            state.ctx.billing_enabled(),
        )),
    ))
}

/// Read one workspace.
#[utoipa::path(
    get,
    path = "/workspaces/{workspace_id}",
    tag = "workspaces",
    params(("workspace_id" = String, Path, description = "The workspace")),
    responses(
        (status = 200, description = "The workspace", body = WorkspaceView),
        (status = 404, description = "No such workspace, or not yours"),
    ),
)]
async fn get_workspace(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<WorkspaceView>, ApiError> {
    let service = WorkspaceService::new(state.ctx.clone());
    let row = service.get(&scoped.tenant).await?;
    let members = service.member_count(&scoped.tenant).await?;
    Ok(Json(WorkspaceView::new(
        &row,
        Some(members),
        state.ctx.billing_enabled(),
    )))
}

/// `PATCH /workspaces/{workspace_id}`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchWorkspaceRequest {
    /// Display name.
    pub name: Option<String>,
    /// IANA zone.
    pub timezone: Option<String>,
    /// Two-letter language.
    pub language: Option<String>,
    /// Default deal value, in minor units.
    pub default_opportunity_value_amount: Option<i64>,
    /// ISO 4217, lowercase.
    pub default_opportunity_currency: Option<String>,
}

/// Update a workspace. Admin or owner.
#[utoipa::path(
    patch,
    path = "/workspaces/{workspace_id}",
    tag = "workspaces",
    params(("workspace_id" = String, Path, description = "The workspace")),
    request_body = PatchWorkspaceRequest,
    responses(
        (status = 200, description = "Updated", body = WorkspaceView),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn patch_workspace(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<PatchWorkspaceRequest>,
) -> Result<Json<WorkspaceView>, ApiError> {
    let row = WorkspaceService::new(state.ctx.clone())
        .update(
            &scoped.tenant,
            scoped.principal(),
            WorkspaceChange {
                name: body.name,
                timezone: body.timezone,
                language: body.language,
                default_opportunity_value_amount: body.default_opportunity_value_amount,
                default_opportunity_currency: body.default_opportunity_currency,
            },
            &scoped.meta(),
        )
        .await?;
    Ok(Json(WorkspaceView::new(
        &row,
        None,
        state.ctx.billing_enabled(),
    )))
}

/// `DELETE /workspaces/{workspace_id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct DeleteWorkspaceRequest {
    /// Must equal the workspace's name exactly.
    pub confirm_name: String,
    /// 0–30, default 7. The workspace keeps serving reads and exports until
    /// then, so the operator can get their data out.
    pub delete_after_days: Option<i32>,
}

impl Validate for DeleteWorkspaceRequest {
    /// The shape is the whole contract here, and the impl exists because
    /// [`Idempotent`] deserializes through `ValidJson`.
    ///
    /// `confirm_name` is checked against the workspace's actual name inside the
    /// service — a rule this extractor cannot evaluate — and
    /// `delete_after_days` is clamped to 0–30 there rather than refused, so
    /// there is deliberately nothing to add.
    fn validate(&self) -> Result<(), DomainError> {
        ValidationErrors::default().into_result()
    }
}

/// When the hard delete will happen.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ScheduledDeletionResponse {
    /// Always `"workspace_deletion"`.
    pub object: &'static str,
    /// The deadline.
    pub scheduled_deletion_at: DateTime<Utc>,
}

/// Schedule a workspace for deletion. Owner only, session only.
///
/// `Idem: req` (design-api.md §1.8). A retried delete must not restart the
/// countdown from a later `now` — the second attempt would otherwise be a
/// `409 conflict` at best and a silently extended deadline at worst, and the
/// caller has no way to tell which of the two happened. The stored `202` and
/// its `scheduled_deletion_at` are the honest answer to both attempts.
#[utoipa::path(
    delete,
    path = "/workspaces/{workspace_id}",
    tag = "workspaces",
    params(("workspace_id" = String, Path, description = "The workspace")),
    request_body = DeleteWorkspaceRequest,
    responses(
        (status = 202, description = "Scheduled", body = ScheduledDeletionResponse),
        (status = 403, description = "Owner only"),
        (status = 409, description = "Already scheduled, or that key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn delete_workspace(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<DeleteWorkspaceRequest>,
) -> Result<Response, ApiError> {
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    let principal = scoped.principal().clone();
    let meta = scoped.meta();
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        move || async move {
            let scheduled = WorkspaceService::new(ctx)
                .schedule_deletion(
                    &tenant,
                    &principal,
                    &body.confirm_name,
                    body.delete_after_days,
                    &meta,
                )
                .await?;
            let payload = serde_json::to_value(ScheduledDeletionResponse {
                object: "workspace_deletion",
                scheduled_deletion_at: scheduled,
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::ACCEPTED, payload))
        },
    )
    .await
}

/// Call a scheduled deletion off.
#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/cancel_deletion",
    tag = "workspaces",
    params(("workspace_id" = String, Path, description = "The workspace")),
    responses(
        (status = 200, description = "Cancelled", body = WorkspaceView),
        (status = 409, description = "No deletion is scheduled"),
    ),
)]
async fn cancel_deletion(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
) -> Result<Json<WorkspaceView>, ApiError> {
    let row = WorkspaceService::new(state.ctx.clone())
        .cancel_deletion(&scoped.tenant, scoped.principal(), &scoped.meta())
        .await?;
    Ok(Json(WorkspaceView::new(
        &row,
        None,
        state.ctx.billing_enabled(),
    )))
}

/// `POST /workspaces/{workspace_id}/transfer_ownership`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct TransferOwnershipRequest {
    /// The live member who becomes the owner.
    #[schema(value_type = String, format = Uuid)]
    pub new_owner_user_id: UserId,
}

impl Validate for TransferOwnershipRequest {
    /// `new_owner_user_id` is a `UserId`, so "is it a uuid" is already a parse
    /// error with a JSON Pointer, and "is that user a live member here" is a
    /// question only the repository can answer. Nothing is left for this to
    /// check; the impl exists because [`Idempotent`] deserializes through
    /// `ValidJson`.
    fn validate(&self) -> Result<(), DomainError> {
        ValidationErrors::default().into_result()
    }
}

/// What a transfer moved.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct OwnershipTransferResponse {
    /// Always `"ownership_transfer"`.
    pub object: &'static str,
    /// The workspace that changed hands.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Who owns it now.
    #[schema(value_type = String, format = Uuid)]
    pub new_owner_user_id: UserId,
}

/// Move ownership to another live member. Owner only, session only.
///
/// Explicit, never a side effect of a role change, so the audit log always
/// carries a deliberate transfer rather than an inferred one.
///
/// `Idem: req` (design-api.md §1.8). A transfer is not self-reversing: once it
/// lands the caller is no longer the owner, so a retry of a request that in fact
/// succeeded would be refused `403` and read as "the transfer failed". Replaying
/// the stored `200` is the difference between the client knowing what happened
/// and guessing.
///
/// It answers `200` with a body rather than `204`, as design-api.md §4.3 has it:
/// an empty response cannot be stored and replayed, and a `204` carrying JSON is
/// not a response any HTTP client should be sent.
#[utoipa::path(
    post,
    path = "/workspaces/{workspace_id}/transfer_ownership",
    tag = "workspaces",
    params(("workspace_id" = String, Path, description = "The workspace")),
    request_body = TransferOwnershipRequest,
    responses(
        (status = 200, description = "Transferred", body = OwnershipTransferResponse),
        (status = 403, description = "Owner only"),
        (status = 404, description = "That user is not a live member"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "No Idempotency-Key"),
    ),
)]
async fn transfer_ownership(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<TransferOwnershipRequest>,
) -> Result<Response, ApiError> {
    let ctx = state.ctx.clone();
    let tenant = scoped.tenant.clone();
    let principal = scoped.principal().clone();
    let meta = scoped.meta();
    let workspace_id = scoped.tenant.workspace_id;
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            WorkspaceService::new(ctx)
                .transfer_ownership(&tenant, &principal, body.new_owner_user_id, &meta)
                .await?;
            let payload = serde_json::to_value(OwnershipTransferResponse {
                object: "ownership_transfer",
                workspace_id,
                new_owner_user_id: body.new_owner_user_id,
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn the_workspace_routes_appear_in_the_openapi_document() {
        let app = crate::router::router(crate::test_support::ctx(), None);
        let response = tower::ServiceExt::oneshot(
            app,
            http::Request::builder()
                .uri("/api/v1/openapi.json")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("infallible");
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body reads");
        let document: serde_json::Value = serde_json::from_slice(&bytes).expect("valid json");
        let paths = document["paths"].as_object().expect("paths");
        for path in [
            "/workspaces",
            "/workspaces/{workspace_id}",
            "/workspaces/{workspace_id}/cancel_deletion",
            "/workspaces/{workspace_id}/transfer_ownership",
        ] {
            assert!(paths.contains_key(path), "{path} is missing from the spec");
        }
    }
}
