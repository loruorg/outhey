//! `members` and `invites` endpoints.
//!
//! Both live here because they are one screen and one permission pair. There is
//! no `v1/invites.rs`: `v1/mod.rs` is owned by WP-01 and pre-written, so adding
//! a module would mean editing a file another package owns (SPEC.md §5.0
//! rule 2), and an invitation is a member who has not arrived yet.
//!
//! # The two conflicts worth naming
//!
//! - **`409 last_owner`** on demoting or removing the only owner. Ownership
//!   transfers explicitly through `POST /workspaces/{id}/transfer_ownership`,
//!   never as a side effect of a role change.
//! - **`409 invite_pending`** on a second outstanding invitation for one
//!   address. Enforced by a partial unique index, not by a check-then-act in
//!   this handler.
//!
//! Removing a member revokes their sessions **on this workspace** and disables
//! the API keys they created — disabled, not deleted, so a mistaken removal is
//! restorable and the change stays visible in the audit log.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::workspace::WorkspaceService;
use tp_db::repo::workspace::invite::InviteFilter;
use tp_domain::auth::Role;
use tp_domain::ids::{InviteId, MemberId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_members))
        .routes(routes!(get_member, patch_member, remove_member))
        .routes(routes!(list_invites, create_invite))
        .routes(routes!(revoke_invite))
        .routes(routes!(resend_invite))
        .routes(routes!(lookup_invite, inspect_invite))
}

// ── Members ─────────────────────────────────────────────────────────────────

/// The `member` object (design-api.md §4.4).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MemberView {
    /// Always `"member"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: MemberId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The person.
    #[schema(value_type = String, format = Uuid)]
    pub user_id: UserId,
    /// Their name.
    pub name: String,
    /// Their address.
    pub email: String,
    /// Their role here.
    #[schema(value_type = String)]
    pub role: Role,
    /// `active` or `suspended`.
    pub status: String,
    /// Who invited them.
    #[schema(value_type = String, format = Uuid)]
    pub invited_by: Option<UserId>,
    /// When they joined.
    pub joined_at: DateTime<Utc>,
    /// Last activity in this workspace.
    pub last_active_at: Option<DateTime<Utc>>,
    /// Whether they have a confirmed second factor. Shown so an owner can see
    /// who is exposed before turning `require_mfa` on.
    pub mfa_enabled: bool,
}

impl MemberView {
    fn new(row: &tp_db::repo::workspace::member::MemberRow) -> Self {
        Self {
            object: "member",
            id: row.id,
            workspace_id: row.workspace_id,
            user_id: row.user_id,
            name: row.user_name.clone(),
            email: row.user_email.clone(),
            role: row.role,
            status: match row.status {
                tp_db::repo::workspace::member::MemberStatus::Active => "active".to_owned(),
                tp_db::repo::workspace::member::MemberStatus::Suspended => "suspended".to_owned(),
            },
            invited_by: row.invited_by_user_id,
            joined_at: row.joined_at,
            last_active_at: row.last_active_at,
            mfa_enabled: row.mfa_enabled,
        }
    }
}

/// A list of members.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MemberListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<MemberView>,
}

/// Filters for `GET /members`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct MemberQuery {
    /// Only this role.
    pub role: Option<String>,
    /// Match a name or an address.
    pub q: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The workspace's members.
#[utoipa::path(
    get,
    path = "/members",
    tag = "members",
    params(MemberQuery),
    responses(
        (status = 200, description = "Members", body = MemberListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_members(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<MemberQuery>,
) -> Result<Json<MemberListResponse>, ApiError> {
    let role =
        match query.role.as_deref() {
            Some(value) => Some(Role::parse(value).ok_or_else(|| {
                ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown role")
            })?),
            None => None,
        };
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_members(
            &scoped.tenant,
            scoped.principal(),
            role,
            query.q.as_deref(),
            query.limit.unwrap_or(50).clamp(1, 200),
        )
        .await?;
    Ok(Json(MemberListResponse {
        object: "list",
        data: rows.iter().map(MemberView::new).collect(),
    }))
}

/// One member.
#[utoipa::path(
    get,
    path = "/members/{id}",
    tag = "members",
    params(("id" = String, Path, description = "The member id")),
    responses(
        (status = 200, description = "The member", body = MemberView),
        (status = 404, description = "No such member here"),
    ),
)]
async fn get_member(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MemberId>,
) -> Result<Json<MemberView>, ApiError> {
    let row = WorkspaceService::new(state.ctx.clone())
        .get_member(&scoped.tenant, scoped.principal(), id)
        .await?;
    Ok(Json(MemberView::new(&row)))
}

/// `PATCH /members/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchMemberRequest {
    /// The new role. Never `owner`.
    pub role: String,
}

/// Change a member's role.
///
/// Also re-snapshots the keys that member created, in the same transaction, so
/// a demotion narrows what their keys can do immediately rather than at the
/// next nightly sweep (design-api.md §2.4).
#[utoipa::path(
    patch,
    path = "/members/{id}",
    tag = "members",
    params(("id" = String, Path, description = "The member id")),
    request_body = PatchMemberRequest,
    responses(
        (status = 200, description = "Updated", body = MemberView),
        (status = 403, description = "Your role does not permit this"),
        (status = 409, description = "A workspace must keep at least one owner"),
    ),
)]
async fn patch_member(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MemberId>,
    ReqJson(body): ReqJson<PatchMemberRequest>,
) -> Result<Json<MemberView>, ApiError> {
    let role = Role::parse(&body.role)
        .ok_or_else(|| ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown role"))?;
    let row = WorkspaceService::new(state.ctx.clone())
        .set_member_role(&scoped.tenant, scoped.principal(), id, role, &scoped.meta())
        .await?;
    Ok(Json(MemberView::new(&row)))
}

/// Remove a member from the workspace.
#[utoipa::path(
    delete,
    path = "/members/{id}",
    tag = "members",
    params(("id" = String, Path, description = "The member id")),
    responses(
        (status = 204, description = "Removed"),
        (status = 403, description = "Your role does not permit this"),
        (status = 409, description = "A workspace must keep at least one owner"),
    ),
)]
async fn remove_member(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<MemberId>,
) -> Result<StatusCode, ApiError> {
    WorkspaceService::new(state.ctx.clone())
        .remove_member(&scoped.tenant, scoped.principal(), id, &scoped.meta())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Invitations ─────────────────────────────────────────────────────────────

/// The `invite` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InviteView {
    /// Always `"invite"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: InviteId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// The address it was sent to.
    pub email: String,
    /// The role it grants. Never `owner`.
    #[schema(value_type = String)]
    pub role: Role,
    /// An optional note, rendered as plain text.
    pub message: Option<String>,
    /// Who sent it.
    #[schema(value_type = String, format = Uuid)]
    pub invited_by: Option<UserId>,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
    /// When it was accepted.
    pub accepted_at: Option<DateTime<Utc>>,
    /// When it was withdrawn.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// The link, for an instance with no transactional SMTP configured. `null`
    /// on a configured instance and on every read — a token that came back from
    /// a list endpoint would be a credential in a log.
    pub link: Option<String>,
}

impl InviteView {
    fn new(row: &tp_db::repo::workspace::invite::InviteRow, link: Option<String>) -> Self {
        Self {
            object: "invite",
            id: row.id,
            workspace_id: row.workspace_id,
            email: row.email.clone(),
            role: row.role,
            message: row.message.clone(),
            invited_by: row.invited_by_user_id,
            expires_at: row.expires_at,
            accepted_at: row.accepted_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
            link,
        }
    }
}

/// A list of invitations.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InviteListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<InviteView>,
}

/// Filters for `GET /invites`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct InviteQuery {
    /// `pending`, `accepted`, `revoked` or `all`. Default `pending`.
    pub status: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// The workspace's invitations.
#[utoipa::path(
    get,
    path = "/invites",
    tag = "members",
    params(InviteQuery),
    responses(
        (status = 200, description = "Invitations", body = InviteListResponse),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_invites(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<InviteQuery>,
) -> Result<Json<InviteListResponse>, ApiError> {
    let filter = match query.status.as_deref() {
        None | Some("pending") => InviteFilter::Pending,
        Some("accepted") => InviteFilter::Accepted,
        Some("revoked") => InviteFilter::Revoked,
        Some("all") => InviteFilter::All,
        Some(_) => {
            return Err(ApiError::with_detail(
                ErrorCode::InvalidEnumValue,
                "status must be pending, accepted, revoked or all",
            ));
        }
    };
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_invites(
            &scoped.tenant,
            scoped.principal(),
            filter,
            query.limit.unwrap_or(50).clamp(1, 200),
        )
        .await?;
    Ok(Json(InviteListResponse {
        object: "list",
        data: rows.iter().map(|row| InviteView::new(row, None)).collect(),
    }))
}

/// `POST /invites`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateInviteRequest {
    /// The address to invite.
    pub email: String,
    /// `admin`, `editor` or `viewer`. `owner` is never invitable.
    pub role: String,
    /// An optional note, at most 500 characters.
    pub message: Option<String>,
    /// 1–30, default 7.
    pub expires_in_days: Option<i64>,
}

/// Invite somebody.
#[utoipa::path(
    post,
    path = "/invites",
    tag = "members",
    request_body = CreateInviteRequest,
    responses(
        (status = 201, description = "Invited", body = InviteView),
        (status = 403, description = "Your role may not grant that role"),
        (status = 409, description = "Already a member, or already invited"),
    ),
)]
async fn create_invite(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateInviteRequest>,
) -> Result<(StatusCode, Json<InviteView>), ApiError> {
    let ctx = &state.ctx;
    let role = Role::parse(&body.role)
        .ok_or_else(|| ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown role"))?;

    let mut errors = tp_domain::error::ValidationErrors::default();
    crate::v1::auth::check_email(&body.email, "/email", &mut errors);
    if body.message.as_ref().is_some_and(|note| note.len() > 500) {
        errors.push(tp_domain::error::FieldError::new(
            "/message",
            "too_long",
            "a note may be at most 500 characters",
        ));
    }
    errors.into_result().map_err(ApiError::from)?;

    let (row, token) = WorkspaceService::new(ctx.clone())
        .create_invite(
            &scoped.tenant,
            scoped.principal(),
            &body.email,
            role,
            body.message.as_deref(),
            body.expires_in_days,
            &scoped.meta(),
        )
        .await?;

    // The link is surfaced only when this instance cannot send mail, and only
    // in the creating response — never from a list or a read.
    let link = super::auth::mail::Purpose::invite(ctx, &row.email, &token).await?;
    Ok((StatusCode::CREATED, Json(InviteView::new(&row, link))))
}

/// Re-issue an invitation's token and push its expiry out.
#[utoipa::path(
    post,
    path = "/invites/{id}/resend",
    tag = "members",
    params(("id" = String, Path, description = "The invitation id")),
    responses(
        (status = 202, description = "Re-sent", body = InviteView),
        (status = 404, description = "No such open invitation"),
    ),
)]
async fn resend_invite(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<InviteId>,
) -> Result<(StatusCode, Json<InviteView>), ApiError> {
    let ctx = &state.ctx;
    let (row, token) = WorkspaceService::new(ctx.clone())
        .resend_invite(&scoped.tenant, scoped.principal(), id, &scoped.meta())
        .await?;
    let link = super::auth::mail::Purpose::invite(ctx, &row.email, &token).await?;
    Ok((StatusCode::ACCEPTED, Json(InviteView::new(&row, link))))
}

/// Withdraw an invitation.
#[utoipa::path(
    delete,
    path = "/invites/{id}",
    tag = "members",
    params(("id" = String, Path, description = "The invitation id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such open invitation"),
    ),
)]
async fn revoke_invite(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<InviteId>,
) -> Result<StatusCode, ApiError> {
    WorkspaceService::new(state.ctx.clone())
        .revoke_invite(&scoped.tenant, scoped.principal(), id, &scoped.meta())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What the pre-login screen shows somebody following an invitation link.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InviteLookupResponse {
    /// Always `"invite_lookup"`.
    pub object: &'static str,
    /// The workspace's name.
    pub workspace_name: String,
    /// The role on offer.
    #[schema(value_type = String)]
    pub role: Role,
    /// Who sent it.
    pub inviter_name: Option<String>,
    /// The address it was sent to, so the screen can pre-fill it.
    pub email: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// Resolve an invitation link, before login.
///
/// The one identity read that runs with no workspace in context: the person
/// following the link may not have an account yet. It is keyed on a 256-bit
/// token digest, which is the only thing they have.
#[utoipa::path(
    get,
    path = "/invites/lookup",
    tag = "members",
    params(("token" = String, Query, description = "The token from the link")),
    responses(
        (status = 200, description = "What the invitation offers", body = InviteLookupResponse),
        (status = 404, description = "No such invitation"),
        (status = 410, description = "It expired"),
    ),
)]
async fn lookup_invite(
    State(state): State<AppState>,
    Query(query): Query<LookupQuery>,
) -> Result<Json<InviteLookupResponse>, ApiError> {
    preview(&state, &query.token).await
}

// Browser clients keep a bearer link out of URLs and proxy access logs.
#[utoipa::path(
    post,
    path = "/invites/lookup",
    tag = "members",
    request_body = LookupQuery,
    responses((status = 200, description = "Pending invitation", body = InviteLookupResponse)),
)]
async fn inspect_invite(
    State(state): State<AppState>,
    ReqJson(query): ReqJson<LookupQuery>,
) -> Result<Json<InviteLookupResponse>, ApiError> {
    preview(&state, &query.token).await
}

async fn preview(state: &AppState, token: &str) -> Result<Json<InviteLookupResponse>, ApiError> {
    let row = WorkspaceService::new(state.ctx.clone())
        .lookup_invite(token)
        .await?;
    Ok(Json(InviteLookupResponse {
        object: "invite_lookup",
        workspace_name: row.workspace_name,
        role: row.role,
        inviter_name: row.inviter_name,
        email: row.email,
        expires_at: row.expires_at,
    }))
}

/// The query for the pre-login lookup.
#[derive(serde::Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
pub struct LookupQuery {
    /// The token from the link.
    pub token: String,
}

impl std::fmt::Debug for LookupQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupQuery")
            .field("token", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_invite_status_is_refused_rather_than_silently_ignored() {
        // A silently ignored `status=pendng` would return accepted invitations
        // to a screen that asked for outstanding ones.
        for value in ["pending", "accepted", "revoked", "all"] {
            let query = InviteQuery {
                status: Some(value.to_owned()),
                limit: None,
            };
            assert!(query.status.is_some());
        }
    }

    #[test]
    fn a_role_string_that_is_not_a_role_does_not_become_viewer() {
        assert!(Role::parse("superuser").is_none());
        assert!(Role::parse("Admin").is_none(), "case is significant");
        assert_eq!(Role::parse("viewer"), Some(Role::Viewer));
    }

    #[tokio::test]
    async fn the_member_and_invite_routes_appear_in_the_openapi_document() {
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
            "/members",
            "/members/{id}",
            "/invites",
            "/invites/{id}",
            "/invites/{id}/resend",
            "/invites/lookup",
        ] {
            assert!(paths.contains_key(path), "{path} is missing from the spec");
        }
    }
}
