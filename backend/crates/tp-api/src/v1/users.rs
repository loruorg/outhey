//! `users` endpoints — the caller's own account.
//!
//! Everything here is about `me`. There is no `GET /users/{id}`: a user is not
//! a workspace-scoped resource, and an endpoint that returned one by id would
//! be a cross-tenant directory. The member list (§4.4) is how you see the
//! people in a workspace, and it is scoped by construction.
//!
//! `POST /users/me/password` is session-only and rotates the session it runs
//! in, ending every other one. That is not a side effect — a password change is
//! what somebody does when they think they have been compromised, and leaving
//! the other devices signed in would defeat the point.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use tp_app::services::identity::IdentityService;
use tp_app::services::workspace::WorkspaceService;
use tp_domain::auth::Role;
use tp_domain::ids::WorkspaceId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::ApiError;
use crate::extract::Json as ReqJson;
use crate::middleware::auth::{Authenticated, Guarded};
use crate::v1::auth::UserView;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(me, patch_me))
        .routes(routes!(change_password))
        .routes(routes!(my_workspaces))
}

/// The caller's account.
#[utoipa::path(
    get,
    path = "/users/me",
    tag = "users",
    responses(
        (status = 200, description = "The account", body = UserView),
        (status = 401, description = "Not signed in"),
    ),
)]
async fn me(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<UserView>, ApiError> {
    let ctx = &state.ctx;
    // A key-authenticated call answers for the user who minted the key; a key
    // with no creator (an instance-provisioned one) has no account to describe.
    let user_id = auth
        .principal
        .user_id()
        .ok_or_else(|| ApiError::new(crate::error::ErrorCode::NotFound))?;

    let user = {
        let mut conn = tp_db::WorkspaceScope::system()
            .acquire(ctx.pool())
            .await
            .map_err(ApiError::from)?;
        tp_db::repo::user::require(&mut conn, user_id)
            .await
            .map_err(ApiError::from)?
    };
    let mfa = IdentityService::new(ctx.clone()).has_totp(user_id).await?;
    Ok(Json(UserView::new(&user, mfa)))
}

/// `PATCH /users/me`.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct UpdateProfileRequest {
    /// Display name.
    pub name: Option<String>,
    /// BCP 47-ish. An unknown locale falls back to `en` rather than erroring.
    pub locale: Option<String>,
    /// IANA zone.
    pub timezone: Option<String>,
}

/// Update the caller's profile.
#[utoipa::path(
    patch,
    path = "/users/me",
    tag = "users",
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "The updated account", body = UserView),
        (status = 422, description = "A field failed validation"),
    ),
)]
async fn patch_me(
    State(state): State<AppState>,
    auth: Guarded,
    ReqJson(body): ReqJson<UpdateProfileRequest>,
) -> Result<Json<UserView>, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;

    if let Some(name) = &body.name {
        let mut errors = tp_domain::error::ValidationErrors::default();
        crate::v1::auth::check_name(name, "/name", &mut errors);
        errors.into_result().map_err(ApiError::from)?;
    }

    let mut tx = tp_db::WorkspaceScope::system()
        .begin(ctx.pool())
        .await
        .map_err(ApiError::from)?;
    let user = tp_db::repo::user::update_profile(
        &mut tx,
        session.user_id,
        body.name.as_deref().map(str::trim),
        body.locale.as_deref(),
        body.timezone.as_deref(),
        None,
    )
    .await
    .map_err(ApiError::from)?;
    tx.commit()
        .await
        .map_err(|error| ApiError::from(tp_db::DbError::from(error)))?;

    let mfa = IdentityService::new(ctx.clone())
        .has_totp(session.user_id)
        .await?;
    Ok(Json(UserView::new(&user, mfa)))
}

/// `POST /users/me/password`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    /// The password in force, proving this is the account's owner.
    pub current_password: String,
    /// The replacement.
    pub new_password: String,
}

/// Change the caller's password.
///
/// Ends every other session and re-issues this one, so the browser that made
/// the change stays signed in and nothing else does.
#[utoipa::path(
    post,
    path = "/users/me/password",
    tag = "users",
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Changed; other sessions ended"),
        (status = 401, description = "The current password is wrong"),
        (status = 422, description = "The new password is too weak"),
    ),
)]
async fn change_password(
    State(state): State<AppState>,
    auth: Guarded,
    ReqJson(body): ReqJson<ChangePasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let ctx = &state.ctx;
    let session = auth.session()?;
    let issued = IdentityService::new(ctx.clone())
        .change_password(
            session,
            &body.current_password,
            &body.new_password,
            &auth.client,
        )
        .await?;
    // The rotation gives this device a new token, so the response has to carry
    // the new cookies or the user is signed out of the browser they just used.
    Ok((
        StatusCode::NO_CONTENT,
        crate::v1::auth::session_cookies_for(ctx, &issued),
    ))
}

/// One membership as the switcher renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MyWorkspaceView {
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub id: WorkspaceId,
    /// Its name.
    pub name: String,
    /// Its slug.
    pub slug: String,
    /// The caller's role in it.
    #[schema(value_type = String)]
    pub role: Role,
    /// When they last used it.
    pub last_active_at: Option<DateTime<Utc>>,
}

/// A list of memberships.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MyWorkspaceListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<MyWorkspaceView>,
}

/// Every workspace the caller belongs to.
///
/// The one read that legitimately crosses tenants, and the reason
/// `WorkspaceScope::user` exists: it runs before a workspace is selected, so
/// there is no `app.workspace_id` to filter by. The `member` and `workspace`
/// policies restrict it to the caller's own memberships independently of the
/// query's own predicate.
#[utoipa::path(
    get,
    path = "/users/me/workspaces",
    tag = "users",
    responses((status = 200, description = "Memberships", body = MyWorkspaceListResponse)),
)]
async fn my_workspaces(
    State(state): State<AppState>,
    auth: Authenticated,
    _headers: HeaderMap,
) -> Result<Json<MyWorkspaceListResponse>, ApiError> {
    let session = auth.session()?;
    let rows = WorkspaceService::new(state.ctx.clone())
        .list_for_user(session.user_id, 200)
        .await?;
    Ok(Json(MyWorkspaceListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|(row, role, last_active_at)| MyWorkspaceView {
                id: row.id,
                name: row.name,
                slug: row.slug,
                role,
                last_active_at,
            })
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_patch_treats_every_field_as_optional() {
        // A JSON `PATCH` means "leave what I did not mention alone". An empty
        // body is a legal no-op, not a request to blank the profile.
        let empty: UpdateProfileRequest = serde_json::from_str("{}").expect("parses");
        assert!(empty.name.is_none());
        assert!(empty.locale.is_none());
        assert!(empty.timezone.is_none());

        let partial: UpdateProfileRequest =
            serde_json::from_str(r#"{"timezone":"Europe/Lisbon"}"#).expect("parses");
        assert_eq!(partial.timezone.as_deref(), Some("Europe/Lisbon"));
        assert!(partial.name.is_none());
    }

    /// The routes are *registered*. This says nothing about whether they work.
    ///
    /// Worth being explicit, because for a while this was the only test that
    /// named `/users/me/workspaces` — and it passes whatever
    /// `repo::workspace::list_for_user` does. The context here has no database
    /// (`test_support::ctx()`), so no handler runs and no statement is ever
    /// sent to Postgres. Ticket #70 reported a broken join in that statement;
    /// the join turned out to be fine, but the coverage gap was real: a
    /// mutation of it reproduces a **500 on every page load** that this
    /// assertion stays green through. Measured, not argued — see the negative
    /// control described in `tests/users_me_workspaces_route.rs`.
    ///
    /// `query!`/`query_as!` are banned in this workspace, so nothing checks a
    /// statement's column names at compile time either. Executing the route
    /// against a real schema is the only thing that does, and that lives in
    /// `backend/tests/users_me_workspaces_route.rs`. A new route added here
    /// needs a path in the list below *and* something that runs it.
    #[tokio::test]
    async fn the_user_routes_appear_in_the_openapi_document() {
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
        for path in ["/users/me", "/users/me/password", "/users/me/workspaces"] {
            assert!(paths.contains_key(path), "{path} is missing from the spec");
        }
    }
}
