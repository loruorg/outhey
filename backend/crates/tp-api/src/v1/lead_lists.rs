//! `lead_lists` endpoints.
//!
//! A list is a **view of leads, not a container of them**. Deleting a list
//! therefore never deletes the people on it: `DELETE /lead_lists/{id}` removes
//! the list and its membership rows, and the leads stay in the workspace.
//! Recycling the leads is a separate, explicit call, because "I deleted a list
//! and lost 40,000 contacts" is not a mistake anyone should be able to make in
//! one click.
//!
//! Membership carries its provenance — who added a lead, when, via what, and
//! which list it was moved off — so an accidental move is reversible and "why
//! is this lead on this list" is a row rather than an inference.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_db::repo::lead_list::{self, AddedVia, LeadListRow};
use tp_domain::auth::Permission;
use tp_domain::ids::{LeadId, LeadListId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_lists, create_list))
        .routes(routes!(get_list, patch_list, delete_list))
        .routes(routes!(get_stats))
        .routes(routes!(add_members, remove_members))
}

/// The `lead_list` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LeadListView {
    /// Always `"lead_list"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: LeadListId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Display name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Cached membership count.
    pub lead_count: i64,
    /// Whether that count is an estimate. The row says so rather than the
    /// screen guessing.
    pub count_is_estimate: bool,
    /// When the counts were computed.
    pub counted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl LeadListView {
    fn new(row: &LeadListRow) -> Self {
        Self {
            object: "lead_list",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            description: row.description.clone(),
            tags: row.tags.clone(),
            lead_count: row.lead_count,
            count_is_estimate: row.count_is_estimate,
            counted_at: row.counted_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of lists.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LeadListsResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<LeadListView>,
}

/// Query parameters for `GET /lead_lists`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListQuery {
    /// Match a name.
    pub q: Option<String>,
    /// Page size.
    pub limit: Option<i64>,
}

/// The lists in this workspace.
#[utoipa::path(
    get,
    path = "/lead_lists",
    tag = "lead_lists",
    params(ListQuery),
    responses((status = 200, description = "The lists", body = LeadListsResponse)),
)]
async fn list_lists(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ListQuery>,
) -> Result<Json<LeadListsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = lead_list::list(
        &mut conn,
        scoped.tenant.workspace_id,
        query.q.as_deref(),
        None,
        query.limit.unwrap_or(50),
    )
    .await?;
    Ok(Json(LeadListsResponse {
        object: "list",
        data: rows.iter().map(LeadListView::new).collect(),
    }))
}

/// `POST /lead_lists`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateListRequest {
    /// Display name, unique per workspace.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Free-form tags.
    pub tags: Option<Vec<String>>,
}

/// Create a list.
#[utoipa::path(
    post,
    path = "/lead_lists",
    tag = "lead_lists",
    request_body = CreateListRequest,
    responses(
        (status = 201, description = "The list", body = LeadListView),
        (status = 409, description = "That name is taken"),
    ),
)]
async fn create_list(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreateListRequest>,
) -> Result<(StatusCode, Json<LeadListView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    if body.name.trim().is_empty() || body.name.chars().count() > 200 {
        return Err(ApiError::field(
            "/name",
            "invalid_length",
            "a list name is 1–200 characters",
        ));
    }
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = lead_list::create(
        &mut conn,
        scoped.tenant.workspace_id,
        LeadListId::new(),
        body.name.trim(),
        body.description.as_deref(),
        &body.tags.unwrap_or_default(),
        acting_person(scoped.principal()),
        state.ctx.now(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(LeadListView::new(&row))))
}

/// One list.
#[utoipa::path(
    get,
    path = "/lead_lists/{id}",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    responses(
        (status = 200, description = "The list", body = LeadListView),
        (status = 404, description = "No such list here"),
    ),
)]
async fn get_list(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<LeadListId>,
) -> Result<Json<LeadListView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = lead_list::find(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(LeadListView::new(&row)))
}

/// `PATCH /lead_lists/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchListRequest {
    /// New name.
    pub name: Option<String>,
    /// New description.
    pub description: Option<String>,
    /// New tags.
    pub tags: Option<Vec<String>>,
}

/// Rename or re-tag a list.
#[utoipa::path(
    patch,
    path = "/lead_lists/{id}",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    request_body = PatchListRequest,
    responses(
        (status = 200, description = "The list", body = LeadListView),
        (status = 404, description = "No such list here"),
    ),
)]
async fn patch_list(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadListId>,
    ReqJson(body): ReqJson<PatchListRequest>,
) -> Result<Json<LeadListView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let row = lead_list::update(
        &mut conn,
        scoped.tenant.workspace_id,
        id,
        body.name.as_deref(),
        body.description.as_deref(),
        body.tags.as_deref(),
        state.ctx.now(),
    )
    .await?
    .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(LeadListView::new(&row)))
}

/// Delete a list.
///
/// **The leads on it are untouched.** A list is a view; deleting the view must
/// not delete the people.
#[utoipa::path(
    delete,
    path = "/lead_lists/{id}",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    responses(
        (status = 204, description = "Deleted; the leads remain"),
        (status = 404, description = "No such list here"),
    ),
)]
async fn delete_list(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadListId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let deleted =
        lead_list::delete(&mut conn, scoped.tenant.workspace_id, id, state.ctx.now()).await?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A list's exact counts.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ListStatsResponse {
    /// Always `"lead_list_stats"`.
    pub object: &'static str,
    /// The list.
    #[schema(value_type = String)]
    pub lead_list_id: LeadListId,
    /// How many leads are on it.
    pub lead_count: i64,
    /// The verification funnel, by status.
    #[schema(value_type = Object)]
    pub counts_by_status: serde_json::Value,
    /// Whether these numbers are exact. They are: a membership count is a
    /// `count(*)` over one index, so the honesty threshold that applies to the
    /// grid does not apply here.
    pub is_exact: bool,
    /// When they were computed.
    pub counted_at: Option<DateTime<Utc>>,
}

/// Recompute and return a list's counts.
#[utoipa::path(
    get,
    path = "/lead_lists/{id}/stats",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    responses(
        (status = 200, description = "The counts", body = ListStatsResponse),
        (status = 404, description = "No such list here"),
    ),
)]
async fn get_stats(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<LeadListId>,
) -> Result<Json<ListStatsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let count =
        lead_list::refresh_count(&mut conn, scoped.tenant.workspace_id, id, state.ctx.now())
            .await?;
    let row = lead_list::find(&mut conn, scoped.tenant.workspace_id, id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(ListStatsResponse {
        object: "lead_list_stats",
        lead_list_id: id,
        lead_count: count,
        counts_by_status: row.counts_by_status,
        is_exact: true,
        counted_at: row.counted_at,
    }))
}

/// `POST /lead_lists/{id}/members`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct MembersRequest {
    /// Which leads.
    #[schema(value_type = Vec<String>)]
    pub lead_ids: Vec<LeadId>,
    /// The list this is a move from, when it is a move. Stored so an
    /// accidental move is reversible.
    #[schema(value_type = Option<String>)]
    pub moved_from_lead_list_id: Option<LeadListId>,
}

/// How many memberships changed.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MembersResponse {
    /// Always `"membership_change"`.
    pub object: &'static str,
    /// How many rows were added or removed.
    pub changed: u64,
    /// How many were already in the requested state — reported rather than
    /// folded into `changed`, so a smaller number is never a mystery.
    pub unchanged: u64,
}

/// Add leads to a list.
#[utoipa::path(
    post,
    path = "/lead_lists/{id}/members",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    request_body = MembersRequest,
    responses((status = 200, description = "What changed", body = MembersResponse)),
)]
async fn add_members(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadListId>,
    ReqJson(body): ReqJson<MembersRequest>,
) -> Result<Json<MembersResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let via = if body.moved_from_lead_list_id.is_some() {
        AddedVia::Move
    } else {
        AddedVia::Api
    };
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let changed = lead_list::add_members(
        &mut conn,
        scoped.tenant.workspace_id,
        id,
        &body.lead_ids,
        via,
        acting_person(scoped.principal()),
        None,
        body.moved_from_lead_list_id,
        state.ctx.now(),
    )
    .await?;
    Ok(Json(MembersResponse {
        object: "membership_change",
        changed,
        unchanged: u64::try_from(body.lead_ids.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(changed),
    }))
}

/// Remove leads from a list. The leads themselves are untouched.
#[utoipa::path(
    delete,
    path = "/lead_lists/{id}/members",
    tag = "lead_lists",
    params(("id" = String, Path, description = "The list id")),
    request_body = MembersRequest,
    responses((status = 200, description = "What changed", body = MembersResponse)),
)]
async fn remove_members(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<LeadListId>,
    ReqJson(body): ReqJson<MembersRequest>,
) -> Result<Json<MembersResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let changed = lead_list::remove_members(
        &mut conn,
        scoped.tenant.workspace_id,
        id,
        &body.lead_ids,
        state.ctx.now(),
    )
    .await?;
    Ok(Json(MembersResponse {
        object: "membership_change",
        changed,
        unchanged: u64::try_from(body.lead_ids.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(changed),
    }))
}

/// The person who did this, or `None` when an API key did.
///
/// **An API key is not a person.** [`Principal::user_id`] answers with the
/// key's *minter*, and both destinations here are person columns in
/// `migrations/0092_lead_list_segment.sql`, each `references app_user (id)`:
///
/// - `lead_list.created_by_user_id` (line 13) — "who made this list";
/// - `lead_list_member.added_by_user_id` (line 36) — "who put this lead on it".
///
/// The membership row is the sharper of the two: it is written **per lead**, so
/// a sync adding ten thousand leads through a key minted in March writes ten
/// thousand rows each naming its minter as having added that lead by hand. The
/// list already records *how* it happened — `added_via` is `'api'` on exactly
/// this path, `'move'` when the request names an origin list — and that is the
/// true fact; the person is not.
///
/// `None` is the honest answer. Neither table has an `actor_kind` column, so
/// the credential that acted stays attributable through the audit log, which
/// records the credential and its owner, and `added_via = 'api'` still says a
/// machine did it.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "a test assertion must fail loudly")]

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
    fn a_key_makes_a_list_and_adds_members_as_nobody_rather_than_as_its_minter() {
        // The two accessors answer different questions, and this pins the
        // difference. `user_id()` still names the minter, which is what the
        // audit log wants; `acting_person` answers "was a person at the
        // keyboard", which is what `lead_list.created_by_user_id` and
        // `lead_list_member.added_by_user_id` claim — the second of them once
        // per lead.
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
            "an API key is not a person, so both person columns stay null"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually acted"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more a person than a minted one"
        );
    }

    #[test]
    fn both_attribution_sites_go_through_acting_person() {
        // Checked against the source: the failure mode is a later edit
        // restoring `scoped.principal().user_id()` in one of the two handlers,
        // which compiles and re-opens half the hole.
        let source = include_str!("lead_lists.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("the module has a shipping half");
        assert_eq!(
            source.matches("acting_person(scoped.principal()),").count(),
            2,
            "list creation and member addition must both attribute through `acting_person`"
        );
        // Split so this assertion's own source line does not match the
        // literal it looks for: `tests/attribution_actor_inventory.rs` scans
        // `v1/` for that exact text, and a guard that registers itself as the
        // thing it guards against is noise in the census.
        let credential_owner = concat!(".user_", "id()");
        assert_eq!(
            source.matches(credential_owner).count(),
            0,
            "no shipping line in this module may read the credential's owner into a person column"
        );
    }
}
