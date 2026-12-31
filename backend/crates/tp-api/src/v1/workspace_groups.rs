//! `workspace_groups` endpoints: the agency feature.
//!
//! One operator, many client workspaces, membership held at the group instead
//! of repeated per workspace. `0008_tenancy_workspace_group.sql` has held the
//! three tables since the foundation slice, `api_key.workspace_group_id` has
//! been bound against them since `0010`, and `WorkspaceService::resolve` has
//! enforced the group-key rule the whole time — with no endpoint able to create
//! a group, put a workspace in one, or grant anybody access to it.
//!
//! # The authorization, in full, because this is the sharpest in the codebase
//!
//! Three separate facts, and none of them substitutes for another.
//!
//! **1. A group-scoped credential must name the workspace it is acting on.**
//! design-api.md §2.5: a group-bound key sends `X-Workspace-Id` on *every*
//! request, and absent it the answer is `400 workspace_required`. That is
//! enforced one layer up, in `WorkspaceService::resolve`, and it is what stops
//! an agency key silently acting on whichever client it saw last. The same
//! function refuses a named workspace that is not in the key's group, with
//! `404` — a mis-scoped id is never a leak.
//!
//! **2. Every repository call is still scoped to the named workspace.** Group
//! membership is the *reason* an authorization succeeds. It is never the
//! mechanism: the connection under every call below came from
//! `WorkspaceScope::authorized(tenant.workspace_id, actor)`, and the group is
//! added to that scope — `with_group` — only after the group has been read back
//! and found to be administered by that very workspace, or to be the group the
//! credential is bound to. A membership row is a grant record; it is not a key
//! to a tenant.
//!
//! **3. The control plane is one workspace.** `workspace_group.admin_workspace_id`
//! is the group's own tenant, and `owner` there is what authorises group-wide
//! keys and group grants (design-api.md §2.5, §4.5.1). So every route here
//! resolves against the caller's *current* workspace and asks whether that
//! workspace administers the group. There is no path that takes a group id and
//! trusts it.
//!
//! # Why a workspace-bound key gets a `401` here
//!
//! `workspace_group_visible` admits a row when the caller is a live member of
//! the admin workspace **as a person** (`tp_current_user()`), or when the
//! connection carries the group (`tp_current_workspace_group()`). An API key
//! sets no `app.user_id` — it is not a person — so a key bound to a single
//! workspace matches neither arm and would see an empty list. Returning that
//! empty list would be a lie shaped like an answer: "you administer no groups"
//! when the truth is "this credential cannot ask". So the credential is refused
//! up front, the way `v1/incidents.rs::require_person` refuses one, and the
//! detail says which credential would work.
//!
//! # Deleting a group never deletes a workspace
//!
//! `DELETE /workspace_groups/{id}` detaches the sub-workspaces and soft-deletes
//! the group; the workspaces survive, ungrouped, exactly as the specification
//! says. It refuses with `409` in the two cases where succeeding would destroy
//! something the caller did not ask to destroy: while a live group-bound API
//! key exists (`api_key.workspace_group_id` cascades, so deleting the group
//! would revoke an agency's credentials silently), and while the group holds a
//! workspace the caller does not own — because moving a workspace in or out of
//! a group is the owner of that workspace's decision, and the row-level policy
//! on `workspace` says so too.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::services::identity::Principal;
use tp_db::WorkspaceScope;
use tp_db::repo::workspace_group as repo;
use tp_domain::auth::{Permission, Role};
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::{UserId, WorkspaceGroupId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// The only sort these lists offer. Newest first.
const SORT_CREATED: &str = "created_at";

/// The longest group name the schema accepts.
///
/// `length(btrim(name)) between 1 and 80` in `0008_tenancy_workspace_group.sql`.
/// Duplicated here so an over-long name is a `422` naming the field rather than
/// a check-constraint violation rendered as a `500`.
pub const MAX_GROUP_NAME_CHARS: usize = 80;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_groups, create_group))
        .routes(routes!(patch_group, delete_group))
        .routes(routes!(add_workspace))
        .routes(routes!(remove_workspace))
        .routes(routes!(list_members, add_member))
        .routes(routes!(patch_member, remove_member))
}

// ── Credentials ─────────────────────────────────────────────────────────────

/// Why this caller may speak for a group at all.
///
/// Two shapes, and the difference is not cosmetic: it decides which arm of
/// `workspace_group_visible` admits the row, and therefore whether the read
/// returns anything.
#[derive(Debug, Clone, Copy)]
enum GroupCredential {
    /// A person. The policy checks their live membership of the group's admin
    /// workspace, which is a fact about `member`, read per request — so the
    /// scope needs no group added to it and this variant carries none. Which
    /// person it is comes from [`require_person`], at the call sites that
    /// record an actor.
    Person,
    /// A key issued against one group. The group comes from the credential —
    /// never from a path, a header or a body — and the workspace it is acting
    /// on was already checked against that group by `WorkspaceService::resolve`.
    Bound(WorkspaceGroupId),
}

impl GroupCredential {
    /// The group a bound credential carries, for the repository predicate.
    const fn group(self) -> Option<WorkspaceGroupId> {
        match self {
            Self::Person => None,
            Self::Bound(group) => Some(group),
        }
    }
}

/// Classify the caller, or refuse a credential that cannot ask this question.
///
/// The `401` for a workspace-bound key is the same judgement
/// `v1/incidents.rs::require_person` makes and for the same reason: the honest
/// statement is "this credential cannot be used here", not "you lack a scope",
/// and certainly not an empty list.
fn credential(scoped: &Scoped) -> Result<GroupCredential, ApiError> {
    match scoped.principal() {
        Principal::Session(_) => Ok(GroupCredential::Person),
        Principal::ApiKey(_) => match scoped.tenant.scope.workspace_group_id() {
            Some(group) => Ok(GroupCredential::Bound(group)),
            None => Err(ApiError::with_detail(
                ErrorCode::Unauthenticated,
                "this key is bound to a single workspace, and a workspace group spans \
                 workspaces. Use a session, or a key bound to the group.",
            )),
        },
    }
}

/// The caller as a person, or a `401`.
///
/// Required wherever the row records **who did it**. `workspace_group_member.granted_by_user_id`
/// is a foreign key into `app_user`: writing an API key's *creator* into it —
/// which is what `Principal::user_id()` would hand back — records that a person
/// granted an access they were not present for. Granting group access is the
/// sharpest privilege write in this file, so it is a person's act or it does
/// not happen.
///
/// Revocation is deliberately not routed through this. It records no actor, it
/// only ever reduces access, and refusing a key there would stop an agency
/// automating the safe direction while allowing nothing.
fn require_person(principal: &Principal) -> Result<UserId, ApiError> {
    match principal {
        Principal::Session(session) => Ok(session.user_id),
        Principal::ApiKey(_) => Err(ApiError::with_detail(
            ErrorCode::Unauthenticated,
            "granting or changing group access is recorded against a person; an API key \
             cannot do it",
        )),
    }
}

/// Refuse a role below `minimum`.
///
/// design-api.md §4.3 puts group reads at `S:admin` and every group mutation at
/// `S:owner`, which is stricter than the permission matrix behind
/// [`Permission::WorkspaceWrite`] and [`Permission::MemberWrite`] — both of
/// those admit `admin`. So the permission check (which is also the scope check
/// for a key) runs first and this runs after it, rather than either standing
/// in for the other. `Tenant::role` is the session's live role, or a key's
/// snapshotted `granted_role`, so the same comparison is correct for both.
fn require_role(scoped: &Scoped, minimum: Role) -> Result<(), ApiError> {
    if scoped.tenant.role.at_least(minimum) {
        return Ok(());
    }
    Err(ApiError::with_detail(
        ErrorCode::InsufficientRole,
        format!(
            "the workspace-group surface requires `{}` in the group's admin workspace; \
             this credential holds `{}`",
            minimum.as_str(),
            scoped.tenant.role.as_str()
        ),
    ))
}

/// A person who is `owner` of the current workspace.
///
/// The two conditions `workspace_group_visible`'s `with check` names, made
/// explicit so the caller gets a `401`/`403` naming the problem instead of a
/// row-level-security violation rendered as a `500`.
fn require_person_owner(scoped: &Scoped) -> Result<UserId, ApiError> {
    require_role(scoped, Role::Owner)?;
    require_person(scoped.principal())
}

/// Read the group back, and only then widen the scope to carry it.
///
/// The order is the whole point. The read runs under
/// `WorkspaceScope::authorized(tenant.workspace_id, actor)` with no group
/// attached, so the row is returned because the caller administers it or
/// because their credential is bound to it — never because the request asked
/// nicely. `with_group` is applied afterwards, to a scope that is already
/// authorised for a named workspace.
async fn open_group(
    state: &AppState,
    scoped: &Scoped,
    credential: GroupCredential,
    id: WorkspaceGroupId,
) -> Result<(repo::WorkspaceGroupRow, WorkspaceScope), ApiError> {
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let group = repo::find(
        &mut conn,
        scoped.tenant.workspace_id,
        credential.group(),
        id,
    )
    .await?
    .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    drop(conn);
    let scope = scoped.tenant.scope.with_group(group.id);
    Ok((group, scope))
}

// ── Views ───────────────────────────────────────────────────────────────────

/// One sub-workspace of a group.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GroupWorkspaceView {
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Its name.
    pub name: String,
    /// Its slug.
    pub slug: String,
}

/// The `workspace_group` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WorkspaceGroupView {
    /// Always `"workspace_group"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: WorkspaceGroupId,
    /// Operator-facing name.
    pub name: String,
    /// The group's control plane. `owner` here is what authorises group-wide
    /// keys and group grants.
    #[schema(value_type = String, format = Uuid)]
    pub admin_workspace_id: WorkspaceId,
    /// Who created it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub created_by_user_id: Option<Uuid>,
    /// The sub-workspaces, named rather than counted: an agency roll-up that
    /// says "7 workspaces" without saying which is not an answer.
    pub workspaces: Vec<GroupWorkspaceView>,
    /// How many live group grants exist.
    pub member_count: i64,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl WorkspaceGroupView {
    fn new(
        row: &repo::WorkspaceGroupRow,
        workspaces: Vec<repo::GroupWorkspaceRow>,
        member_count: i64,
    ) -> Self {
        Self {
            object: "workspace_group",
            id: row.id,
            name: row.name.clone(),
            admin_workspace_id: row.admin_workspace_id,
            created_by_user_id: row.created_by_user_id,
            workspaces: workspaces
                .into_iter()
                .map(|workspace| GroupWorkspaceView {
                    workspace_id: workspace.workspace_id,
                    name: workspace.name,
                    slug: workspace.slug,
                })
                .collect(),
            member_count,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// One group-level grant.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GroupMemberView {
    /// Always `"workspace_group_member"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The group.
    #[schema(value_type = String, format = Uuid)]
    pub group_id: WorkspaceGroupId,
    /// The person.
    #[schema(value_type = String, format = Uuid)]
    pub user_id: UserId,
    /// Their role across the covered workspaces. Never `owner` — ownership is
    /// a property of one workspace and cannot be granted in bulk, and the
    /// schema's `role <> 'owner'` check says so.
    pub role: String,
    /// `true` follows the group: workspaces added later are covered
    /// automatically.
    pub all_workspaces: bool,
    /// The workspaces this grant covers when `all_workspaces` is `false`.
    /// **Resolved, not echoed**: a workspace named in the request that is not
    /// in the group is refused rather than stored and silently ignored.
    #[schema(value_type = Vec<String>)]
    pub workspace_ids: Vec<Uuid>,
    /// Who granted it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub granted_by_user_id: Option<Uuid>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl From<&repo::GroupMemberRow> for GroupMemberView {
    fn from(row: &repo::GroupMemberRow) -> Self {
        Self {
            object: "workspace_group_member",
            id: row.id,
            group_id: row.group_id,
            user_id: row.user_id,
            role: row.role.as_str().to_owned(),
            all_workspaces: row.all_workspaces,
            workspace_ids: row.workspace_ids.clone(),
            granted_by_user_id: row.granted_by_user_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ── List and create ─────────────────────────────────────────────────────────

/// The groups this workspace administers.
///
/// Keyset-paginated on `(created_at, id)`. At most one row can match today —
/// `workspace_group_admin_workspace_key` is unique on the admin workspace — and
/// it is paginated anyway, because the alternative is an unpaginated list
/// endpoint waiting for the constraint to change.
#[utoipa::path(
    get,
    path = "/workspace_groups",
    tag = "workspace_groups",
    responses(
        (status = 200, description = "A page of groups, newest first"),
        (status = 401, description = "A workspace-bound key cannot read a surface that spans workspaces"),
        (status = 403, description = "Your role does not permit this"),
    ),
)]
async fn list_groups(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
) -> Result<Json<ListResponse<WorkspaceGroupView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceRead)
        .map_err(map_auth_error)?;
    require_role(&scoped, Role::Admin)?;
    let credential = credential(&scoped)?;

    let fingerprint = filter_fingerprint(&[]);
    let sort = pagination.sort_key(&[SORT_CREATED], SORT_CREATED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = repo::list(
        &mut conn,
        scoped.tenant.workspace_id,
        credential.group(),
        after,
        pagination.fetch_limit(),
    )
    .await?;

    // The sub-workspaces and the grant count live behind
    // `tp_current_workspace_group()`, so each row is read again with the scope
    // widened to that group — on the same connection, one `set_config` apart.
    // Reading them under the plain scope would return only the workspaces the
    // caller personally belongs to, which is an undercount presented as a
    // count.
    let mut views = Vec::with_capacity(rows.len());
    for row in &rows {
        let scope = scoped.tenant.scope.with_group(row.id);
        scope.apply(&mut conn, false).await?;
        let workspaces = repo::workspaces(&mut conn, row.id).await?;
        let member_count = repo::member_count(&mut conn, row.id).await?;
        views.push(WorkspaceGroupView::new(row, workspaces, member_count));
    }
    drop(conn);

    Ok(Json(pagination.into_page(
        views,
        SORT_CREATED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// `POST /workspace_groups`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateGroupRequest {
    /// The group's name, 1–80 characters.
    pub name: String,
}

impl Validate for CreateGroupRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_name(&self.name, &mut errors);
        errors.into_result()
    }
}

fn validate_name(name: &str, errors: &mut tp_domain::error::ValidationErrors) {
    let length = name.trim().chars().count();
    if length == 0 || length > MAX_GROUP_NAME_CHARS {
        errors.field(
            "/name",
            "invalid_length",
            format!("a group name is 1–{MAX_GROUP_NAME_CHARS} characters"),
        );
    }
}

/// Create a group, with the caller's current workspace as its control plane.
///
/// A workspace administers at most one group, so a second attempt is `409`.
#[utoipa::path(
    post,
    path = "/workspace_groups",
    tag = "workspace_groups",
    request_body = CreateGroupRequest,
    responses(
        (status = 201, description = "The group", body = WorkspaceGroupView),
        (status = 401, description = "An API key cannot create a group"),
        (status = 403, description = "Only an owner of this workspace may create its group"),
        (status = 409, description = "This workspace already administers a group"),
        (status = 422, description = "The name is empty or too long"),
    ),
)]
async fn create_group(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateGroupRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let person = require_person_owner(&scoped)?;

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let name = body.name.trim().to_owned();

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let mut tx = scope.begin(ctx.pool()).await?;
            let row = repo::create(
                &mut tx,
                workspace,
                WorkspaceGroupId::new(),
                &name,
                person,
                ctx.now(),
            )
            .await
            .map_err(conflict_as_group_exists)?;
            tx.commit().await.map_err(tp_db::DbError::from)?;
            serde_json::to_value(WorkspaceGroupView::new(&row, Vec::new(), 0))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// `PATCH /workspace_groups/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchGroupRequest {
    /// The new name.
    pub name: String,
}

impl Validate for PatchGroupRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_name(&self.name, &mut errors);
        errors.into_result()
    }
}

/// Rename a group.
#[utoipa::path(
    patch,
    path = "/workspace_groups/{id}",
    tag = "workspace_groups",
    params(("id" = String, Path, description = "The group")),
    request_body = PatchGroupRequest,
    responses(
        (status = 200, description = "The group", body = WorkspaceGroupView),
        (status = 404, description = "No group with that id is administered by this workspace"),
    ),
)]
async fn patch_group(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WorkspaceGroupId>,
    ValidJson(body): ValidJson<PatchGroupRequest>,
) -> Result<Json<WorkspaceGroupView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let mut conn = scope.acquire(state.ctx.pool()).await?;
    let row = repo::rename(
        &mut conn,
        scoped.tenant.workspace_id,
        id,
        body.name.trim(),
        state.ctx.now(),
    )
    .await?
    .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let workspaces = repo::workspaces(&mut conn, id).await?;
    let member_count = repo::member_count(&mut conn, id).await?;
    drop(conn);

    Ok(Json(WorkspaceGroupView::new(
        &row,
        workspaces,
        member_count,
    )))
}

/// Delete a group. **The workspaces survive, ungrouped.**
#[utoipa::path(
    delete,
    path = "/workspace_groups/{id}",
    tag = "workspace_groups",
    params(("id" = String, Path, description = "The group")),
    responses(
        (status = 204, description = "Deleted; the workspaces survive, ungrouped"),
        (status = 404, description = "No group with that id is administered by this workspace"),
        (status = 409, description = "A live group-bound key, or a sub-workspace the caller does not own"),
    ),
)]
async fn delete_group(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WorkspaceGroupId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let person = require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let mut tx = scope.begin(state.ctx.pool()).await?;

    // A group-bound key has no workspace; `api_key.workspace_group_id` cascades
    // on delete. Removing the group would therefore revoke an agency's live
    // credentials as a side effect of a rename-adjacent action, which is not a
    // thing an operator can be asked to discover afterwards.
    let keys = repo::live_key_count(&mut tx, id).await?;
    if keys > 0 {
        return Err(ApiError::with_detail(
            ErrorCode::ResourceInUse,
            format!(
                "{keys} live API key(s) are bound to this group and would be revoked by \
                 deleting it. Revoke them first."
            ),
        ));
    }

    // Moving a workspace out of a group is its owner's decision — the `with
    // check` on `workspace_member_visible` enforces exactly that — so a group
    // holding somebody else's workspace cannot be dissolved by this caller.
    let workspaces = repo::workspaces(&mut tx, id).await?;
    let foreign = workspaces
        .iter()
        .filter(|workspace| workspace.owner_user_id != person.as_uuid())
        .count();
    if foreign > 0 {
        return Err(ApiError::with_detail(
            ErrorCode::ResourceInUse,
            format!(
                "{foreign} workspace(s) in this group are owned by somebody else. Their owner \
                 must detach them before the group can be deleted; deleting it here would \
                 change a tenant you do not own."
            ),
        ));
    }

    let now = state.ctx.now();
    for workspace in &workspaces {
        repo::detach_workspace(&mut tx, id, workspace.workspace_id, now).await?;
    }
    let deleted = repo::soft_delete(&mut tx, scoped.tenant.workspace_id, id, now).await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;

    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

// ── The workspaces in a group ───────────────────────────────────────────────

/// `POST /workspace_groups/{id}/workspaces`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AddWorkspaceRequest {
    /// The workspace to put under this group.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
}

impl Validate for AddWorkspaceRequest {
    fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Put a workspace under a group.
///
/// The caller must own the workspace being attached. That is not an extra rule
/// invented here: `workspace_member_visible`'s `with check` admits an update
/// only when the row is the current workspace or the caller is its
/// `owner_user_id`, so anything looser would fail at the database as a `500`
/// instead of a `403` that says why.
///
/// # Idempotent by construction, not by claim ticket
///
/// design-api.md marks this `Idem: yes` — *accepts* a key, not *requires* one —
/// and the response is `204` with no body. There is nothing for an idempotency
/// record to replay: attaching a workspace that is already in **this** group is
/// already `204`, and attaching one that is in another group is already `409`,
/// on the first attempt and on the fiftieth. Storing an empty body against a
/// key would add a `409 idempotency_key_in_flight` failure mode to an operation
/// that has no duplicate to prevent. The `Idem: req` routes, where a repeat
/// would create a second row, take [`Plan`] as rule 6 requires.
#[utoipa::path(
    post,
    path = "/workspace_groups/{id}/workspaces",
    tag = "workspace_groups",
    params(("id" = String, Path, description = "The group")),
    request_body = AddWorkspaceRequest,
    responses(
        (status = 204, description = "Attached, or already attached to this group"),
        (status = 403, description = "Only the workspace's owner may move it into a group"),
        (status = 404, description = "No such group here, or no such workspace"),
        (status = 409, description = "That workspace already belongs to another group"),
    ),
)]
async fn add_workspace(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WorkspaceGroupId>,
    ValidJson(body): ValidJson<AddWorkspaceRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let person = require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;
    let target = body.workspace_id;

    let mut tx = scope.begin(state.ctx.pool()).await?;
    let (current, owner) = repo::workspace_binding(&mut tx, target)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;

    if current == Some(id) {
        // Already where the caller is asking for it to be. Attaching twice is
        // not a state change and must not be a `409`: a retried request has to
        // be able to succeed.
        return Ok(StatusCode::NO_CONTENT);
    }
    if current.is_some() {
        return Err(ApiError::with_detail(
            ErrorCode::ResourceInUse,
            "that workspace already belongs to another group; detach it there first",
        ));
    }
    if owner != person.as_uuid() {
        return Err(ApiError::with_detail(
            ErrorCode::InsufficientRole,
            "moving a workspace into a group is its owner's decision, and you do not own that \
             workspace",
        ));
    }

    repo::attach_workspace(&mut tx, id, target, state.ctx.now()).await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Take a workspace out of a group. **The workspace survives, ungrouped.**
///
/// # Why the path parameter is not called `workspace_id`
///
/// `middleware/tenancy.rs` resolves the acting workspace from a
/// `{workspace_id}` path segment *before* `X-Workspace-Id` (its rule 1 beats its
/// rule 2), because on `/workspaces/{workspace_id}` — the only other family of
/// routes carrying that segment — the segment genuinely names the tenant.
///
/// Here it names the **object**: the sub-workspace being detached, which is
/// precisely *not* the workspace the caller is acting as. Calling it
/// `workspace_id` made the middleware adopt the client workspace as the tenant,
/// so [`open_group`] then looked for a group whose `admin_workspace_id` was the
/// client rather than the agency, found none, and answered `404` to the only
/// caller who could ever legitimately succeed. The sibling `POST` takes its
/// workspace in the *body*, never collides, and worked throughout — that
/// asymmetry was the whole bug.
///
/// The name is load-bearing, not cosmetic. `tests/workspace_group_api_routes.rs::
/// every_workspace_id_path_segment_names_the_tenant` walks the whole OpenAPI
/// document and fails if any future route reintroduces the collision.
#[utoipa::path(
    delete,
    path = "/workspace_groups/{id}/workspaces/{sub_workspace_id}",
    tag = "workspace_groups",
    params(
        ("id" = String, Path, description = "The group"),
        ("sub_workspace_id" = String, Path, description = "The workspace to detach"),
    ),
    responses(
        (status = 204, description = "Detached; the workspace survives, ungrouped"),
        (status = 403, description = "Only the workspace's owner may move it out of a group"),
        (status = 404, description = "No such group here, or that workspace is not in it"),
    ),
)]
async fn remove_workspace(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, workspace_id)): Path<(WorkspaceGroupId, WorkspaceId)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WorkspaceWrite)
        .map_err(map_auth_error)?;
    let person = require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let mut tx = scope.begin(state.ctx.pool()).await?;
    let (current, owner) = repo::workspace_binding(&mut tx, workspace_id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    if current != Some(id) {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    if owner != person.as_uuid() {
        return Err(ApiError::with_detail(
            ErrorCode::InsufficientRole,
            "moving a workspace out of a group is its owner's decision, and you do not own \
             that workspace",
        ));
    }
    let detached = repo::detach_workspace(&mut tx, id, workspace_id, state.ctx.now()).await?;
    tx.commit().await.map_err(tp_db::DbError::from)?;

    if detached {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

// ── Members ─────────────────────────────────────────────────────────────────

/// Filters for `GET /workspace_groups/{id}/members`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct MemberQuery {
    /// One role: `viewer`, `editor` or `admin`.
    pub role: Option<String>,
}

/// The grants held at this group.
///
/// Keyset-paginated on `(created_at, id)`.
#[utoipa::path(
    get,
    path = "/workspace_groups/{id}/members",
    tag = "workspace_groups",
    params(("id" = String, Path, description = "The group"), MemberQuery),
    responses(
        (status = 200, description = "A page of grants, newest first"),
        (status = 403, description = "Your role does not permit this"),
        (status = 404, description = "No group with that id is administered by this workspace"),
    ),
)]
async fn list_members(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<WorkspaceGroupId>,
    Query(query): Query<MemberQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<GroupMemberView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MemberRead)
        .map_err(map_auth_error)?;
    require_role(&scoped, Role::Admin)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let role = match query.role.as_deref() {
        None => None,
        Some(text) => Some(parse_role(text)?),
    };
    let fingerprint = filter_fingerprint(&[("role", query.role.as_deref().unwrap_or_default())]);
    let sort = pagination.sort_key(&[SORT_CREATED], SORT_CREATED)?;
    let after = keyset(pagination.cursor(sort, &fingerprint)?);

    let mut conn = scope.acquire(state.ctx.pool()).await?;
    let rows = repo::list_members(&mut conn, id, role, after, pagination.fetch_limit()).await?;
    drop(conn);

    let views: Vec<GroupMemberView> = rows.iter().map(GroupMemberView::from).collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_CREATED,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id),
    )?))
}

/// `POST /workspace_groups/{id}/members`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AddMemberRequest {
    /// The person to grant access to.
    #[schema(value_type = String, format = Uuid)]
    pub user_id: UserId,
    /// `viewer`, `editor` or `admin`. Never `owner`.
    pub role: String,
    /// Grant across every workspace in the group, **including ones added
    /// later**. Mutually exclusive with `workspace_ids`.
    pub all_workspaces: Option<bool>,
    /// The explicit list. Mutually exclusive with `all_workspaces`.
    #[schema(value_type = Option<Vec<String>>)]
    pub workspace_ids: Option<Vec<WorkspaceId>>,
}

impl Validate for AddMemberRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_role(&self.role, &mut errors);
        validate_coverage(
            self.all_workspaces,
            self.workspace_ids.as_deref(),
            &mut errors,
        );
        errors.into_result()
    }
}

/// `owner` is refused here, not silently downgraded.
///
/// `workspace_group_member`'s `role <> 'owner'` check is the authority.
/// Ownership is a property of one workspace — `member_one_owner_per_workspace`
/// is an exclusion constraint — so "owner across seven workspaces" is not a
/// grant this product can make, and pretending to make it would be worse than
/// refusing.
fn validate_role(role: &str, errors: &mut tp_domain::error::ValidationErrors) {
    match Role::parse(role) {
        Some(Role::Owner) => errors.field(
            "/role",
            "invalid_enum_value",
            "a group grant cannot be `owner`; ownership belongs to one workspace and is \
             transferred there",
        ),
        Some(_) => {}
        None => errors.field(
            "/role",
            "invalid_enum_value",
            "must be `viewer`, `editor` or `admin`",
        ),
    }
}

/// Exactly one coverage rule, named explicitly.
///
/// Defaulting a missing rule to "every workspace" would make the broadest
/// possible grant the one you get by forgetting a field.
fn validate_coverage(
    all_workspaces: Option<bool>,
    workspace_ids: Option<&[WorkspaceId]>,
    errors: &mut tp_domain::error::ValidationErrors,
) {
    let all = all_workspaces.unwrap_or(false);
    let explicit = workspace_ids.is_some_and(|ids| !ids.is_empty());
    if all && explicit {
        errors.field(
            "/all_workspaces",
            "conflicting_parameters",
            "supply either `all_workspaces: true` or a non-empty `workspace_ids`, not both",
        );
    } else if !all && !explicit {
        errors.field(
            "/workspace_ids",
            "required",
            "a grant must name the workspaces it covers, or set `all_workspaces: true`",
        );
    }
}

/// Grant a person access at the group level.
#[utoipa::path(
    post,
    path = "/workspace_groups/{id}/members",
    tag = "workspace_groups",
    params(("id" = String, Path, description = "The group")),
    request_body = AddMemberRequest,
    responses(
        (status = 201, description = "The grant", body = GroupMemberView),
        (status = 401, description = "An API key cannot be recorded as the granter"),
        (status = 403, description = "Only an owner of the group's admin workspace may grant"),
        (status = 404, description = "No group with that id is administered by this workspace"),
        (status = 409, description = "That person already holds a live grant in this group"),
        (status = 422, description = "Bad role, or no coverage rule"),
    ),
)]
async fn add_member(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<WorkspaceGroupId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<AddMemberRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MemberWrite)
        .map_err(map_auth_error)?;
    let person = require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let role = parse_role(&body.role)?;
    let all_workspaces = body.all_workspaces.unwrap_or(false);
    let requested: Vec<WorkspaceId> = body.workspace_ids.clone().unwrap_or_default();

    let ctx = state.ctx.clone();
    let tenant_workspace = scoped.tenant.workspace_id;

    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        tenant_workspace,
        StatusCode::CREATED,
        move || async move {
            let mut tx = scope.begin(ctx.pool()).await?;
            let covered = resolve_coverage(&mut tx, id, &requested).await?;
            let now = ctx.now();
            let member = repo::add_member(
                &mut tx,
                id,
                Uuid::now_v7(),
                body.user_id,
                role,
                all_workspaces,
                person,
                now,
            )
            .await
            .map_err(conflict_as_already_granted)?;
            if !all_workspaces {
                repo::set_member_workspaces(&mut tx, id, member.id, &covered, now).await?;
            }
            let stored = repo::find_member(&mut tx, id, member.id)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
            tx.commit().await.map_err(tp_db::DbError::from)?;

            serde_json::to_value(GroupMemberView::from(&stored))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// `PATCH /workspace_groups/{id}/members/{mid}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchMemberRequest {
    /// The new role.
    pub role: Option<String>,
    /// Switch the grant to follow the whole group.
    pub all_workspaces: Option<bool>,
    /// The new explicit list. Only meaningful when the grant is not
    /// `all_workspaces`.
    #[schema(value_type = Option<Vec<String>>)]
    pub workspace_ids: Option<Vec<WorkspaceId>>,
}

impl Validate for PatchMemberRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::new();
        if let Some(role) = self.role.as_deref() {
            validate_role(role, &mut errors);
        }
        if self.all_workspaces == Some(true)
            && self
                .workspace_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty())
        {
            errors.field(
                "/all_workspaces",
                "conflicting_parameters",
                "supply either `all_workspaces: true` or a non-empty `workspace_ids`, not both",
            );
        }
        errors.into_result()
    }
}

/// Change a grant's role or the workspaces it covers.
#[utoipa::path(
    patch,
    path = "/workspace_groups/{id}/members/{mid}",
    tag = "workspace_groups",
    params(
        ("id" = String, Path, description = "The group"),
        ("mid" = String, Path, description = "The grant"),
    ),
    request_body = PatchMemberRequest,
    responses(
        (status = 200, description = "The grant", body = GroupMemberView),
        (status = 401, description = "An API key cannot change a grant"),
        (status = 403, description = "Only an owner of the group's admin workspace may change a grant"),
        (status = 404, description = "No such group here, or no such grant in it"),
        (status = 422, description = "Bad role, or a workspace that is not in this group"),
    ),
)]
async fn patch_member(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, member_id)): Path<(WorkspaceGroupId, Uuid)>,
    ValidJson(body): ValidJson<PatchMemberRequest>,
) -> Result<Json<GroupMemberView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MemberWrite)
        .map_err(map_auth_error)?;
    require_person_owner(&scoped)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let role = match body.role.as_deref() {
        None => None,
        Some(text) => Some(parse_role(text)?),
    };

    let mut tx = scope.begin(state.ctx.pool()).await?;
    let now = state.ctx.now();
    let changed =
        repo::update_member(&mut tx, id, member_id, role, body.all_workspaces, now).await?;
    if !changed {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    if let Some(requested) = body.workspace_ids.as_deref() {
        let covered = resolve_coverage(&mut tx, id, requested).await?;
        repo::set_member_workspaces(&mut tx, id, member_id, &covered, now).await?;
    }
    let stored = repo::find_member(&mut tx, id, member_id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    tx.commit().await.map_err(tp_db::DbError::from)?;

    Ok(Json(GroupMemberView::from(&stored)))
}

/// Revoke a grant.
///
/// **Group access only.** A per-workspace membership the same person holds is
/// untouched — revoking an agency grant must not evict somebody from a
/// workspace they were invited to directly.
#[utoipa::path(
    delete,
    path = "/workspace_groups/{id}/members/{mid}",
    tag = "workspace_groups",
    params(
        ("id" = String, Path, description = "The group"),
        ("mid" = String, Path, description = "The grant"),
    ),
    responses(
        (status = 204, description = "Revoked; per-workspace memberships survive"),
        (status = 403, description = "Your role does not permit this"),
        (status = 404, description = "No such group here, or no such grant in it"),
    ),
)]
async fn remove_member(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, member_id)): Path<(WorkspaceGroupId, Uuid)>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::MemberWrite)
        .map_err(map_auth_error)?;
    require_role(&scoped, Role::Owner)?;
    let credential = credential(&scoped)?;
    let (_, scope) = open_group(&state, &scoped, credential, id).await?;

    let mut conn = scope.acquire(state.ctx.pool()).await?;
    let revoked = repo::revoke_member(&mut conn, id, member_id, state.ctx.now()).await?;
    drop(conn);

    if revoked {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Turn a requested workspace list into the list that will actually be stored,
/// refusing anything that is not in the group.
///
/// The repository insert already filters to the group's workspaces, so an
/// unknown id would be dropped rather than stored. Dropping it silently is the
/// failure that matters: the operator believes they granted access to eight
/// workspaces and the row says six. So the mismatch is a `422` naming the
/// offending ids.
async fn resolve_coverage(
    conn: &mut sqlx::PgConnection,
    group: WorkspaceGroupId,
    requested: &[WorkspaceId],
) -> Result<Vec<Uuid>, ApiError> {
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let in_group = repo::workspaces(conn, group).await?;
    let mut resolved = Vec::with_capacity(requested.len());
    let mut unknown = Vec::new();
    for wanted in requested {
        if in_group
            .iter()
            .any(|workspace| workspace.workspace_id == *wanted)
        {
            resolved.push(wanted.as_uuid());
        } else {
            unknown.push(wanted.to_string());
        }
    }
    if unknown.is_empty() {
        Ok(resolved)
    } else {
        Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "these workspaces are not in this group, so a grant cannot cover them: {}",
                unknown.join(", ")
            ),
        )
        .with_field_error(tp_domain::FieldError::new(
            "/workspace_ids",
            "not_in_group",
            "every workspace must already be attached to this group",
        )))
    }
}

/// Parse a role from a query parameter or a body, as a `400`.
fn parse_role(value: &str) -> Result<Role, ApiError> {
    Role::parse(value).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!("`{value}` is not a role. Accepted: viewer, editor, admin"),
        )
    })
}

/// `workspace_group_admin_workspace_key` refused the insert.
fn conflict_as_group_exists(error: tp_db::DbError) -> ApiError {
    match error {
        tp_db::DbError::Conflict { .. } => ApiError::with_detail(
            ErrorCode::ResourceInUse,
            "this workspace already administers a group; a workspace is the control plane for \
             at most one",
        ),
        other => ApiError::from(other),
    }
}

/// `workspace_group_member_key` refused the insert.
fn conflict_as_already_granted(error: tp_db::DbError) -> ApiError {
    match error {
        tp_db::DbError::Conflict { .. } => ApiError::with_detail(
            ErrorCode::AlreadyMember,
            "that person already holds a live grant in this group; change it rather than \
             adding a second",
        ),
        other => ApiError::from(other),
    }
}

/// The `(created_at, id)` anchor a cursor carries, if it carries one.
fn keyset(cursor: Option<crate::extract::Cursor>) -> Option<(DateTime<Utc>, Uuid)> {
    let cursor = cursor?;
    let at = cursor
        .keys
        .first()
        .and_then(|value| value.as_str())
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|at| at.with_timezone(&Utc))?;
    Some((at, cursor.id))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn every_route_this_module_registers_is_reachable() {
        let (_, api) = routes().split_for_parts();
        let paths: Vec<&str> = api.paths.paths.keys().map(String::as_str).collect();
        for expected in [
            "/workspace_groups",
            "/workspace_groups/{id}",
            "/workspace_groups/{id}/workspaces",
            "/workspace_groups/{id}/workspaces/{sub_workspace_id}",
            "/workspace_groups/{id}/members",
            "/workspace_groups/{id}/members/{mid}",
        ] {
            assert!(
                paths.contains(&expected),
                "`{expected}` is not in the OpenAPI document; registered: {paths:?}"
            );
        }
    }

    #[test]
    fn a_group_grant_can_never_be_owner() {
        // `workspace_group_member` carries `check (role <> 'owner')`, and
        // `member_one_owner_per_workspace` is an exclusion constraint: there is
        // exactly one owner per workspace and it cannot be granted in bulk.
        // Accepting `owner` here would be a 500 from the database, or worse, a
        // promise the product cannot keep.
        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_role("owner", &mut errors);
        assert!(errors.into_result().is_err());

        for role in ["viewer", "editor", "admin"] {
            let mut errors = tp_domain::error::ValidationErrors::new();
            validate_role(role, &mut errors);
            assert!(errors.into_result().is_ok(), "{role} is a valid grant");
        }
    }

    #[test]
    fn a_grant_must_name_its_coverage_rather_than_defaulting_to_everything() {
        // The failure this refuses is the broadest possible grant arriving by
        // omission: a body with no coverage rule must not mean "every
        // workspace, including ones added later".
        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_coverage(None, None, &mut errors);
        assert!(errors.into_result().is_err(), "no rule is not a rule");

        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_coverage(Some(false), Some(&[]), &mut errors);
        assert!(
            errors.into_result().is_err(),
            "an empty list covers nothing"
        );

        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_coverage(Some(true), Some(&[WorkspaceId::new()]), &mut errors);
        assert!(
            errors.into_result().is_err(),
            "two coverage rules disagree; the API must not pick one"
        );

        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_coverage(Some(true), None, &mut errors);
        assert!(errors.into_result().is_ok());

        let mut errors = tp_domain::error::ValidationErrors::new();
        validate_coverage(None, Some(&[WorkspaceId::new()]), &mut errors);
        assert!(errors.into_result().is_ok());
    }

    #[test]
    fn the_name_bound_matches_the_schemas_check_constraint() {
        // `length(btrim(name)) between 1 and 80`. A looser value here means the
        // database rejects a request the API accepted, which surfaces as a 500.
        assert_eq!(MAX_GROUP_NAME_CHARS, 80);
        assert!(
            CreateGroupRequest {
                name: "  ".to_owned()
            }
            .validate()
            .is_err(),
            "a name of only whitespace is not a name; `btrim` in the constraint agrees"
        );
        assert!(
            CreateGroupRequest {
                name: "x".repeat(MAX_GROUP_NAME_CHARS + 1)
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_bound_credential_reports_its_group_and_a_person_does_not() {
        // The repository predicate takes `credential_group` straight from
        // this. A `Person` returning `Some(..)` would widen every group read to
        // a group id the request could choose, which is the exact substitution
        // this module exists to avoid.
        let group = WorkspaceGroupId::new();
        assert_eq!(GroupCredential::Bound(group).group(), Some(group));
        assert_eq!(GroupCredential::Person.group(), None);
    }
}
