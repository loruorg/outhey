//! Agency groups: one operator running many client workspaces.
//!
//! `0008_tenancy_workspace_group.sql` has held these three tables since the
//! foundation slice and nothing could read or write any of them. This module is
//! the missing half.
//!
//! # The scoping rule, spelled out because it is the sharpest one here
//!
//! A group **spans** workspaces. That makes it the one aggregate where the
//! usual "first predicate is `workspace_id = $1`" shape cannot be written
//! literally, and it is exactly the shape where a mistake becomes a
//! cross-tenant read. So every function below is scoped by one of two facts,
//! both of which are established *before* the call:
//!
//! 1. **`admin_workspace`** — the workspace the caller's scope authorises,
//!    which must be the group's control plane (`workspace_group.admin_workspace_id`).
//!    This is the session path. The connection still comes from
//!    `WorkspaceScope::authorized(admin_workspace, actor)`.
//! 2. **`credential_group`** — the group a group-bound API key is issued
//!    against, taken from `WorkspaceScope::workspace_group_id()`. It arrives
//!    from the credential, never from a header or a body.
//!
//! Neither is a substitute for scoping. The connection is scoped either way;
//! group membership is the *reason* the row is visible, and the SQL says so in
//! its own predicate rather than leaving it to the policy.
//!
//! The row-level policies in `0008` agree, and are worth reading alongside
//! this file, because they are what makes a mistake here fail closed:
//!
//! * `workspace_group_visible` admits a row when `id = tp_current_workspace_group()`
//!   or the caller is a live member of the group's admin workspace — and
//!   `tp_current_user()` is empty for an API-key actor, so a workspace-bound
//!   key sees nothing here at all. The HTTP layer refuses that credential up
//!   front rather than handing back a silent empty list.
//! * `workspace_group_member_visible` admits `user_id = tp_current_user()` or
//!   `group_id = tp_current_workspace_group()`, and its `with check` names
//!   only the second. **Writing a group membership therefore requires the
//!   scope to carry the group** — which is why the handlers call
//!   `WorkspaceScope::with_group` only after reading the group back through
//!   [`find`].
//!
//! # What a group membership does, exactly
//!
//! It records a grant: a user, a role, and either every workspace in the group
//! (`all_workspaces`, which follows the group as workspaces are added) or an
//! explicit list. [`covers`] is the single predicate that answers "does this
//! grant reach this workspace", and it re-checks that the workspace is *still*
//! in the group. A membership row is never itself an authorisation: a caller
//! still resolves a named workspace, and the repository call is still scoped to
//! that workspace.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::auth::Role;
use tp_domain::ids::{UserId, WorkspaceGroupId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;

/// One agency group.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WorkspaceGroupRow {
    /// Primary key.
    pub id: WorkspaceGroupId,
    /// Operator-facing name.
    pub name: String,
    /// The group's control plane. `owner` here is what authorises group-wide
    /// keys and group member grants.
    pub admin_workspace_id: WorkspaceId,
    /// Who created it, when that user still exists.
    pub created_by_user_id: Option<Uuid>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Every column a group read returns.
///
/// A macro rather than a `const` so it composes with `concat!` into a
/// `&'static str`; `sqlx` 0.9 accepts only literal SQL.
macro_rules! group_columns {
    () => {
        "id, name, admin_workspace_id, created_by_user_id, created_at, updated_at"
    };
}

/// A page of groups, newest first, keyed on `(created_at, id)`.
///
/// At most one row can match `admin_workspace_id` — `workspace_group_admin_workspace_key`
/// is unique — so this is a one-row list in practice. It is keyset-paginated
/// anyway, because a list endpoint that is small today and unpaginated is a
/// list endpoint that is large tomorrow and still unpaginated.
// outhey:cross-tenant-ok a group spans workspaces by definition. The scope is
// the authorised admin workspace, or the group a group-bound credential is
// issued against; both are named in the predicate and neither comes from the
// request body.
pub async fn list(
    conn: &mut PgConnection,
    admin_workspace: WorkspaceId,
    credential_group: Option<WorkspaceGroupId>,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<WorkspaceGroupRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        group_columns!(),
        " from workspace_group \
          where (admin_workspace_id = $1 or ($2::uuid is not null and id = $2)) \
            and deleted_at is null \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    sqlx::query_as::<_, WorkspaceGroupRow>(SQL)
        .bind(admin_workspace.as_uuid())
        .bind(credential_group.map(|id| id.as_uuid()))
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// [`find`]'s statement, named so the test below can assert the scoping
/// disjunction without a database.
///
/// The disjunction is the whole authorisation of the group surface. `find` is
/// the single production entry point to a `workspace_group` row —
/// `v1/workspace_groups.rs::open_group` is its only caller, and all eight group
/// routes go through `open_group` — so whatever this predicate admits is
/// exactly what a caller may rename, delete, attach to, detach from, and grant
/// access over.
const FIND_SQL: &str = concat!(
    "select ",
    group_columns!(),
    " from workspace_group \
      where (admin_workspace_id = $1 or ($2::uuid is not null and id = $2)) \
        and deleted_at is null and id = $3"
);

/// One group, by the same two facts [`list`] is scoped by.
// outhey:cross-tenant-ok see `list`.
pub async fn find(
    conn: &mut PgConnection,
    admin_workspace: WorkspaceId,
    credential_group: Option<WorkspaceGroupId>,
    id: WorkspaceGroupId,
) -> Result<Option<WorkspaceGroupRow>, DbError> {
    sqlx::query_as::<_, WorkspaceGroupRow>(FIND_SQL)
        .bind(admin_workspace.as_uuid())
        .bind(credential_group.map(|id| id.as_uuid()))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// Create a group whose control plane is `admin_workspace`.
///
/// A workspace administers at most one group; a second attempt surfaces as
/// [`DbError::Conflict`] on `workspace_group_admin_workspace_key`.
pub async fn create(
    conn: &mut PgConnection,
    admin_workspace: WorkspaceId,
    id: WorkspaceGroupId,
    name: &str,
    created_by: UserId,
    now: DateTime<Utc>,
) -> Result<WorkspaceGroupRow, DbError> {
    const SQL: &str = concat!(
        "insert into workspace_group \
           (id, name, admin_workspace_id, created_by_user_id, created_at, updated_at) \
         values ($2, $3, $1, $4, $5, $5) returning ",
        group_columns!()
    );
    sqlx::query_as::<_, WorkspaceGroupRow>(SQL)
        .bind(admin_workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(name)
        .bind(created_by.as_uuid())
        .bind(now)
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// Rename a group.
pub async fn rename(
    conn: &mut PgConnection,
    admin_workspace: WorkspaceId,
    id: WorkspaceGroupId,
    name: &str,
    now: DateTime<Utc>,
) -> Result<Option<WorkspaceGroupRow>, DbError> {
    const SQL: &str = concat!(
        "update workspace_group set name = $3, updated_at = $4 \
          where admin_workspace_id = $1 and id = $2 and deleted_at is null returning ",
        group_columns!()
    );
    sqlx::query_as::<_, WorkspaceGroupRow>(SQL)
        .bind(admin_workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(name)
        .bind(now)
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// Soft-delete a group.
///
/// Soft, so the audit trail keeps a referent and so the `on delete cascade`
/// from `api_key.workspace_group_id` never silently destroys an agency's
/// credentials. The handler refuses while any live group-bound key or any
/// still-attached workspace would be affected.
pub async fn soft_delete(
    conn: &mut PgConnection,
    admin_workspace: WorkspaceId,
    id: WorkspaceGroupId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "update workspace_group set deleted_at = $3, updated_at = $3 \
          where admin_workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(admin_workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// How many live API keys are bound to this group.
///
/// Deleting the group would cascade them away, which is a revocation nobody
/// asked for. The handler turns a non-zero count into `409`.
// outhey:cross-tenant-ok a group-bound key has no workspace by construction —
// `api_key_binds_to_exactly_one_scope` in 0010 forbids it. The predicate names
// the group, and `api_key_tenant_or_group` admits it when the scope carries that
// group (or is the system scope).
pub async fn live_key_count(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
) -> Result<i64, DbError> {
    let (count,) = sqlx::query_as::<_, (i64,)>(
        "select count(*) from api_key \
          where workspace_group_id = $1 and revoked_at is null",
    )
    .bind(group.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

// ── The workspaces in a group ───────────────────────────────────────────────

/// One sub-workspace of a group.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GroupWorkspaceRow {
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// Its name.
    pub name: String,
    /// Its slug.
    pub slug: String,
    /// Its owner. The one person who may move it in or out of a group —
    /// `workspace_member_visible`'s `with check` says so, and so does this
    /// module.
    pub owner_user_id: Uuid,
}

/// Every workspace currently attached to the group.
///
/// Visible because `workspace_member_visible` admits
/// `group_id = tp_current_workspace_group()`, so the caller must already hold a
/// scope carrying the group.
// outhey:cross-tenant-ok listing an agency's sub-workspaces is the feature.
// The predicate names the group and the connection carries it.
pub async fn workspaces(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
) -> Result<Vec<GroupWorkspaceRow>, DbError> {
    sqlx::query_as::<_, GroupWorkspaceRow>(
        "select id as workspace_id, name, slug, owner_user_id from workspace \
          where group_id = $1 and deleted_at is null order by name, id",
    )
    .bind(group.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Which group a workspace currently belongs to, and who owns it.
///
/// Read before an attach so "already in another group" is a `409` naming the
/// fact, rather than an update that quietly does nothing.
// outhey:cross-tenant-ok the caller is attaching this workspace to a group it
// administers; `workspace_member_visible` still requires the caller to be a
// member of it, and the handler additionally requires them to own it.
pub async fn workspace_binding(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<(Option<WorkspaceGroupId>, Uuid)>, DbError> {
    let row = sqlx::query_as::<_, (Option<WorkspaceGroupId>, Uuid)>(
        "select group_id, owner_user_id from workspace \
          where id = $1 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row)
}

/// [`attach_workspace`]'s statement, named so the test below can assert the
/// guard without a database.
const ATTACH_WORKSPACE_SQL: &str = "update workspace set group_id = $1, updated_at = $3 \
      where id = $2 and deleted_at is null and group_id is null \
        and not tp_is_system()";

/// [`detach_workspace`]'s statement.
const DETACH_WORKSPACE_SQL: &str = "update workspace set group_id = null, updated_at = $3 \
      where id = $2 and group_id = $1 and deleted_at is null \
        and not tp_is_system()";

/// Attach a workspace to a group.
///
/// `group_id is null` in the predicate, so this can never move a workspace out
/// of somebody else's group: the caller must detach it first, from the group
/// that holds it.
///
/// `not tp_is_system()` for the reason spelled out on
/// `repo::workspace::never_system_scoped` — the same clause, written out
/// because a `macro_rules!` in a sibling module is not in scope here and
/// `repo/mod.rs` is not ours to edit (SPEC.md §5.0 rule 2). This is the sharpest
/// of the `workspace` writes: `group_id` is the third arm of
/// `workspace_member_visible`'s USING clause, so a system-scope connection that
/// could set it would be able to move any ungrouped workspace in the instance
/// into a group of its choosing, and every credential bound to that group would
/// then read the workspace legitimately.
pub async fn attach_workspace(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(ATTACH_WORKSPACE_SQL)
        .bind(group.as_uuid())
        .bind(workspace.as_uuid())
        .bind(now)
        .execute(conn)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Detach a workspace from a group. **The workspace survives, ungrouped.**
///
/// `not tp_is_system()` for the same reason as [`attach_workspace`]: detaching
/// is as much a change to somebody else's tenant as attaching, and moving a
/// workspace out from under an agency's credentials is a denial of service that
/// no background job has any business performing.
pub async fn detach_workspace(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(DETACH_WORKSPACE_SQL)
        .bind(group.as_uuid())
        .bind(workspace.as_uuid())
        .bind(now)
        .execute(conn)
        .await?;
    Ok(done.rows_affected() > 0)
}

// ── Members ─────────────────────────────────────────────────────────────────

/// One group-level grant.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GroupMemberRow {
    /// Primary key.
    pub id: Uuid,
    /// The group.
    pub group_id: WorkspaceGroupId,
    /// The person.
    pub user_id: UserId,
    /// Their role across the covered workspaces. Never `owner`; the schema's
    /// `role <> 'owner'` check enforces it, because ownership is a property of
    /// one workspace and cannot be granted in bulk.
    pub role: Role,
    /// `true` follows the group: workspaces added later are covered
    /// automatically.
    pub all_workspaces: bool,
    /// The explicit list, meaningful only when `all_workspaces` is false.
    pub workspace_ids: Vec<Uuid>,
    /// Who granted it.
    pub granted_by_user_id: Option<Uuid>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Every column a member read returns, including the resolved workspace list.
macro_rules! member_columns {
    () => {
        "m.id, m.group_id, m.user_id, m.role, m.all_workspaces, \
         coalesce((select array_agg(mw.workspace_id order by mw.workspace_id) \
                     from workspace_group_member_workspace mw \
                    where mw.group_member_id = m.id), '{}'::uuid[]) as workspace_ids, \
         m.granted_by_user_id, m.created_at, m.updated_at"
    };
}

/// A page of group members, newest first, keyed on `(created_at, id)`.
// outhey:cross-tenant-ok a group membership is not a workspace row. The
// predicate names the group, and `workspace_group_member_visible` admits it
// only when the connection carries that group or the row is the caller's own.
pub async fn list_members(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    role: Option<Role>,
    after: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<GroupMemberRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        member_columns!(),
        " from workspace_group_member m \
          where m.group_id = $1 and m.revoked_at is null \
            and ($2::workspace_role is null or m.role = $2) \
            and ($3::timestamptz is null or (m.created_at, m.id) < ($3, $4)) \
          order by m.created_at desc, m.id desc limit $5"
    );
    let (at, id) = after.map_or((None, None), |(at, id)| (Some(at), Some(id)));
    sqlx::query_as::<_, GroupMemberRow>(SQL)
        .bind(group.as_uuid())
        .bind(role)
        .bind(at)
        .bind(id)
        .bind(limit)
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// One group member by id, within the group.
// outhey:cross-tenant-ok see `list_members`.
pub async fn find_member(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    id: Uuid,
) -> Result<Option<GroupMemberRow>, DbError> {
    const SQL: &str = concat!(
        "select ",
        member_columns!(),
        " from workspace_group_member m \
          where m.group_id = $1 and m.id = $2 and m.revoked_at is null"
    );
    sqlx::query_as::<_, GroupMemberRow>(SQL)
        .bind(group.as_uuid())
        .bind(id)
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// Grant a user group-level access.
///
/// A second live grant for the same `(group, user)` surfaces as
/// [`DbError::Conflict`] on `workspace_group_member_key`.
pub async fn add_member(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    id: Uuid,
    user: UserId,
    role: Role,
    all_workspaces: bool,
    granted_by: UserId,
    now: DateTime<Utc>,
) -> Result<GroupMemberRow, DbError> {
    sqlx::query(
        "insert into workspace_group_member \
           (id, group_id, user_id, role, all_workspaces, granted_by_user_id, \
            created_at, updated_at) \
         values ($2, $1, $3, $4, $5, $6, $7, $7)",
    )
    .bind(group.as_uuid())
    .bind(id)
    .bind(user.as_uuid())
    .bind(role)
    .bind(all_workspaces)
    .bind(granted_by.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;
    find_member(conn, group, id)
        .await?
        .ok_or(DbError::NotFound {
            entity: "workspace_group_member",
        })
}

/// Change a grant's role or coverage rule.
pub async fn update_member(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    id: Uuid,
    role: Option<Role>,
    all_workspaces: Option<bool>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "update workspace_group_member \
            set role = coalesce($3, role), \
                all_workspaces = coalesce($4, all_workspaces), \
                updated_at = $5 \
          where group_id = $1 and id = $2 and revoked_at is null",
    )
    .bind(group.as_uuid())
    .bind(id)
    .bind(role)
    .bind(all_workspaces)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Replace a grant's explicit workspace list.
///
/// The rows are deleted and reinserted rather than diffed: the join table
/// carries nothing but the pair and a timestamp, so a diff would be more code
/// for the same result.
pub async fn set_member_workspaces(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    id: Uuid,
    workspaces: &[Uuid],
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "delete from workspace_group_member_workspace \
          where group_member_id = $1 \
            and exists (select 1 from workspace_group_member m \
                         where m.id = $1 and m.group_id = $2)",
    )
    .bind(id)
    .bind(group.as_uuid())
    .execute(&mut *conn)
    .await?;

    if workspaces.is_empty() {
        return Ok(());
    }

    // A single insert from `unnest`, so N workspaces cost one round trip. The
    // `select` filters to workspaces that are actually in this group, which is
    // the guard that stops a body naming somebody else's tenant from becoming
    // a grant.
    sqlx::query(
        "insert into workspace_group_member_workspace (group_member_id, workspace_id, created_at) \
         select $1, w.id, $4 from workspace w \
          where w.id = any($3::uuid[]) and w.group_id = $2 and w.deleted_at is null \
         on conflict do nothing",
    )
    .bind(id)
    .bind(group.as_uuid())
    .bind(workspaces)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Revoke a grant.
///
/// **Group access only.** A per-workspace `member` row the same person holds is
/// untouched: revoking an agency grant must not evict somebody from a workspace
/// they were invited to directly.
pub async fn revoke_member(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "update workspace_group_member set revoked_at = $3, updated_at = $3 \
          where group_id = $1 and id = $2 and revoked_at is null",
    )
    .bind(group.as_uuid())
    .bind(id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// **Does this group grant reach this workspace?**
///
/// The one predicate any enforcement path may use, and the reason it is one
/// function rather than a condition spelled out at each call site. Three things
/// must hold together, and dropping any of them turns a group grant into a
/// cross-tenant read:
///
/// 1. the user holds a live grant in this group;
/// 2. the grant covers the workspace — either `all_workspaces`, or the
///    workspace is on the explicit list;
/// 3. **the workspace is still in the group.** Without this a workspace
///    detached from an agency last month would still be reachable through a
///    grant issued while it was attached.
///
/// It answers a question. It does not scope a query: the caller still opens its
/// connection with `WorkspaceScope::authorized(workspace, actor)` for the
/// workspace that was *named*.
// outhey:cross-tenant-ok this is the cross-tenant question itself, asked in
// one place so that every answer is the same answer.
pub async fn covers(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
    user: UserId,
    workspace: WorkspaceId,
) -> Result<Option<Role>, DbError> {
    let row = sqlx::query_as::<_, (Role,)>(
        "select m.role from workspace_group_member m \
          where m.group_id = $1 and m.user_id = $2 and m.revoked_at is null \
            and (m.all_workspaces \
                 or exists (select 1 from workspace_group_member_workspace mw \
                             where mw.group_member_id = m.id and mw.workspace_id = $3)) \
            and exists (select 1 from workspace w \
                         where w.id = $3 and w.group_id = $1 and w.deleted_at is null) \
          limit 1",
    )
    .bind(group.as_uuid())
    .bind(user.as_uuid())
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(role,)| role))
}

/// How many live grants this group holds.
///
/// Read on a connection whose scope carries the group, because
/// `workspace_group_member_visible` otherwise shows the caller only their own
/// row — and a count of one presented as the group's total is worse than no
/// count.
// outhey:cross-tenant-ok see `list_members`.
pub async fn member_count(
    conn: &mut PgConnection,
    group: WorkspaceGroupId,
) -> Result<i64, DbError> {
    let (count,) = sqlx::query_as::<_, (i64,)>(
        "select count(*) from workspace_group_member \
          where group_id = $1 and revoked_at is null",
    )
    .bind(group.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::{ATTACH_WORKSPACE_SQL, DETACH_WORKSPACE_SQL, FIND_SQL};

    #[test]
    fn find_is_scoped_by_the_admin_workspace_or_the_credentials_own_group() {
        // Measured on this schema, 2026-08-10: prefixing this disjunction with
        // `true or` — which makes the 404 that
        // `v1/workspace_groups.rs::open_group` returns go away — is not a
        // read-only mistake. `open_group` is the single gate on all eight group
        // routes that take a group id, so this clause is the whole of what a
        // caller may rename, delete, attach to, detach from and grant over.
        //
        // Do not reach for `workspace_group_visible` (0008) as the backstop.
        // Two reasons, and the first is decisive:
        //
        // 1. On the shipped deployment it never runs. `docker-compose.yaml`
        //    builds `DATABASE_URL` from `POSTGRES_USER`, which defaults to the
        //    cluster superuser, and a superuser is `BYPASSRLS` — `force row
        //    level security` does not reach it. `outhey_app` exists in the
        //    migrations and nothing in `docker-compose.yaml` or `deploy/` ever
        //    connects as it. This is the same reasoning that puts
        //    `not tp_is_system()` inside the two statements below rather than
        //    in a policy.
        // 2. Even where it does run it is weaker than the handlers. Its person
        //    arm asks merely "are you a live *member* of the group's admin
        //    workspace"; the handlers ask for `owner`, and they ask it of the
        //    caller's *current* workspace.
        //
        // So with the disjunction disabled, a viewer of an agency's control
        // plane who also owns any workspace of their own can act as that
        // workspace — where they are owner — open the agency's group, and
        // `POST /workspace_groups/{id}/members` themselves `admin` across every
        // client in it. `tests/workspace_group_api_scope.rs::
        // a_member_of_the_admin_workspace_cannot_administer_the_group_from_another_workspace`
        // is that exact request, end to end, and it answered `201` with the
        // grant in the body.
        assert!(
            FIND_SQL.contains("(admin_workspace_id = $1 or ($2::uuid is not null and id = $2))"),
            "`find` lost the disjunction that scopes a group read to the caller's own \
             admin workspace or to the group their credential is bound to: {FIND_SQL}"
        );
    }

    #[test]
    fn no_group_statement_short_circuits_its_own_scoping_predicate() {
        // The positive control for the assertion above. Asserting that the
        // disjunction is *present* catches deleting it; it does not catch
        // leaving it in place and neutering it, which is what actually
        // happened here — `where (true or admin_workspace_id = $1 or ...)`
        // still contains every substring an unsuspecting test would look for.
        for (label, sql) in [
            ("find", FIND_SQL),
            ("attach_workspace", ATTACH_WORKSPACE_SQL),
            ("detach_workspace", DETACH_WORKSPACE_SQL),
        ] {
            for tautology in ["true or", "or true", "1=1", "1 = 1"] {
                assert!(
                    !sql.contains(tautology),
                    "`{label}` disables its own scoping predicate with `{tautology}`, so \
                     the clause reads as a boundary and enforces nothing: {sql}"
                );
            }
        }
    }

    #[test]
    fn moving_a_workspace_between_groups_refuses_the_system_scope() {
        // `group_id` is the third arm of `workspace_member_visible`'s USING
        // clause (0004), so whoever can write it can decide who reads the
        // workspace. `0171_workspace_system_read.sql` gives the system scope
        // `for select` and nothing more, but a role with BYPASSRLS — which is
        // what `docker-compose.yaml` ships, since `DATABASE_URL` is built from
        // `POSTGRES_USER` and that defaults to the cluster superuser — never
        // consults a policy at all. The clause is in the statement so the
        // refusal does not depend on the role.
        for (label, sql) in [
            ("attach_workspace", ATTACH_WORKSPACE_SQL),
            ("detach_workspace", DETACH_WORKSPACE_SQL),
        ] {
            assert!(
                sql.contains("not tp_is_system()"),
                "`{label}` rewrites `workspace.group_id` without refusing the \
                 system scope: {sql}"
            );
        }
    }

    #[test]
    fn neither_statement_lost_the_predicate_that_keeps_it_from_stealing_a_workspace() {
        // The positive control. Guarding the system scope must not be mistaken
        // for the *other* two restrictions these statements carry: attach only
        // ever claims an unclaimed workspace, and detach only ever releases one
        // this group actually holds. Dropping either would let one agency take
        // a workspace out of another's group.
        assert!(
            ATTACH_WORKSPACE_SQL.contains("group_id is null"),
            "attach must only claim an ungrouped workspace"
        );
        assert!(
            DETACH_WORKSPACE_SQL.contains("group_id = $1"),
            "detach must only release a workspace this group holds"
        );
    }
}
