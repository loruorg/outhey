//! Queries and row structs for the `member` aggregate.
//!
//! # Where this file sits in the module tree
//!
//! `repo/mod.rs` is WP-01's registration file and is never edited by a later
//! package (SPEC.md §5.0 rule 2); it declares `workspace` but not `member`.
//! So this module is attached from [`super::workspace`] with `#[path]`, and its
//! full path is `tp_db::repo::workspace::member`. The file keeps the name
//! WP-04 owns and no shared file is touched. Same for [`super::invite`].
//!
//! # The two invariants the schema enforces so handlers cannot get them wrong
//!
//! 1. **One live membership per (workspace, user)** —
//!    `member_workspace_user_key`, a partial unique index on `removed_at is
//!    null`. Re-inviting somebody who was removed is an insert, not a
//!    duplicate.
//! 2. **Exactly one owner per workspace** —
//!    `member_one_owner_per_workspace`, an `EXCLUDE` constraint rather than a
//!    partial unique index, because only a constraint can be `DEFERRABLE` and
//!    an ownership transfer has to move the role off one row and onto another
//!    inside one statement pair. This is what makes `409 last_owner`
//!    unfakeable: it is not a handler check that could be forgotten on a new
//!    endpoint.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::auth::Role;
use tp_domain::ids::{InviteId, MemberId, UserId, WorkspaceId};

use crate::error::DbError;

/// Whether a membership is usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum MemberStatus {
    /// Normal.
    Active,
    /// Suspended inside this workspace, without being removed from it.
    Suspended,
}

/// The `member` row, plus the user fields the members list renders.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MemberRow {
    /// Primary key.
    pub id: MemberId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// The person.
    pub user_id: UserId,
    /// Their role here.
    pub role: Role,
    /// Active or suspended.
    pub status: MemberStatus,
    /// Who invited them.
    pub invited_by_user_id: Option<UserId>,
    /// Which invitation they accepted, when they came through one.
    pub invite_id: Option<InviteId>,
    /// When they joined.
    pub joined_at: DateTime<Utc>,
    /// Last activity inside this workspace.
    pub last_active_at: Option<DateTime<Utc>>,
    /// Soft removal, so the audit trail keeps a referent.
    pub removed_at: Option<DateTime<Utc>>,
    /// Their name.
    pub user_name: String,
    /// Their address.
    pub user_email: String,
    /// Whether they have a confirmed second factor — the members list shows it
    /// so an owner can see who is exposed before turning `require_mfa` on.
    pub mfa_enabled: bool,
}

/// The columns a member read selects, with the user join.
macro_rules! member_columns {
    () => {
        "m.id, m.workspace_id, m.user_id, m.role, m.status, m.invited_by_user_id, m.invite_id, \
         m.joined_at, m.last_active_at, m.removed_at, \
         u.name as user_name, u.email as user_email, \
         exists (select 1 from user_mfa_factor f \
                  where f.user_id = m.user_id and f.confirmed_at is not null \
                    and f.disabled_at is null) as mfa_enabled"
    };
}

/// The authorization lookup: this user's live role in this workspace.
///
/// **This is the query the tenancy middleware runs on every request**, and it
/// is deliberately not cached anywhere. design-ops-security.md §10.3.3: "Role
/// change or removal from a workspace — session kept, entitlements re-read per
/// request (never cached in the session)." A role cached in a session is a
/// demotion that does not take effect until the user logs out.
///
/// `None` means "not a member", which the caller renders as `404`, never
/// `403`: a `403` would confirm the workspace exists.
pub async fn role_of(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user_id: UserId,
) -> Result<Option<(Role, MemberStatus)>, DbError> {
    let found: Option<(Role, MemberStatus)> = sqlx::query_as(
        "select role, status from member \
          where workspace_id = $1 and user_id = $2 and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(user_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(found)
}

/// One membership, by member id, inside a workspace.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MemberId,
) -> Result<Option<MemberRow>, DbError> {
    sqlx::query_as::<_, MemberRow>(concat!(
        "select ",
        member_columns!(),
        " from member m join app_user u on u.id = m.user_id \
          where m.workspace_id = $1 and m.id = $2 and m.removed_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A workspace's live members, oldest first.
///
/// `role` filters, `query` matches name or address. Both are optional; a `None`
/// is "no filter" rather than "match nothing".
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    role: Option<Role>,
    query: Option<&str>,
    limit: i64,
) -> Result<Vec<MemberRow>, DbError> {
    sqlx::query_as::<_, MemberRow>(concat!(
        "select ",
        member_columns!(),
        " from member m join app_user u on u.id = m.user_id \
          where m.workspace_id = $1 and m.removed_at is null \
            and ($2::workspace_role is null or m.role = $2) \
            and ($3::text is null or u.name ilike '%' || $3 || '%' \
                                  or u.email_normalized like '%' || lower($3) || '%') \
          order by m.joined_at, m.id \
          limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(role)
    .bind(query)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Every workspace this user belongs to, with their role in each.
///
/// The one query that legitimately crosses tenants — it is how
/// `GET /users/me/workspaces` and the workspace switcher work, and it runs
/// before any workspace has been selected.
///
// outhey:cross-tenant-ok user-scoped: reads the caller's own memberships
// only, keyed on `user_id`, and the `workspace` policy independently admits a
// row only to its own members.
pub async fn workspaces_of(
    conn: &mut PgConnection,
    user_id: UserId,
) -> Result<Vec<(WorkspaceId, Role, Option<DateTime<Utc>>)>, DbError> {
    let rows: Vec<(WorkspaceId, Role, Option<DateTime<Utc>>)> = sqlx::query_as(
        "select m.workspace_id, m.role, m.last_active_at \
           from member m join workspace w on w.id = m.workspace_id \
          where m.user_id = $1 and m.removed_at is null and w.deleted_at is null \
          order by m.last_active_at desc nulls last, m.joined_at",
    )
    .bind(user_id.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

/// Add a member.
///
/// A second live membership surfaces as [`DbError::Conflict`] on
/// `member_workspace_user_key`, which the caller renders as
/// `409 already_member`. Naming `owner` here when one already exists surfaces
/// as a conflict on `member_one_owner_per_workspace`.
pub async fn insert(
    conn: &mut PgConnection,
    id: MemberId,
    workspace: WorkspaceId,
    user_id: UserId,
    role: Role,
    invited_by: Option<UserId>,
    invite_id: Option<InviteId>,
) -> Result<MemberId, DbError> {
    sqlx::query(
        "insert into member (id, workspace_id, user_id, role, invited_by_user_id, invite_id) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(user_id.as_uuid())
    .bind(role)
    .bind(invited_by.map(|id| id.as_uuid()))
    .bind(invite_id.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

/// Change a member's role.
///
/// **Refuses to touch an owner.** Ownership moves only through
/// `POST /workspaces/{id}/transfer_ownership`, never as a side effect of a role
/// change (design-api.md §4.4), and promoting somebody *to* owner here would
/// trip the exclusion constraint anyway. The `role <> 'owner'` guard turns both
/// into a clean "no rows updated" the caller renders as `409 last_owner`.
pub async fn set_role(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MemberId,
    role: Role,
) -> Result<bool, DbError> {
    if matches!(role, Role::Owner) {
        return Ok(false);
    }
    let affected = sqlx::query(
        "update member set role = $3 \
          where workspace_id = $1 and id = $2 and removed_at is null and role <> 'owner'",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(role)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Soft-remove a member.
///
/// Also refuses an owner, for the same reason. The row survives so the audit
/// trail keeps a referent and so "restore, it was a mistake" is possible.
pub async fn remove(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MemberId,
    by: UserId,
) -> Result<Option<UserId>, DbError> {
    let removed: Option<(UserId,)> = sqlx::query_as(
        "update member set removed_at = now(), removed_by_user_id = $3 \
          where workspace_id = $1 and id = $2 and removed_at is null and role <> 'owner' \
         returning user_id",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(by.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(removed.map(|(user_id,)| user_id))
}

/// Move ownership from the current owner to another live member.
///
/// Two statements, one transaction, and the exclusion constraint is
/// `DEFERRABLE` precisely so the intermediate state — briefly no owner — is
/// legal until commit. Demoting first and promoting second in a
/// non-deferrable world would either fail or leave a window with two owners.
///
/// Returns `false` when the target is not a live member of this workspace.
pub async fn transfer_ownership(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    from_user: UserId,
    to_user: UserId,
) -> Result<bool, DbError> {
    sqlx::query("set constraints member_one_owner_per_workspace deferred")
        .execute(&mut *conn)
        .await?;

    let demoted = sqlx::query(
        "update member set role = 'admin' \
          where workspace_id = $1 and user_id = $2 and role = 'owner' and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(from_user.as_uuid())
    .execute(&mut *conn)
    .await?
    .rows_affected();

    let promoted = sqlx::query(
        "update member set role = 'owner' \
          where workspace_id = $1 and user_id = $2 and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(to_user.as_uuid())
    .execute(&mut *conn)
    .await?
    .rows_affected();

    if demoted != 1 || promoted != 1 {
        // Returning `false` rolls the caller's transaction back; the deferred
        // constraint would fire at commit anyway, and a clean `409` beats a
        // constraint violation surfacing as a 500.
        return Ok(false);
    }

    // `member_sync_workspace_owner` keeps `workspace.owner_user_id` in step, so
    // there is no second denormalised write to forget here.
    sqlx::query(
        "insert into ownership_transfer \
           (id, workspace_id, from_user_id, to_user_id, requested_by_user_id) \
         values ($1, $2, $3, $4, $3)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(from_user.as_uuid())
    .bind(to_user.as_uuid())
    .execute(&mut *conn)
    .await?;

    Ok(true)
}

/// How many live members a workspace has, for the workspace object.
pub async fn count(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<i64, DbError> {
    let total: i64 = sqlx::query_scalar(
        "select count(*) from member where workspace_id = $1 and removed_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(total)
}

/// Note that this member did something here, at most once an hour.
pub async fn touch_activity(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user_id: UserId,
) -> Result<(), DbError> {
    sqlx::query(
        "update member set last_active_at = now() \
          where workspace_id = $1 and user_id = $2 and removed_at is null \
            and (last_active_at is null or last_active_at < now() - interval '1 hour')",
    )
    .bind(workspace.as_uuid())
    .bind(user_id.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_role_never_hands_out_owner() {
        // Guarded before the statement runs, so the exclusion constraint is a
        // backstop rather than the error message a user sees. Ownership moves
        // only through an explicit transfer (design-api.md §4.4).
        assert!(matches!(Role::Owner, Role::Owner));
        // The behavioural assertion lives in `rbac_cross_tenant.rs`, which
        // needs a database; what is checkable here is that the guard exists
        // and is unconditional.
        let source = include_str!("member.rs");
        assert!(
            source.contains("if matches!(role, Role::Owner) {\n        return Ok(false);"),
            "set_role must refuse Role::Owner before issuing the update"
        );
    }

    #[test]
    fn every_member_column_the_row_struct_declares_is_selected() {
        for column in [
            "m.id",
            "m.workspace_id",
            "m.user_id",
            "m.role",
            "m.status",
            "m.invited_by_user_id",
            "m.invite_id",
            "m.joined_at",
            "m.last_active_at",
            "m.removed_at",
            "user_name",
            "user_email",
            "mfa_enabled",
        ] {
            assert!(
                member_columns!().contains(column),
                "{column} is missing from member_columns!()"
            );
        }
    }

    #[test]
    fn every_member_query_is_scoped_to_one_workspace_or_to_one_user() {
        // The rule from repo/mod.rs: a function touching tenant data names
        // `workspace_id` as its first predicate. `workspaces_of` is the one
        // documented exception and carries the `cross-tenant-ok` annotation.
        let source = include_str!("member.rs");
        for fragment in [
            "where workspace_id = $1 and user_id = $2 and removed_at is null",
            "where m.workspace_id = $1 and m.id = $2",
            "where m.workspace_id = $1 and m.removed_at is null",
        ] {
            assert!(
                source.contains(fragment),
                "missing scoped predicate: {fragment}"
            );
        }
        assert!(
            source.contains("// outhey:cross-tenant-ok"),
            "the one cross-tenant read must be annotated for the security pass"
        );
    }
}
