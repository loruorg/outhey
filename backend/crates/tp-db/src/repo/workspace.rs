//! Queries and row structs for the `workspace` aggregate.
//!
//! # The one table scoped by its own primary key
//!
//! Every other tenant table carries a `workspace_id` and an RLS policy keyed on
//! `tp_current_workspace()`. `workspace` cannot: `GET /users/me/workspaces` runs
//! with **no** workspace selected, so the policy admits a row either when it is
//! the current workspace or when the caller has a live `member` row for it
//! (`0004_tenancy_workspace.sql`). That is the only place membership is read
//! from inside a policy, and it is why the `member` policy compares GUCs only —
//! a reference back would be a cycle.
//!
//! # Submodules
//!
//! `repo/mod.rs` is WP-01's registration file and declares neither `member` nor
//! `invite`. Both are attached here with `#[path]`, so their files keep the
//! names WP-04 owns and no shared file is edited (SPEC.md §5.0 rule 2).

#[path = "invite.rs"]
pub mod invite;
#[path = "member.rs"]
pub mod member;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::auth::Role;
use tp_domain::ids::{UserId, WorkspaceGroupId, WorkspaceId};

use crate::error::DbError;

/// The `workspace` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WorkspaceRow {
    /// Primary key.
    pub id: WorkspaceId,
    /// Display name.
    pub name: String,
    /// Instance-unique, used in white-label URLs.
    pub slug: String,
    /// IANA zone.
    pub timezone: String,
    /// Two-letter language.
    pub language: String,
    /// The agency group this belongs to, when there is one.
    pub group_id: Option<WorkspaceGroupId>,
    /// Denormalised from `member` and kept honest by the
    /// `member_sync_workspace_owner` trigger. `member` is authoritative.
    pub owner_user_id: UserId,
    /// Default deal value, in minor units.
    pub default_opportunity_value_amount: i64,
    /// ISO 4217, lowercase.
    pub default_opportunity_currency: String,
    /// Billing tier key. Text, not an FK: the plan catalogue is editable and
    /// may be absent entirely on a self-hosted instance.
    pub plan_key: String,
    /// When the hard delete happens. Reads and exports keep working until then.
    pub scheduled_deletion_at: Option<DateTime<Utc>>,
    /// When deletion was requested.
    pub deletion_requested_at: Option<DateTime<Utc>>,
    /// Suspended by an operator.
    pub suspended_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

/// Is this an IANA zone that this program and PostgreSQL both know?
///
/// Both read `workspace.timezone`, and the statements of the rollup fail on a
/// zone that PostgreSQL does not know.
pub async fn is_known_zone(conn: &mut PgConnection, zone: &str) -> Result<bool, DbError> {
    if zone.parse::<chrono_tz::Tz>().is_err() {
        return Ok(false);
    }
    let (known,): (bool,) =
        sqlx::query_as("select exists (select 1 from pg_timezone_names where name = $1)")
            .bind(zone)
            .fetch_one(conn)
            .await?;
    Ok(known)
}

/// The columns every workspace read selects.
macro_rules! workspace_columns {
    () => {
        "id, name, slug, timezone, language, group_id, owner_user_id, \
         default_opportunity_value_amount, default_opportunity_currency, plan_key, \
         scheduled_deletion_at, deletion_requested_at, suspended_at, created_at, updated_at"
    };
}

/// The predicate that keeps `workspace` **mutation** out of the system scope.
///
/// # Why this is in the statement and not left to the policy
///
/// `0171_workspace_system_read.sql` is careful: it gives the system scope
/// `for select` and nothing else, and the table comment it writes says
/// "Writes are never system-scoped". `crate::tenancy`'s tests assert that the
/// arm stays `for select`. All of that is true and all of it is worth keeping.
///
/// None of it holds when the connection's database role bypasses RLS. Policies
/// are skipped entirely for a superuser or a `BYPASSRLS` role, and for the
/// table owner unless `force row level security` is set — which it is here, so
/// the owner is covered, but a superuser is not, and `nobypassrls` is a
/// property of a role nothing in this process checks. `docker-compose.yaml`
/// builds `DATABASE_URL` from `POSTGRES_USER`, which defaults to the cluster
/// superuser, so the shipped default deployment is precisely the case where
/// every policy in this schema evaluates to "allowed".
///
/// This clause is the same rule written where no role can skip it. It costs one
/// `stable parallel safe` SQL function call against a GUC — no round trip, no
/// join — and it makes the refusal identical under both roles: **zero rows
/// matched**, the same answer RLS gives, which is what every caller here
/// already handles.
///
/// It is deliberately not a `raise`: an error would be a different observable
/// depending on whether RLS was in force, and the point is that it should not
/// be possible to tell.
///
/// If a background job ever legitimately needs to write `workspace` — the
/// hard-delete sweep at `scheduled_deletion_at` is the obvious candidate, and
/// it does not exist yet — it needs a deliberate `for update` policy arm in a
/// migration *and* an exception here. Removing this clause on its own would
/// re-open the boundary silently on any instance whose role bypasses RLS.
macro_rules! never_system_scoped {
    () => {
        " and not tp_is_system()"
    };
}

/// Read one workspace.
///
/// Returns `None` for a workspace the connection's scope cannot see, which is
/// the same answer as "does not exist" — deliberately. A caller that could
/// distinguish them would have a cross-tenant existence oracle.
pub async fn find(
    conn: &mut PgConnection,
    id: WorkspaceId,
) -> Result<Option<WorkspaceRow>, DbError> {
    sqlx::query_as::<_, WorkspaceRow>(concat!(
        "select ",
        workspace_columns!(),
        " from workspace where id = $1 and deleted_at is null"
    ))
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// [`find`], where a missing row is an error.
pub async fn require(conn: &mut PgConnection, id: WorkspaceId) -> Result<WorkspaceRow, DbError> {
    find(conn, id).await?.ok_or(DbError::NotFound {
        entity: "workspace",
    })
}

/// Every workspace id in the instance, for boot-time checks only.
///
/// The encryption keyring check must cover every workspace: one omitted is one
/// whose stored credentials the check cannot vouch for, and the whole point of
/// the check is to refuse a keyring that would orphan ciphertext.
///
/// Callers must hold a system scope. There is no user in this path — it runs
/// before the server serves anything.
///
// outhey:cross-tenant-ok boot-time: deliberately spans every workspace, runs
// under `WorkspaceScope::system()` before the listener starts, and returns only
// opaque ids — no tenant data crosses a boundary.
pub async fn all_ids(conn: &mut PgConnection) -> Result<Vec<WorkspaceId>, DbError> {
    let rows: Vec<(WorkspaceId,)> = sqlx::query_as("select id from workspace order by id")
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

#[derive(Debug, sqlx::FromRow)]
pub struct AccessibleWorkspace {
    #[sqlx(flatten)]
    pub workspace: WorkspaceRow,
    pub role: Role,
    pub last_active_at: Option<DateTime<Utc>>,
}

/// The role and workspace must come from the same snapshot after a revocation.
// outhey:cross-tenant-ok tp_workspace_access only returns the signed-in user's current grants.
pub async fn list_for_user(
    conn: &mut PgConnection,
    user_id: UserId,
    limit: i64,
) -> Result<Vec<AccessibleWorkspace>, DbError> {
    sqlx::query_as(
        "select w.id, w.name, w.slug, w.timezone, w.language, w.group_id, w.owner_user_id,
                w.default_opportunity_value_amount, w.default_opportunity_currency, w.plan_key,
                w.scheduled_deletion_at, w.deletion_requested_at, w.suspended_at,
                w.created_at, w.updated_at, a.role, a.last_active_at
           from tp_workspace_access() a join workspace w on w.id = a.workspace_id
          where tp_current_user() = $1
          order by a.last_active_at desc nulls last, w.created_at, w.id
          limit $2",
    )
    .bind(user_id.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Create a workspace.
///
/// `owner_user_id` is set here and the owner's `member` row is inserted by the
/// caller in the same transaction; the `member_sync_workspace_owner` trigger
/// keeps the two in step from then on.
///
/// A taken slug surfaces as [`DbError::Conflict`] on `workspace_slug_key`.
///
/// `insert … select … where not tp_is_system()` rather than `values`, so the
/// `never_system_scoped!` guard applies to creation too. A system-scope caller
/// inserts no row and gets [`DbError::NotFound`] from the `fetch_one`, because
/// unlike an `UPDATE` there is no "matched nothing" a caller could reasonably
/// carry on from.
pub async fn insert(
    conn: &mut PgConnection,
    id: WorkspaceId,
    name: &str,
    slug: &str,
    timezone: &str,
    owner_user_id: UserId,
) -> Result<WorkspaceRow, DbError> {
    sqlx::query_as::<_, WorkspaceRow>(INSERT_SQL)
        .bind(id.as_uuid())
        .bind(name)
        .bind(slug)
        .bind(timezone)
        .bind(owner_user_id.as_uuid())
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// [`insert`]'s statement. The four mutating statements in this module are
/// bound to names so the unit test at the bottom can assert the guard is on
/// each of them with no database in reach.
const INSERT_SQL: &str = concat!(
    "insert into workspace (id, name, slug, timezone, owner_user_id) \
     select $1, $2, $3, $4, $5 where true",
    never_system_scoped!(),
    " returning ",
    workspace_columns!()
);

/// [`update`]'s statement.
const UPDATE_SQL: &str = concat!(
    "update workspace set \
        name     = coalesce($2, name), \
        timezone = coalesce($3, timezone), \
        language = coalesce($4, language), \
        default_opportunity_value_amount = coalesce($5, default_opportunity_value_amount), \
        default_opportunity_currency     = coalesce($6, default_opportunity_currency) \
      where id = $1 and deleted_at is null",
    never_system_scoped!(),
    " returning ",
    workspace_columns!()
);

/// Update the fields `PATCH /workspaces/{id}` may change.
pub async fn update(
    conn: &mut PgConnection,
    id: WorkspaceId,
    name: Option<&str>,
    timezone: Option<&str>,
    language: Option<&str>,
    default_value_amount: Option<i64>,
    default_currency: Option<&str>,
) -> Result<Option<WorkspaceRow>, DbError> {
    sqlx::query_as::<_, WorkspaceRow>(UPDATE_SQL)
        .bind(id.as_uuid())
        .bind(name)
        .bind(timezone)
        .bind(language)
        .bind(default_value_amount)
        .bind(default_currency)
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// Is this slug free?
///
/// Instance-wide, because a slug routes white-label URLs. The answer races —
/// `workspace_slug_key` is the real enforcement — but asking first turns the
/// common case into a helpful `422` rather than a bare conflict.
///
// outhey:cross-tenant-ok instance-unique namespace: reads existence of a
// slug, no tenant data. Slugs are already public in white-label URLs.
pub async fn slug_is_free(conn: &mut PgConnection, slug: &str) -> Result<bool, DbError> {
    let taken: Option<bool> =
        sqlx::query_scalar("select true from workspace where slug = $1 and deleted_at is null")
            .bind(slug)
            .fetch_optional(conn)
            .await?;
    Ok(taken.is_none())
}

/// Derive a slug from a name.
///
/// `^[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])$` is the column's check constraint.
/// A name that reduces to nothing — all emoji, all punctuation, a script with
/// no ASCII — yields `None` and the caller supplies a fallback rather than
/// this function inventing one.
#[must_use]
pub fn slugify(name: &str) -> Option<String> {
    let mut slug = String::with_capacity(name.len());
    let mut last_was_dash = false;
    for c in name.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            last_was_dash = false;
        } else if !last_was_dash && !slug.is_empty() {
            slug.push('-');
            last_was_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    // 60 characters is the column's ceiling. Truncating can leave a trailing
    // dash, which the constraint refuses, so trim again after.
    slug.truncate(60);
    while slug.ends_with('-') {
        slug.pop();
    }
    (slug.len() >= 2).then_some(slug)
}

/// [`schedule_deletion`]'s statement.
const SCHEDULE_DELETION_SQL: &str = concat!(
    "update workspace set \
        scheduled_deletion_at = now() + make_interval(days => $3), \
        deletion_requested_at = now(), \
        deletion_requested_by = $2, \
        deletion_reason = $4 \
      where id = $1 and deleted_at is null and scheduled_deletion_at is null",
    never_system_scoped!(),
    " returning scheduled_deletion_at"
);

/// Schedule a workspace for deletion.
///
/// It keeps serving reads and exports until the deadline, so the operator can
/// get their data out; a job hard-deletes at `scheduled_deletion_at`
/// (design-api.md §4.3.2).
///
/// Returns `None` when nothing matched — already scheduled, already deleted, or
/// out of the connection's reach. A system-scope connection is always the last
/// of those: see the `never_system_scoped!` guard above.
pub async fn schedule_deletion(
    conn: &mut PgConnection,
    id: WorkspaceId,
    by: UserId,
    delete_after_days: i32,
    reason: Option<&str>,
) -> Result<Option<DateTime<Utc>>, DbError> {
    let scheduled: Option<(DateTime<Utc>,)> = sqlx::query_as(SCHEDULE_DELETION_SQL)
        .bind(id.as_uuid())
        .bind(by.as_uuid())
        .bind(delete_after_days)
        .bind(reason)
        .fetch_optional(conn)
        .await?;
    Ok(scheduled.map(|(at,)| at))
}

/// [`cancel_deletion`]'s statement.
const CANCEL_DELETION_SQL: &str = concat!(
    "update workspace set \
        scheduled_deletion_at = null, deletion_requested_at = null, \
        deletion_requested_by = null, deletion_reason = null \
      where id = $1 and deleted_at is null and scheduled_deletion_at is not null",
    never_system_scoped!(),
    " returning ",
    workspace_columns!()
);

/// Call the deletion off.
///
/// Both columns are cleared together, because
/// `workspace_deletion_request_is_paired` requires it.
pub async fn cancel_deletion(
    conn: &mut PgConnection,
    id: WorkspaceId,
) -> Result<Option<WorkspaceRow>, DbError> {
    sqlx::query_as::<_, WorkspaceRow>(CANCEL_DELETION_SQL)
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await
        .map_err(DbError::from)
}

/// The `workspace_preference` fields the identity slice reads.
///
/// The full toggle set is design-api.md §4.3.3 and belongs to the packages that
/// own each toggle. These four are the ones authorization depends on, and
/// reading the whole row here would make this module the place every other
/// package edits.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SecurityPreferences {
    /// Workspace-wide second-factor enforcement.
    pub require_mfa: bool,
    /// Whether an admin may invite another admin.
    pub admins_can_invite_admins: bool,
    /// Addresses this workspace's members must come from. Empty means no
    /// restriction.
    pub allowed_email_domains: Vec<String>,
}

impl Default for SecurityPreferences {
    /// The column defaults, for a workspace whose preference row does not
    /// exist yet. `require_mfa` defaults **off**, which is the schema's default
    /// and must not be silently tightened here — a default that differs from
    /// the column's is a setting that appears to be one value and behaves as
    /// another.
    fn default() -> Self {
        Self {
            require_mfa: false,
            admins_can_invite_admins: true,
            allowed_email_domains: Vec::new(),
        }
    }
}

/// Read the security-relevant preferences.
pub async fn security_preferences(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<SecurityPreferences, DbError> {
    let found = sqlx::query_as::<_, SecurityPreferences>(
        "select require_mfa, admins_can_invite_admins, allowed_email_domains \
           from workspace_preference where workspace_id = $1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(found.unwrap_or_default())
}

/// Create the preference row with its column defaults.
///
/// `on conflict do nothing`, so it is safe to call on a workspace that already
/// has one.
pub async fn ensure_preferences(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into workspace_preference (workspace_id) values ($1) \
         on conflict (workspace_id) do nothing",
    )
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slug_matches_the_columns_check_constraint() {
        // 0004_tenancy_workspace.sql:
        //   check (slug ~ '^[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])$')
        for name in [
            "Acme Outbound",
            "  Acme   Outbound  ",
            "ACME/Outbound!!",
            "Acme — Outbound (EU)",
            "a1",
        ] {
            let slug = slugify(name).unwrap_or_else(|| panic!("{name} should slugify"));
            assert!(
                slug.len() >= 2 && slug.len() <= 60,
                "{name} -> {slug} is out of range"
            );
            assert!(
                slug.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "{slug} starts wrong"
            );
            assert!(
                slug.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "{slug} ends wrong"
            );
            assert!(
                slug.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{slug} has an illegal character"
            );
        }
    }

    #[test]
    fn slugification_collapses_runs_and_never_leaves_a_trailing_dash() {
        assert_eq!(slugify("Acme Outbound").as_deref(), Some("acme-outbound"));
        assert_eq!(
            slugify("Acme   ///   Outbound").as_deref(),
            Some("acme-outbound")
        );
        assert_eq!(slugify("!!!Acme!!!").as_deref(), Some("acme"));
        assert_eq!(
            slugify("Acme — Outbound (EU)").as_deref(),
            Some("acme-outbound-eu")
        );
    }

    #[test]
    fn a_long_name_is_truncated_without_breaking_the_constraint() {
        let long = "Very ".repeat(40) + "Long Workspace";
        let slug = slugify(&long).expect("slugifies");
        // 60 is the column's ceiling, and trimming a trailing separator after
        // the cut can leave 59 — which is the correct outcome, because the
        // check constraint refuses a slug ending in `-`. Asserting exactly 60
        // would demand a slug the schema would reject.
        assert!(
            (59..=60).contains(&slug.len()),
            "{slug} is {} long",
            slug.len()
        );
        assert!(!slug.ends_with('-'));

        // A name whose 60th character lands on a separator must still end on
        // an alphanumeric.
        let awkward = format!("{} x", "a".repeat(59));
        let slug = slugify(&awkward).expect("slugifies");
        assert!(!slug.ends_with('-'), "{slug}");
    }

    #[test]
    fn a_name_with_no_ascii_yields_none_rather_than_an_invented_slug() {
        // The caller supplies a fallback; this function does not make one up,
        // because a fabricated slug is a URL somebody did not choose.
        assert_eq!(slugify("日本語"), None);
        assert_eq!(slugify("🎯🎯🎯"), None);
        assert_eq!(slugify("   "), None);
        assert_eq!(slugify(""), None);
        // A single character is below the constraint's floor of two.
        assert_eq!(slugify("a"), None);
    }

    #[test]
    fn the_security_preference_defaults_match_the_column_defaults() {
        // A default here that differs from the schema's would be a setting
        // that appears to be one value and behaves as another.
        let defaults = SecurityPreferences::default();
        assert!(!defaults.require_mfa, "the column defaults to false");
        assert!(
            defaults.admins_can_invite_admins,
            "the column defaults to true"
        );
        assert!(defaults.allowed_email_domains.is_empty());
    }

    #[test]
    fn every_statement_that_writes_workspace_refuses_the_system_scope() {
        // The rule 0171 states in its table comment — "Writes are never
        // system-scoped" — written into the statements, because the policy that
        // states it is skipped entirely by a role with BYPASSRLS or superuser,
        // and `docker-compose.yaml` ships `DATABASE_URL` built from
        // `POSTGRES_USER`, which defaults to the cluster superuser.
        //
        // This assertion is what stops the clause being dropped by somebody
        // reformatting a query: it fails at `cargo test` with no database.
        for (label, sql) in [
            ("insert", INSERT_SQL),
            ("update", UPDATE_SQL),
            ("schedule_deletion", SCHEDULE_DELETION_SQL),
            ("cancel_deletion", CANCEL_DELETION_SQL),
        ] {
            assert!(
                sql.contains("not tp_is_system()"),
                "`{label}` writes `workspace` without refusing the system scope. \
                 On an instance whose database role bypasses RLS — the shipped \
                 compose default — that is an instance-wide write primitive: {sql}"
            );
        }
    }

    #[test]
    fn the_reads_do_not_carry_the_write_guard() {
        // The positive control for the assertion above. `workspace_columns!()`
        // is shared by reads and writes, so a guard accidentally moved into it
        // would satisfy that loop while breaking every instance-wide sweep
        // 0171 exists to enable — the boot keyring check, retention, analytics,
        // group-key resolution. `all_ids` and `find` must stay readable under
        // `WorkspaceScope::system()`.
        assert!(
            !workspace_columns!().contains("tp_is_system"),
            "the shared column list is used by reads; a guard here would blind \
             every system-scope sweep"
        );
    }

    #[test]
    fn every_workspace_column_the_row_struct_declares_is_selected() {
        for column in [
            "id",
            "name",
            "slug",
            "timezone",
            "language",
            "group_id",
            "owner_user_id",
            "default_opportunity_value_amount",
            "default_opportunity_currency",
            "plan_key",
            "scheduled_deletion_at",
            "deletion_requested_at",
            "suspended_at",
            "created_at",
            "updated_at",
        ] {
            assert!(
                workspace_columns!().contains(column),
                "{column} is missing from workspace_columns!()"
            );
        }
    }
}
