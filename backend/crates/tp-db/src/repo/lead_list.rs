//! Queries and row structs for the `lead_list` aggregate.
//!
//! # Two tables, one truth
//!
//! `lead_list_member` is authoritative membership. `lead.list_ids` is a
//! denormalised mirror that exists so "filter by list, sort by `created_at`,
//! keyset-paginate" stays a single-table plan on a table with millions of rows
//! (the schema comment on `lead.list_ids` says exactly this).
//!
//! A mirror that can drift is a bug generator, so every function here writes
//! **both** in one statement pair and is only ever called inside a
//! transaction. [`reconcile_mirror`] exists for the one case a transaction
//! cannot cover — a crash between the two statements — and is what `doctor`
//! calls.
//!
//! # Membership is provenance
//!
//! `added_via` and `moved_from_lead_list_id` are written on every insert, so a
//! move that was meant to be a copy is reversible and the reconciliation for
//! "why is this lead not in that list" has an answer that is a row rather than
//! an inference.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{ImportBatchId, LeadId, LeadListId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::error::DbError;

/// A named list of leads.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LeadListRow {
    /// Primary key.
    pub id: LeadListId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace among live lists.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Cached membership count.
    pub lead_count: i64,
    /// Whether that count is an estimate — the row says so rather than the
    /// screen guessing.
    pub count_is_estimate: bool,
    /// Cached counts by verification status.
    pub counts_by_status: serde_json::Value,
    /// When the counts were computed.
    pub counted_at: Option<DateTime<Utc>>,
    /// Who created it.
    pub created_by_user_id: Option<UserId>,
    /// Soft delete.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! list_columns {
    () => {
        "id, workspace_id, name, description, tags, lead_count, count_is_estimate, \
         counts_by_status, counted_at, created_by_user_id, deleted_at, created_at, updated_at"
    };
}

/// How a lead came to be on a list. Matches `lead_list_member_added_via_chk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddedVia {
    /// A person put it there.
    Manual,
    /// An import batch.
    Import,
    /// The API.
    Api,
    /// Moved off another list.
    Move,
    /// Copied from another list.
    Copy,
    /// A segment subscription refill.
    SegmentSubscription,
    /// An automation.
    Automation,
}

impl AddedVia {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Import => "import",
            Self::Api => "api",
            Self::Move => "move",
            Self::Copy => "copy",
            Self::SegmentSubscription => "segment_subscription",
            Self::Automation => "automation",
        }
    }
}

/// Create a list.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadListId,
    name: &str,
    description: Option<&str>,
    tags: &[String],
    created_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<LeadListRow, DbError> {
    sqlx::query_as::<_, LeadListRow>(concat!(
        "insert into lead_list (id, workspace_id, name, description, tags, created_by_user_id, \
             created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $7) returning ",
        list_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(description)
    .bind(tags)
    .bind(created_by.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One list.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadListId,
) -> Result<Option<LeadListRow>, DbError> {
    sqlx::query_as::<_, LeadListRow>(concat!(
        "select ",
        list_columns!(),
        " from lead_list where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of lists, keyset-paginated on `(created_at desc, id desc)` — the
/// order `lead_list_workspace_idx` is built for.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    q: Option<&str>,
    after: Option<(DateTime<Utc>, LeadListId)>,
    limit: i64,
) -> Result<Vec<LeadListRow>, DbError> {
    sqlx::query_as::<_, LeadListRow>(concat!(
        "select ",
        list_columns!(),
        " from lead_list \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or name ilike '%' || $2 || '%') \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(q)
    .bind(after.map(|(at, _)| at))
    .bind(after.map(|(_, id)| id.as_uuid()))
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Rename or re-tag a list.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadListId,
    name: Option<&str>,
    description: Option<&str>,
    tags: Option<&[String]>,
    now: DateTime<Utc>,
) -> Result<Option<LeadListRow>, DbError> {
    sqlx::query_as::<_, LeadListRow>(concat!(
        "update lead_list set name = coalesce($3, name), \
                description = coalesce($4, description), tags = coalesce($5, tags), \
                updated_at = $6 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        list_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(description)
    .bind(tags)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a list.
///
/// The leads on it are untouched: a list is a view of leads, and deleting the
/// view must not delete the people. `DELETE /lead_lists/{id}?delete_leads=true`
/// is a separate, explicit call into the lead recycle bin.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadListId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    sqlx::query(
        "update lead set list_ids = array_remove(list_ids, $2), updated_at = $3 \
          where workspace_id = $1 and list_ids @> array[$2]::uuid[]",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;
    let result = sqlx::query(
        "update lead_list set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Add leads to a list, membership row and mirror together.
///
/// Returns how many memberships were actually created — a lead already on the
/// list is not an error and is not counted twice.
#[allow(
    clippy::too_many_arguments,
    reason = "membership provenance is six \
    independent facts (who, when, via what, from where, by which import) and \
    collapsing them into a struct would hide which ones a call site omitted"
)]
pub async fn add_members(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list_id: LeadListId,
    lead_ids: &[LeadId],
    via: AddedVia,
    added_by: Option<UserId>,
    import_batch: Option<ImportBatchId>,
    moved_from: Option<LeadListId>,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if lead_ids.is_empty() {
        return Ok(0);
    }
    let uuids: Vec<Uuid> = lead_ids.iter().map(LeadId::as_uuid).collect();
    let result = sqlx::query(
        "insert into lead_list_member \
             (workspace_id, lead_list_id, lead_id, added_at, added_by_user_id, \
              added_by_import_batch_id, added_via, moved_from_lead_list_id) \
         select $1, $2, id, $4, $5, $6, $7, $8 from unnest($3::uuid[]) as id \
         on conflict (lead_list_id, lead_id) do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(&uuids)
    .bind(now)
    .bind(added_by.map(|id| id.as_uuid()))
    .bind(import_batch.map(|id| id.as_uuid()))
    .bind(via.as_str())
    .bind(moved_from.map(|id| id.as_uuid()))
    .execute(&mut *conn)
    .await?;

    // The mirror. `array_append` guarded by `not @>` keeps it idempotent, so a
    // retried job cannot grow the array.
    sqlx::query(
        "update lead set list_ids = array_append(list_ids, $2), updated_at = $4 \
          where workspace_id = $1 and id = any($3) and not (list_ids @> array[$2]::uuid[])",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(&uuids)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    refresh_count(conn, workspace, list_id, now).await?;
    Ok(result.rows_affected())
}

/// Remove leads from a list, membership row and mirror together.
pub async fn remove_members(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list_id: LeadListId,
    lead_ids: &[LeadId],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if lead_ids.is_empty() {
        return Ok(0);
    }
    let uuids: Vec<Uuid> = lead_ids.iter().map(LeadId::as_uuid).collect();
    let result = sqlx::query(
        "delete from lead_list_member \
          where workspace_id = $1 and lead_list_id = $2 and lead_id = any($3)",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(&uuids)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "update lead set list_ids = array_remove(list_ids, $2), updated_at = $4 \
          where workspace_id = $1 and id = any($3)",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(&uuids)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    refresh_count(conn, workspace, list_id, now).await?;
    Ok(result.rows_affected())
}

/// Recompute the cached count and the per-status breakdown.
///
/// Exact. A list's membership count is a `count(*)` over one index; the
/// honesty threshold applies to the *grid*, where the predicate can be
/// arbitrary, not here.
pub async fn refresh_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list_id: LeadListId,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from lead_list_member m \
           join lead l on l.id = m.lead_id and l.deleted_at is null \
          where m.workspace_id = $1 and m.lead_list_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;

    let statuses: Vec<(String, i64)> = sqlx::query_as(
        "select l.email_status, count(*) from lead_list_member m \
           join lead l on l.id = m.lead_id and l.deleted_at is null \
          where m.workspace_id = $1 and m.lead_list_id = $2 \
          group by l.email_status",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    let breakdown = serde_json::Value::Object(
        statuses
            .into_iter()
            .map(|(status, value)| (status, serde_json::Value::from(value)))
            .collect(),
    );

    sqlx::query(
        "update lead_list set lead_count = $3, counts_by_status = $4, count_is_estimate = false, \
                counted_at = $5, updated_at = $5 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(count)
    .bind(breakdown)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(count)
}

/// Repair the `lead.list_ids` mirror for one list.
///
/// The mirror is written in the same transaction as the membership row, so it
/// cannot drift under normal operation. This exists for the abnormal one — a
/// crash between statements, a restore from a partial dump — and returns how
/// many rows it had to correct, so `doctor` can report zero rather than assert
/// it.
pub async fn reconcile_mirror(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list_id: LeadListId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let added = sqlx::query(
        "update lead set list_ids = array_append(list_ids, $2), updated_at = $3 \
          where workspace_id = $1 and not (list_ids @> array[$2]::uuid[]) \
            and exists (select 1 from lead_list_member m \
                         where m.lead_list_id = $2 and m.lead_id = lead.id)",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;
    let removed = sqlx::query(
        "update lead set list_ids = array_remove(list_ids, $2), updated_at = $3 \
          where workspace_id = $1 and list_ids @> array[$2]::uuid[] \
            and not exists (select 1 from lead_list_member m \
                             where m.lead_list_id = $2 and m.lead_id = lead.id)",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(added.rows_affected() + removed.rows_affected())
}

/// Which lists a lead belongs to, with how it got there — the lead drawer's
/// "why is this lead in this list" answer.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MembershipRow {
    /// The list.
    pub lead_list_id: LeadListId,
    /// Its name.
    pub name: String,
    /// When the lead was added.
    pub added_at: DateTime<Utc>,
    /// How.
    pub added_via: String,
    /// By which import, when it was an import.
    pub added_by_import_batch_id: Option<ImportBatchId>,
    /// Which list it was moved off, when it was a move.
    pub moved_from_lead_list_id: Option<LeadListId>,
}

/// Every list this lead is on.
pub async fn memberships_of(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_id: LeadId,
) -> Result<Vec<MembershipRow>, DbError> {
    sqlx::query_as::<_, MembershipRow>(
        "select m.lead_list_id, ll.name, m.added_at, m.added_via, m.added_by_import_batch_id, \
                m.moved_from_lead_list_id \
           from lead_list_member m join lead_list ll on ll.id = m.lead_list_id \
          where m.workspace_id = $1 and m.lead_id = $2 \
          order by m.added_at desc",
    )
    .bind(workspace.as_uuid())
    .bind(lead_id.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_via_matches_the_constraints_vocabulary() {
        // `lead_list_member_added_via_chk` lists exactly these.
        let allowed = [
            "manual",
            "import",
            "api",
            "move",
            "copy",
            "discovery",
            "segment_subscription",
            "automation",
        ];
        for via in [
            AddedVia::Manual,
            AddedVia::Import,
            AddedVia::Api,
            AddedVia::Move,
            AddedVia::Copy,
            AddedVia::SegmentSubscription,
            AddedVia::Automation,
        ] {
            assert!(allowed.contains(&via.as_str()), "{}", via.as_str());
        }
    }
}
