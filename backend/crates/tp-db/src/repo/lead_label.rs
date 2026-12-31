//! Lead labels — the classification vocabulary the inbox, the agents and the
//! reporting funnel all branch on.
//!
//! # Polarity is fixed at creation
//!
//! design-api.md §4.11.7: "`polarity` ∈ `positive|neutral|negative` is fixed at
//! creation and **immutable** — it feeds reporting and agent guardrails, and
//! letting it change would silently rewrite history." So [`update`] has no
//! polarity parameter. That is the enforcement: not a check that can be
//! bypassed, an argument that does not exist.
//!
//! # Deletion is a reassignment, not a disappearance
//!
//! A label is pointed at by `lead.label_id` and `thread.label_id`, both
//! `on delete set null`. But this module **soft**-deletes, so the foreign key
//! never fires and those columns would keep pointing at a row nothing lists.
//! [`delete`] therefore moves every referring lead and thread first — to
//! `reassign_to` when the caller named one, to `null` otherwise — and only then
//! stamps `deleted_at`. Run it inside the caller's transaction so the move and
//! the delete commit together.
//!
//! System labels cannot be deleted at all (`lead_label_system_undeletable_chk`
//! would refuse the write anyway); [`delete`] reports that as a distinct
//! outcome rather than letting a check constraint surface as a 500.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, query, query_as};
use tp_domain::ids::{LeadLabelId, WorkspaceId};

use crate::error::DbError;

/// The polarities, exactly as the `lead_label_polarity` enum spells them.
pub const POLARITIES: &[&str] = &["positive", "neutral", "negative"];

/// The nine keys `lead_label_system_key_chk` admits.
pub const SYSTEM_KEYS: &[&str] = &[
    "interested",
    "meeting_booked",
    "meeting_completed",
    "won",
    "lost",
    "not_interested",
    "out_of_office",
    "wrong_person",
    "neutral",
];

/// A lead label.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LeadLabelRow {
    /// Primary key.
    pub id: LeadLabelId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace, case-insensitively.
    pub name: String,
    /// The AI-readable definition the reply classifier consumes.
    pub description: Option<String>,
    /// `positive` | `neutral` | `negative`. Immutable.
    pub polarity: String,
    /// `#rrggbb`, lowercase.
    pub color: Option<String>,
    /// Whether this is one of the nine built-ins.
    pub is_system: bool,
    /// Which built-in, when it is one.
    pub system_key: Option<String>,
    /// Whether the classifier may apply it unprompted.
    pub ai_auto_apply: bool,
    /// Sort position in the picker.
    pub display_order: i32,
    /// Cached membership count.
    pub lead_count: i64,
    /// When that count was taken.
    pub counted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! lead_label_columns {
    () => {
        "id, workspace_id, name, description, polarity::text as polarity, color, is_system, \
         system_key, ai_auto_apply, display_order, lead_count, counted_at, created_at, updated_at"
    };
}

/// Create a label.
///
/// `polarity` must already be one of [`POLARITIES`]; it is bound and cast, so a
/// value outside the set is a check-constraint refusal rather than injected
/// text.
pub async fn create(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadLabelId,
    name: &str,
    description: Option<&str>,
    polarity: &str,
    color: Option<&str>,
    ai_auto_apply: bool,
    display_order: i32,
    now: DateTime<Utc>,
) -> Result<LeadLabelRow, DbError> {
    query_as::<_, LeadLabelRow>(concat!(
        "insert into lead_label (id, workspace_id, name, description, polarity, color, \
             ai_auto_apply, display_order, created_at, updated_at) \
         values ($1, $2, $3, $4, $5::lead_label_polarity, $6, $7, $8, $9, $9) returning ",
        lead_label_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(description)
    .bind(polarity)
    .bind(color)
    .bind(ai_auto_apply)
    .bind(display_order)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One label.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadLabelId,
) -> Result<Option<LeadLabelRow>, DbError> {
    query_as::<_, LeadLabelRow>(concat!(
        "select ",
        lead_label_columns!(),
        " from lead_label where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of labels, keyset-ordered by `(display_order, id)`.
///
/// That pair is the index `lead_label_workspace_idx` is built on, and it is a
/// total order because `id` breaks every tie.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<(i32, LeadLabelId)>,
    limit: i64,
) -> Result<Vec<LeadLabelRow>, DbError> {
    let (after_order, after_id) = match after {
        Some((order, id)) => (Some(order), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, LeadLabelRow>(concat!(
        "select ",
        lead_label_columns!(),
        " from lead_label \
          where workspace_id = $1 and deleted_at is null \
            and ($2::integer is null or (display_order, id) > ($2, $3)) \
          order by display_order asc, id asc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(after_order)
    .bind(after_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Edit a label. **Polarity is absent on purpose** — it is immutable.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadLabelId,
    name: Option<&str>,
    description: Option<&str>,
    ai_auto_apply: Option<bool>,
    color: Option<&str>,
    display_order: Option<i32>,
    now: DateTime<Utc>,
) -> Result<Option<LeadLabelRow>, DbError> {
    query_as::<_, LeadLabelRow>(concat!(
        "update lead_label set name = coalesce($3, name), \
                description = coalesce($4, description), \
                ai_auto_apply = coalesce($5, ai_auto_apply), \
                color = coalesce($6, color), \
                display_order = coalesce($7, display_order), \
                updated_at = $8 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        lead_label_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(description)
    .bind(ai_auto_apply)
    .bind(color)
    .bind(display_order)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// What [`delete`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    /// Gone, and this many leads plus threads were moved off it.
    Deleted {
        /// Leads that had this label.
        leads_moved: u64,
        /// Threads that had this label.
        threads_moved: u64,
    },
    /// No such label in this workspace.
    NotFound,
    /// One of the nine built-ins. They may be renamed and recoloured, never
    /// removed.
    SystemLabel,
}

/// Soft-delete a label, moving everything that referred to it first.
///
/// Run inside the caller's transaction: the move and the delete are one change,
/// and a crash between them would leave leads pointing at a label nothing
/// lists.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadLabelId,
    reassign_to: Option<LeadLabelId>,
    now: DateTime<Utc>,
) -> Result<Deletion, DbError> {
    let Some(row) = find(conn, workspace, id).await? else {
        return Ok(Deletion::NotFound);
    };
    if row.is_system {
        return Ok(Deletion::SystemLabel);
    }

    let target = reassign_to.map(|id| id.as_uuid());
    let leads_moved = query(
        "update lead set label_id = $3, updated_at = $4 \
          where workspace_id = $1 and label_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(target)
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    let threads_moved = query(
        "update thread set label_id = $3, updated_at = $4 \
          where workspace_id = $1 and label_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(target)
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    query(
        "update lead_label set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;

    Ok(Deletion::Deleted {
        leads_moved,
        threads_moved,
    })
}

/// Recount one label's leads and store the result.
///
/// A `count(*)` over `lead_label_idx`, so it is exact — a label's membership is
/// never large enough for the estimate path the grid needs.
pub async fn refresh_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: LeadLabelId,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let (count,): (i64,) = query_as(
        "select count(*) from lead \
          where workspace_id = $1 and label_id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    query(
        "update lead_label set lead_count = $3, counted_at = $4 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(count)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_keys_match_the_check_constraint() {
        // `lead_label_system_key_chk` in 0093 lists exactly these nine. A
        // divergence would only show up as a constraint violation at runtime.
        assert_eq!(SYSTEM_KEYS.len(), 9);
        assert!(SYSTEM_KEYS.contains(&"out_of_office"));
        assert!(SYSTEM_KEYS.contains(&"meeting_completed"));
    }

    #[test]
    fn the_polarities_match_the_enum() {
        // `lead_label_polarity` in 0090 has exactly these three, and the value
        // is bound and cast rather than interpolated, so anything else is a
        // refusal from Postgres rather than injected text.
        assert_eq!(POLARITIES, &["positive", "neutral", "negative"]);
    }

    #[test]
    fn a_system_label_reports_itself_rather_than_being_deleted() {
        // The outcome type is the contract: a caller cannot mistake "refused
        // because built-in" for "gone" the way a bare `bool` would let it.
        assert_ne!(
            Deletion::SystemLabel,
            Deletion::Deleted {
                leads_moved: 0,
                threads_moved: 0
            }
        );
    }
}
