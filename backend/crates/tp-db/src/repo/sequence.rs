//! Queries and row structs for the `sequence` aggregate.
//!
//! Covers `sequence_version`, `sequence_track`, `sequence_step`,
//! `sequence_step_action`, `sequence_branch_condition`, `sequence_variant`,
//! `sequence_variable`, `variant_assignment` and `subsequence` —
//! `backend/migrations/0101`–`0103` and `0105`.
//!
//! # Versions are immutable once published
//!
//! A campaign edits its one open `draft` version and publishes it. Publishing
//! stamps `content_hash` and `published_at`, supersedes the previous live
//! version, and opens nothing new: a lead already walking version 3 keeps
//! walking version 3. That is what makes "what did we actually send this
//! person" answerable a month later, and it is why nothing in this module
//! offers an update path for a step of a published version.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, CustomFieldId, LeadId, LeadLabelId, SequenceStepId, SequenceVariantId,
    SequenceVersionId, SubsequenceId, TrackId, UserId, VariantAssignmentId, WorkspaceId,
};

use crate::error::DbError;

// ─────────────────────────────────────────────────────────────────────────────
// sequence_version
// ─────────────────────────────────────────────────────────────────────────────

/// One immutable snapshot of a campaign's step graph.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SequenceVersionRow {
    /// Primary key.
    pub id: SequenceVersionId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// 1-based, unique per campaign.
    pub version_no: i32,
    /// `draft` | `published` | `superseded`.
    pub status: String,
    /// sha256 of the canonical serialisation of tracks + steps + variants +
    /// variables. This is what a clearance binds to.
    pub content_hash: Option<Vec<u8>>,
    /// The version this was branched from.
    pub parent_version_id: Option<SequenceVersionId>,
    /// Operator notes.
    pub notes: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Published.
    pub published_at: Option<DateTime<Utc>>,
    /// Superseded by a later publish.
    pub superseded_at: Option<DateTime<Utc>>,
}

impl SequenceVersionRow {
    /// Is this the version enrolled leads walk?
    #[must_use]
    pub fn is_published(&self) -> bool {
        self.status == "published"
    }

    /// Is this the open, editable draft?
    #[must_use]
    pub fn is_draft(&self) -> bool {
        self.status == "draft"
    }
}

macro_rules! version_columns {
    () => {
        "id, campaign_id, version_no, status, content_hash, parent_version_id, notes, \
         created_at, published_at, superseded_at"
    };
}

/// Open a draft version for a campaign.
///
/// `sequence_version_one_draft_idx` allows exactly one draft per campaign, so a
/// second concurrent call surfaces as [`DbError::Conflict`] rather than
/// producing two divergent drafts.
pub async fn open_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    parent: Option<SequenceVersionId>,
    created_by: Option<UserId>,
) -> Result<SequenceVersionRow, DbError> {
    sqlx::query_as::<_, SequenceVersionRow>(concat!(
        "insert into sequence_version \
             (id, workspace_id, campaign_id, version_no, parent_version_id, created_by_user_id) \
         select $1, $2, $3, \
                coalesce((select max(version_no) from sequence_version where campaign_id = $3), 0) + 1, \
                $4, $5 \
         returning ",
        version_columns!()
    ))
    .bind(SequenceVersionId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(parent.map(|id| id.as_uuid()))
    .bind(created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Read one version.
pub async fn find_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SequenceVersionId,
) -> Result<Option<SequenceVersionRow>, DbError> {
    sqlx::query_as::<_, SequenceVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from sequence_version where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// [`find_version`], where absence is an error.
pub async fn require_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SequenceVersionId,
) -> Result<SequenceVersionRow, DbError> {
    find_version(conn, workspace, id)
        .await?
        .ok_or(DbError::NotFound {
            entity: "sequence_version",
        })
}

/// The campaign's open draft, if it has one.
pub async fn find_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Option<SequenceVersionRow>, DbError> {
    sqlx::query_as::<_, SequenceVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from sequence_version \
          where workspace_id = $1 and campaign_id = $2 and status = 'draft'"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Every version of a campaign, newest first.
pub async fn list_versions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    limit: i64,
) -> Result<Vec<SequenceVersionRow>, DbError> {
    sqlx::query_as::<_, SequenceVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from sequence_version where workspace_id = $1 and campaign_id = $2 \
          order by version_no desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Publish a draft: stamp its hash, supersede the previous live version.
///
/// One statement per side, in one transaction, in this order — the supersede
/// runs first so that at no instant are two versions of one campaign
/// `published`.
pub async fn publish_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    version: SequenceVersionId,
    content_hash: &[u8],
    now: DateTime<Utc>,
) -> Result<SequenceVersionRow, DbError> {
    sqlx::query(
        "update sequence_version set status = 'superseded', superseded_at = $4 \
          where workspace_id = $1 and campaign_id = $2 and status = 'published' and id <> $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(version.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;

    sqlx::query_as::<_, SequenceVersionRow>(concat!(
        "update sequence_version \
            set status = 'published', content_hash = $4, published_at = $5 \
          where workspace_id = $1 and campaign_id = $2 and id = $3 and status = 'draft' \
         returning ",
        version_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(version.as_uuid())
    .bind(content_hash)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound {
        entity: "sequence_version",
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// sequence_track
// ─────────────────────────────────────────────────────────────────────────────

/// One track: the main spine, a conditional branch, or a sub-sequence's steps.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SequenceTrackRow {
    /// Primary key.
    pub id: TrackId,
    /// The version this track belongs to.
    pub sequence_version_id: SequenceVersionId,
    /// `main` | `branch` | `subsequence`.
    pub kind: String,
    /// Unique within the version.
    pub name: String,
    /// The track a branch forked from.
    pub parent_track_id: Option<TrackId>,
    /// 0 for a root, 1–3 for a branch.
    pub depth: i16,
    /// Order among siblings.
    pub position: i16,
    /// `rejoin_main` | `terminate`.
    pub on_complete: String,
    /// The sub-sequence, for `kind = 'subsequence'`.
    pub subsequence_id: Option<SubsequenceId>,
}

macro_rules! track_columns {
    () => {
        "id, sequence_version_id, kind, name, parent_track_id, depth, position, \
         on_complete, subsequence_id"
    };
}

/// Insert a track.
pub async fn insert_track(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    track: &SequenceTrackRow,
) -> Result<TrackId, DbError> {
    sqlx::query(
        "insert into sequence_track \
             (id, workspace_id, sequence_version_id, kind, name, parent_track_id, depth, \
              position, on_complete, subsequence_id) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(track.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(track.sequence_version_id.as_uuid())
    .bind(&track.kind)
    .bind(&track.name)
    .bind(track.parent_track_id.map(|id| id.as_uuid()))
    .bind(track.depth)
    .bind(track.position)
    .bind(&track.on_complete)
    .bind(track.subsequence_id.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(track.id)
}

/// Every track of a version.
pub async fn list_tracks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Vec<SequenceTrackRow>, DbError> {
    sqlx::query_as::<_, SequenceTrackRow>(concat!(
        "select ",
        track_columns!(),
        " from sequence_track where workspace_id = $1 and sequence_version_id = $2 \
          order by kind, position, id"
    ))
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The main spine of a version.
pub async fn main_track(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Option<SequenceTrackRow>, DbError> {
    sqlx::query_as::<_, SequenceTrackRow>(concat!(
        "select ",
        track_columns!(),
        " from sequence_track \
          where workspace_id = $1 and sequence_version_id = $2 and kind = 'main'"
    ))
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The named tracks, whatever version each of them belongs to.
///
/// Resolved **by id, not by version**, and that is the point. A lead walks the
/// version it entered (`campaign_lead.entered_sequence_version_id`), so a lead
/// moved onto a sub-sequence keeps a `current_track_id` that may belong to a
/// version the campaign has already superseded. Looking that track up inside
/// the live version would not find it, and "not found" would put the lead back
/// on a step list it never entered.
pub async fn find_tracks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[TrackId],
) -> Result<Vec<SequenceTrackRow>, DbError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<uuid::Uuid> = ids.iter().map(TrackId::as_uuid).collect();
    sqlx::query_as::<_, SequenceTrackRow>(concat!(
        "select ",
        track_columns!(),
        " from sequence_track where workspace_id = $1 and id = any($2)"
    ))
    .bind(workspace.as_uuid())
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// sequence_step
// ─────────────────────────────────────────────────────────────────────────────

/// One step of one track.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SequenceStepRow {
    /// Primary key.
    pub id: SequenceStepId,
    /// The version.
    pub sequence_version_id: SequenceVersionId,
    /// The track.
    pub track_id: TrackId,
    /// 1-based within the track.
    pub position: i16,
    /// `email` | `manual_task` | `branch` | `wait` | `update` | `webhook` |
    /// `goal` | `exit`.
    pub kind: String,
    /// Operator switch. A disabled step is skipped, not deleted.
    pub enabled: bool,
    /// Days on the edge into this step.
    pub delay_days: i32,
    /// Additional hours.
    pub delay_hours: i32,
    /// Additional minutes.
    pub delay_minutes: i32,
    /// `sending_days` | `calendar_days`. `sending_days` is the default and the
    /// honest unit: "3 days" means three days this campaign can actually send.
    pub delay_day_basis: String,
    /// The earlier step this one threads under.
    pub thread_under_step_id: Option<SequenceStepId>,
    /// Task title, for `manual_task`.
    pub task_title: Option<String>,
    /// Task body.
    pub task_instructions: Option<String>,
    /// `call` | `linkedin` | `sms` | `other`.
    pub task_channel: Option<String>,
    /// Days until the task is due.
    pub task_due_in_days: Option<i32>,
    /// `campaign_owner` | `lead_owner` | `round_robin`.
    pub task_assignee_strategy: Option<String>,
    /// Days before an untouched task stops holding the lead.
    pub task_timeout_days: i32,
    /// `all` | `any` across condition groups.
    pub branch_combinator: Option<String>,
    /// Where a matching lead goes.
    pub branch_true_track_id: Option<TrackId>,
    /// `continue` | `exit` for a lead that does not match.
    pub branch_on_unmatched: String,
    /// The label a `goal` step applies.
    pub goal_lead_label_id: Option<LeadLabelId>,
    /// Whether reaching the goal ends the sequence for that lead.
    pub goal_exits_lead: bool,
    /// Free text on an `exit` step.
    pub exit_reason: Option<String>,
    /// Target of a `webhook` step.
    pub webhook_url: Option<String>,
}

impl SequenceStepRow {
    /// The delay on the edge into this step, in whole minutes.
    ///
    /// Saturating rather than wrapping: the column bounds make an overflow
    /// impossible, and a wrapped delay would schedule a send in the past.
    #[must_use]
    pub fn delay_minutes_total(&self) -> i64 {
        i64::from(self.delay_days)
            .saturating_mul(24 * 60)
            .saturating_add(i64::from(self.delay_hours).saturating_mul(60))
            .saturating_add(i64::from(self.delay_minutes))
    }

    /// Does this step put a message on the wire?
    #[must_use]
    pub fn is_email(&self) -> bool {
        self.kind == "email"
    }

    /// Is the delay counted in days this campaign can actually send?
    #[must_use]
    pub fn counts_sending_days(&self) -> bool {
        self.delay_day_basis == "sending_days"
    }
}

macro_rules! step_columns {
    () => {
        "id, sequence_version_id, track_id, position, kind, enabled, delay_days, delay_hours, \
         delay_minutes, delay_day_basis, thread_under_step_id, task_title, task_instructions, \
         task_channel, task_due_in_days, task_assignee_strategy, task_timeout_days, \
         branch_combinator, branch_true_track_id, branch_on_unmatched, goal_lead_label_id, \
         goal_exits_lead, exit_reason, webhook_url"
    };
}

/// Insert a step.
pub async fn insert_step(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: &SequenceStepRow,
) -> Result<SequenceStepId, DbError> {
    sqlx::query(
        "insert into sequence_step \
             (id, workspace_id, sequence_version_id, track_id, position, kind, enabled, \
              delay_days, delay_hours, delay_minutes, delay_day_basis, thread_under_step_id, \
              task_title, task_instructions, task_channel, task_due_in_days, \
              task_assignee_strategy, task_timeout_days, branch_combinator, \
              branch_true_track_id, branch_on_unmatched, goal_lead_label_id, goal_exits_lead, \
              exit_reason, webhook_url) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21, \
                 $22,$23,$24,$25)",
    )
    .bind(step.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(step.sequence_version_id.as_uuid())
    .bind(step.track_id.as_uuid())
    .bind(step.position)
    .bind(&step.kind)
    .bind(step.enabled)
    .bind(step.delay_days)
    .bind(step.delay_hours)
    .bind(step.delay_minutes)
    .bind(&step.delay_day_basis)
    .bind(step.thread_under_step_id.map(|id| id.as_uuid()))
    .bind(step.task_title.as_deref())
    .bind(step.task_instructions.as_deref())
    .bind(step.task_channel.as_deref())
    .bind(step.task_due_in_days)
    .bind(step.task_assignee_strategy.as_deref())
    .bind(step.task_timeout_days)
    .bind(step.branch_combinator.as_deref())
    .bind(step.branch_true_track_id.map(|id| id.as_uuid()))
    .bind(&step.branch_on_unmatched)
    .bind(step.goal_lead_label_id.map(|id| id.as_uuid()))
    .bind(step.goal_exits_lead)
    .bind(step.exit_reason.as_deref())
    .bind(step.webhook_url.as_deref())
    .execute(conn)
    .await?;
    Ok(step.id)
}

/// Every step of a version, ordered by track and position.
pub async fn list_steps(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Vec<SequenceStepRow>, DbError> {
    sqlx::query_as::<_, SequenceStepRow>(concat!(
        "select ",
        step_columns!(),
        " from sequence_step where workspace_id = $1 and sequence_version_id = $2 \
          order by track_id, position"
    ))
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The steps of one track, in order.
pub async fn list_track_steps(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    track: TrackId,
) -> Result<Vec<SequenceStepRow>, DbError> {
    sqlx::query_as::<_, SequenceStepRow>(concat!(
        "select ",
        step_columns!(),
        " from sequence_step where workspace_id = $1 and track_id = $2 order by position"
    ))
    .bind(workspace.as_uuid())
    .bind(track.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The steps of several tracks at once, ordered by track and position.
///
/// The batch form of [`list_track_steps`], for the tick: one campaign tick
/// plans up to two hundred leads and they can be spread over the main spine and
/// any number of sub-sequence tracks. A query per lead would be a query per
/// lead.
pub async fn list_steps_for_tracks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    tracks: &[TrackId],
) -> Result<Vec<SequenceStepRow>, DbError> {
    if tracks.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<uuid::Uuid> = tracks.iter().map(TrackId::as_uuid).collect();
    sqlx::query_as::<_, SequenceStepRow>(concat!(
        "select ",
        step_columns!(),
        " from sequence_step where workspace_id = $1 and track_id = any($2) \
          order by track_id, position"
    ))
    .bind(workspace.as_uuid())
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Read one step.
pub async fn find_step(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: SequenceStepId,
) -> Result<Option<SequenceStepRow>, DbError> {
    sqlx::query_as::<_, SequenceStepRow>(concat!(
        "select ",
        step_columns!(),
        " from sequence_step where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Delete a step from a draft, then close the gap it left.
///
/// `sequence_step_unique_position` is `deferrable initially deferred`, so the
/// renumber can happen inside the same transaction without a temporary
/// collision aborting it.
pub async fn delete_step(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    track: TrackId,
    step: SequenceStepId,
) -> Result<(), DbError> {
    let position = sqlx::query_scalar::<_, i16>(
        "delete from sequence_step where workspace_id = $1 and track_id = $2 and id = $3 \
         returning position",
    )
    .bind(workspace.as_uuid())
    .bind(track.as_uuid())
    .bind(step.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(DbError::NotFound {
        entity: "sequence_step",
    })?;

    sqlx::query(
        "update sequence_step set position = position - 1 \
          where workspace_id = $1 and track_id = $2 and position > $3",
    )
    .bind(workspace.as_uuid())
    .bind(track.as_uuid())
    .bind(position)
    .execute(conn)
    .await?;
    Ok(())
}

/// Reorder a track's steps to exactly the order given.
///
/// The caller passes every step of the track; anything omitted keeps its old
/// position, which would collide. Positions are written 1..n in the order
/// supplied, inside the deferred unique constraint.
pub async fn reorder_steps(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    track: TrackId,
    order: &[SequenceStepId],
) -> Result<(), DbError> {
    for (index, step) in order.iter().enumerate() {
        let position = i16::try_from(index.saturating_add(1)).unwrap_or(i16::MAX);
        sqlx::query(
            "update sequence_step set position = $4 \
              where workspace_id = $1 and track_id = $2 and id = $3",
        )
        .bind(workspace.as_uuid())
        .bind(track.as_uuid())
        .bind(step.as_uuid())
        .bind(position)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Enable or disable a step.
pub async fn set_step_enabled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: SequenceStepId,
    enabled: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "update sequence_step set enabled = $3, row_version = row_version + 1 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(step.as_uuid())
    .bind(enabled)
    .execute(conn)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// sequence_branch_condition
// ─────────────────────────────────────────────────────────────────────────────

/// One predicate of a branch step's condition builder.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BranchConditionRow {
    /// The step.
    pub sequence_step_id: SequenceStepId,
    /// Rows sharing a group combine with `group_combinator`; groups combine
    /// with the step's `branch_combinator`.
    pub group_no: i16,
    /// `all` | `any` within the group.
    pub group_combinator: String,
    /// Order within the group.
    pub position: i16,
    /// From the closed catalogue in `0101_sequence.sql`.
    pub predicate: String,
    /// `is` | `contains` | `gt` | …
    pub operator: String,
    /// Invert the whole predicate.
    pub negate: bool,
    /// The reply label, for `reply_classified`.
    pub lead_label_id: Option<LeadLabelId>,
    /// The custom field, for `lead_field`.
    pub custom_field_id: Option<CustomFieldId>,
    /// A built-in field key, for `lead_field`.
    pub field_key: Option<String>,
    /// The tag, for `has_tag`.
    pub tag: Option<String>,
    /// Scalar comparand.
    pub value_text: Option<String>,
    /// List comparand, and the phrase list for `reply_contains`.
    pub value_list: Option<Vec<String>>,
    /// `exact` | `contains`.
    pub match_mode: String,
    /// Case sensitivity of the text comparison.
    pub case_sensitive: bool,
    /// The bounce class, for `bounced`.
    pub bounce_class: Option<String>,
    /// The day count, for `days_elapsed`.
    pub days: Option<i32>,
}

/// Every condition of one step, in evaluation order.
pub async fn list_branch_conditions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: SequenceStepId,
) -> Result<Vec<BranchConditionRow>, DbError> {
    sqlx::query_as::<_, BranchConditionRow>(
        "select sequence_step_id, group_no, group_combinator, position, predicate, operator, \
                negate, lead_label_id, custom_field_id, field_key, tag, value_text, value_list, \
                match_mode, case_sensitive, bounce_class, days \
           from sequence_branch_condition where workspace_id = $1 and sequence_step_id = $2 \
          order by group_no, position",
    )
    .bind(workspace.as_uuid())
    .bind(step.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Replace a branch step's whole condition set. Call inside a transaction.
pub async fn replace_branch_conditions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: SequenceStepId,
    conditions: &[BranchConditionRow],
) -> Result<(), DbError> {
    sqlx::query(
        "delete from sequence_branch_condition where workspace_id = $1 and sequence_step_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(step.as_uuid())
    .execute(&mut *conn)
    .await?;
    for condition in conditions {
        sqlx::query(
            "insert into sequence_branch_condition \
                 (id, workspace_id, sequence_step_id, group_no, group_combinator, position, \
                  predicate, operator, negate, lead_label_id, custom_field_id, field_key, tag, \
                  value_text, value_list, match_mode, case_sensitive, bounce_class, days) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(step.as_uuid())
        .bind(condition.group_no)
        .bind(&condition.group_combinator)
        .bind(condition.position)
        .bind(&condition.predicate)
        .bind(&condition.operator)
        .bind(condition.negate)
        .bind(condition.lead_label_id.map(|id| id.as_uuid()))
        .bind(condition.custom_field_id.map(|id| id.as_uuid()))
        .bind(condition.field_key.as_deref())
        .bind(condition.tag.as_deref())
        .bind(condition.value_text.as_deref())
        .bind(condition.value_list.as_deref())
        .bind(&condition.match_mode)
        .bind(condition.case_sensitive)
        .bind(condition.bounce_class.as_deref())
        .bind(condition.days)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// sequence_variant
// ─────────────────────────────────────────────────────────────────────────────

/// One A/Z variant of an email step.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SequenceVariantRow {
    /// Primary key.
    pub id: SequenceVariantId,
    /// The step.
    pub sequence_step_id: SequenceStepId,
    /// A single upper-case letter. The 26-variant ceiling is structural.
    pub label: String,
    /// Single-line; CR/LF can never reach a header slot.
    pub subject: Option<String>,
    /// HTML body.
    pub body_html: Option<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// Preview text.
    pub preheader: Option<String>,
    /// Operator switch.
    pub enabled: bool,
    /// Relative share of the split, 0–100.
    pub weight: i16,
    /// sha256 of this variant's content.
    pub content_hash: Option<Vec<u8>>,
    /// Cohort marker: results before this instant are not comparable.
    pub entered_at: DateTime<Utc>,
    /// When it was paused.
    pub paused_at: Option<DateTime<Utc>>,
    /// Whether the pause came from an automatic promotion.
    pub paused_by_promotion: bool,
}

impl SequenceVariantRow {
    /// May this variant be drawn right now?
    #[must_use]
    pub fn is_drawable(&self) -> bool {
        self.enabled && self.paused_at.is_none() && self.weight > 0
    }
}

macro_rules! variant_columns {
    () => {
        "id, sequence_step_id, label, subject, body_html, body_text, preheader, enabled, \
         weight, content_hash, entered_at, paused_at, paused_by_promotion"
    };
}

/// Insert a variant.
pub async fn insert_variant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    variant: &SequenceVariantRow,
    created_by: Option<UserId>,
) -> Result<SequenceVariantId, DbError> {
    sqlx::query(
        "insert into sequence_variant \
             (id, workspace_id, sequence_step_id, label, subject, body_html, body_text, \
              preheader, enabled, weight, content_hash, created_by_user_id) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(variant.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(variant.sequence_step_id.as_uuid())
    .bind(&variant.label)
    .bind(variant.subject.as_deref())
    .bind(variant.body_html.as_deref())
    .bind(variant.body_text.as_deref())
    .bind(variant.preheader.as_deref())
    .bind(variant.enabled)
    .bind(variant.weight)
    .bind(variant.content_hash.as_deref())
    .bind(created_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(variant.id)
}

/// Every variant of a step, by letter.
pub async fn list_variants(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: SequenceStepId,
) -> Result<Vec<SequenceVariantRow>, DbError> {
    sqlx::query_as::<_, SequenceVariantRow>(concat!(
        "select ",
        variant_columns!(),
        " from sequence_variant where workspace_id = $1 and sequence_step_id = $2 \
          order by label"
    ))
    .bind(workspace.as_uuid())
    .bind(step.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Every variant of every step of a version — what the pre-flight content
/// checks and the content hash both read.
pub async fn list_version_variants(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Vec<SequenceVariantRow>, DbError> {
    sqlx::query_as::<_, SequenceVariantRow>(
        "select v.id, v.sequence_step_id, v.label, v.subject, v.body_html, v.body_text, \
                v.preheader, v.enabled, v.weight, v.content_hash, v.entered_at, v.paused_at, \
                v.paused_by_promotion \
           from sequence_variant v \
           join sequence_step s on s.id = v.sequence_step_id \
          where v.workspace_id = $1 and s.sequence_version_id = $2 \
          order by s.track_id, s.position, v.label",
    )
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Pause or resume a variant.
pub async fn set_variant_paused(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    variant: SequenceVariantId,
    paused: Option<DateTime<Utc>>,
    by_promotion: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "update sequence_variant \
            set paused_at = $3, paused_by_promotion = $4, row_version = row_version + 1 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(variant.as_uuid())
    .bind(paused)
    .bind(by_promotion)
    .execute(conn)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// sequence_variable
// ─────────────────────────────────────────────────────────────────────────────

/// One merge tag as it was authored, with the fallback chain and the operator's
/// chosen resolution.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SequenceVariableRow {
    /// The variant it appears in.
    pub sequence_variant_id: SequenceVariantId,
    /// `first_name`, `company`, …
    pub variable_key: String,
    /// `builtin` | `custom_field` | `system`.
    pub source: String,
    /// The custom field, for `custom_field`.
    pub custom_field_id: Option<CustomFieldId>,
    /// Ordered exactly as authored; the last element is the literal.
    pub fallback_chain: Vec<String>,
    /// `fallback_text` | `drop_sentence` | `hold_lead` | `none`.
    ///
    /// Pre-flight blocks on `none` with coverage below 1 — that is the setting
    /// which decides what happens to a lead missing `{{company}}`.
    pub resolution: String,
    /// `title` | `upper` | `lower` | `trim`.
    pub transform: Option<String>,
    /// Which slots it appears in.
    pub slots: Vec<String>,
    /// How many times.
    pub occurrences: i16,
}

impl SequenceVariableRow {
    /// Does this variable have an answer for a lead with no value?
    #[must_use]
    pub fn has_resolution(&self) -> bool {
        self.resolution != "none"
    }

    /// Does a lead missing this variable get held rather than sent to?
    #[must_use]
    pub fn holds_lead(&self) -> bool {
        self.resolution == "hold_lead"
    }
}

/// Every variable captured for a version.
pub async fn list_variables(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Vec<SequenceVariableRow>, DbError> {
    sqlx::query_as::<_, SequenceVariableRow>(
        "select sequence_variant_id, variable_key, source, custom_field_id, fallback_chain, \
                resolution, transform, slots, occurrences \
           from sequence_variable where workspace_id = $1 and sequence_version_id = $2 \
          order by variable_key, sequence_variant_id",
    )
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Replace the captured variables of one variant. Call inside a transaction.
pub async fn replace_variables(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
    variant: SequenceVariantId,
    variables: &[SequenceVariableRow],
) -> Result<(), DbError> {
    sqlx::query(
        "delete from sequence_variable where workspace_id = $1 and sequence_variant_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(variant.as_uuid())
    .execute(&mut *conn)
    .await?;
    for variable in variables {
        sqlx::query(
            "insert into sequence_variable \
                 (id, workspace_id, sequence_version_id, sequence_variant_id, variable_key, \
                  source, custom_field_id, fallback_chain, resolution, transform, slots, \
                  occurrences) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(version.as_uuid())
        .bind(variant.as_uuid())
        .bind(&variable.variable_key)
        .bind(&variable.source)
        .bind(variable.custom_field_id.map(|id| id.as_uuid()))
        .bind(&variable.fallback_chain)
        .bind(&variable.resolution)
        .bind(variable.transform.as_deref())
        .bind(&variable.slots)
        .bind(variable.occurrences)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The distinct variable keys of a version whose resolution is still `none`.
///
/// The pre-flight blocking query: a tag with no answer for a lead that lacks it
/// is the defect that produces `Hi ,`.
pub async fn unresolved_variables(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    version: SequenceVersionId,
) -> Result<Vec<String>, DbError> {
    sqlx::query_scalar::<_, String>(
        "select distinct variable_key from sequence_variable \
          where workspace_id = $1 and sequence_version_id = $2 and resolution = 'none' \
          order by variable_key",
    )
    .bind(workspace.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// variant_assignment
// ─────────────────────────────────────────────────────────────────────────────

/// Which variant a lead drew for a step, and the exact inputs of the draw.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VariantAssignmentRow {
    /// Primary key.
    pub id: VariantAssignmentId,
    /// The step.
    pub sequence_step_id: SequenceStepId,
    /// The variant drawn.
    pub sequence_variant_id: SequenceVariantId,
    /// The lead.
    pub lead_id: LeadId,
    /// The letter, for display and for `consistent_letter` mode.
    pub variant_label: String,
    /// `deterministic_hash` | `sticky_letter` | `daily_balance` |
    /// `manual_override` | `promotion_override` | `holdout`.
    pub method: String,
    /// The salt that was in force.
    pub assignment_salt: String,
    /// The full digest, so the draw is replayable from the row alone.
    pub assignment_hash: Vec<u8>,
    /// The 0–999,999 bucket the digest produced.
    pub bucket: i32,
    /// When.
    pub assigned_at: DateTime<Utc>,
}

/// Record a draw, superseding any previous live assignment for the same
/// `(campaign, step, lead)`.
///
/// History is retained: `variant_assignment_live_idx` is partial on
/// `superseded_at is null`, so an override leaves the original row readable and
/// "who got B, and why" stays answerable after the fact.
#[allow(
    clippy::too_many_arguments,
    reason = "the row is the audit record of one draw; every argument is an input the replay needs"
)]
pub async fn record_variant_assignment(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    version: SequenceVersionId,
    assignment: &VariantAssignmentRow,
    decided_by: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<VariantAssignmentId, DbError> {
    // Retire the old draw before the unique index sees the new one. The
    // immediate self-reference must resolve by the end of this same statement.
    sqlx::query(
        "with previous as ( \
             update variant_assignment set superseded_at = $14, superseded_by_id = $1 \
              where workspace_id = $2 and campaign_id = $3 and sequence_step_id = $4 \
                and lead_id = $7 and superseded_at is null returning id \
         ) insert into variant_assignment \
             (id, workspace_id, campaign_id, sequence_step_id, sequence_variant_id, \
              sequence_version_id, lead_id, variant_label, method, assignment_salt, \
              assignment_hash, bucket, decided_by_user_id, assigned_at) \
         select $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14 \
           from (select count(*) from previous) as retired",
    )
    .bind(assignment.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(assignment.sequence_step_id.as_uuid())
    .bind(assignment.sequence_variant_id.as_uuid())
    .bind(version.as_uuid())
    .bind(assignment.lead_id.as_uuid())
    .bind(&assignment.variant_label)
    .bind(&assignment.method)
    .bind(&assignment.assignment_salt)
    .bind(&assignment.assignment_hash)
    .bind(assignment.bucket)
    .bind(decided_by.map(|id| id.as_uuid()))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(assignment.id)
}

/// The live assignment for one `(campaign, step, lead)`, if there is one.
pub async fn find_variant_assignment(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    step: SequenceStepId,
    lead: LeadId,
) -> Result<Option<VariantAssignmentRow>, DbError> {
    sqlx::query_as::<_, VariantAssignmentRow>(
        "select id, sequence_step_id, sequence_variant_id, lead_id, variant_label, method, \
                assignment_salt, assignment_hash, bucket, assigned_at \
           from variant_assignment \
          where workspace_id = $1 and campaign_id = $2 and sequence_step_id = $3 \
            and lead_id = $4 and superseded_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(step.as_uuid())
    .bind(lead.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The letter this lead already holds anywhere in this campaign.
///
/// `consistent_letter` mode reads it so a lead that drew B at step 1 keeps
/// drawing B — otherwise "variant B" names a different population at every
/// step and the comparison means nothing.
pub async fn sticky_letter(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
) -> Result<Option<String>, DbError> {
    sqlx::query_scalar::<_, String>(
        "select variant_label from variant_assignment \
          where workspace_id = $1 and campaign_id = $2 and lead_id = $3 and superseded_at is null \
          order by assigned_at limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Today's send count per variant of a step, for daily balancing.
pub async fn variant_sends_today(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    step: SequenceStepId,
    day: chrono::NaiveDate,
) -> Result<Vec<(SequenceVariantId, i64)>, DbError> {
    sqlx::query_as::<_, (SequenceVariantId, i64)>(
        "select sequence_variant_id, sends from variant_outcome_daily \
          where workspace_id = $1 and sequence_step_id = $2 and day_on = $3",
    )
    .bind(workspace.as_uuid())
    .bind(step.as_uuid())
    .bind(day)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// subsequence
// ─────────────────────────────────────────────────────────────────────────────

/// A separate step list attached to a launched campaign.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubsequenceRow {
    /// Primary key.
    pub id: SubsequenceId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// Display name.
    pub name: String,
    /// `draft` | `active` | `paused` | `completed`.
    pub status: String,
    /// `inherit` | `custom` | `none`.
    pub daily_limit_mode: String,
    /// The custom ceiling, for `custom`.
    pub daily_limit: Option<i32>,
    /// Whether its sends bypass the per-mailbox daily ceiling.
    pub ignore_mailbox_daily_limits: bool,
    /// Resume automatically when a new lead matches a trigger.
    pub auto_resume_on_new_match: bool,
    /// `never` | `after_cooldown` | `always`.
    pub re_entry_policy: String,
    /// The cooldown, for `after_cooldown`.
    pub re_entry_cooldown_days: Option<i32>,
}

/// Every sub-sequence of a campaign.
pub async fn list_subsequences(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<SubsequenceRow>, DbError> {
    sqlx::query_as::<_, SubsequenceRow>(
        "select id, campaign_id, name, status, daily_limit_mode, daily_limit, \
                ignore_mailbox_daily_limits, auto_resume_on_new_match, re_entry_policy, \
                re_entry_cooldown_days \
           from subsequence where workspace_id = $1 and campaign_id = $2 order by name",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One rule that moves a lead into a sub-sequence.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubsequenceTriggerRow {
    /// The sub-sequence.
    pub subsequence_id: SubsequenceId,
    /// Order.
    pub position: i16,
    /// `lead_label` | `activity` | `reply_phrase`.
    pub kind: String,
    /// The reply label, for `lead_label`.
    pub lead_label_id: Option<LeadLabelId>,
    /// `link_clicked` | `email_opened` | `completed_without_reply`.
    pub activity_event: Option<String>,
    /// The phrases, for `reply_phrase`.
    pub phrases: Option<Vec<String>>,
    /// `exact` | `contains`. `exact` by default: `contains` makes "not
    /// interested" match a rule written for "interested".
    pub match_mode: String,
    /// Case sensitivity.
    pub case_sensitive: bool,
}

/// Every enabled trigger of a campaign's sub-sequences.
pub async fn list_subsequence_triggers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<SubsequenceTriggerRow>, DbError> {
    sqlx::query_as::<_, SubsequenceTriggerRow>(
        "select t.subsequence_id, t.position, t.kind, t.lead_label_id, t.activity_event, \
                t.phrases, t.match_mode, t.case_sensitive \
           from subsequence_trigger t \
           join subsequence s on s.id = t.subsequence_id \
          where t.workspace_id = $1 and s.campaign_id = $2 and t.enabled \
          order by t.subsequence_id, t.position",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(kind: &str, days: i32, hours: i32, minutes: i32) -> SequenceStepRow {
        SequenceStepRow {
            id: SequenceStepId::new(),
            sequence_version_id: SequenceVersionId::new(),
            track_id: TrackId::new(),
            position: 1,
            kind: kind.to_owned(),
            enabled: true,
            delay_days: days,
            delay_hours: hours,
            delay_minutes: minutes,
            delay_day_basis: "sending_days".to_owned(),
            thread_under_step_id: None,
            task_title: None,
            task_instructions: None,
            task_channel: None,
            task_due_in_days: None,
            task_assignee_strategy: None,
            task_timeout_days: 3,
            branch_combinator: None,
            branch_true_track_id: None,
            branch_on_unmatched: "continue".to_owned(),
            goal_lead_label_id: None,
            goal_exits_lead: true,
            exit_reason: None,
            webhook_url: None,
        }
    }

    #[test]
    fn a_step_delay_is_the_sum_of_its_three_units() {
        assert_eq!(step("email", 0, 0, 0).delay_minutes_total(), 0);
        assert_eq!(step("email", 1, 0, 0).delay_minutes_total(), 1_440);
        assert_eq!(step("email", 3, 2, 30).delay_minutes_total(), 4_470);
    }

    #[test]
    fn a_step_delay_saturates_rather_than_wrapping_into_the_past() {
        // The column bounds make this unreachable, but a wrapped delay would
        // schedule a send *before* the step it follows, which is the one
        // failure mode worth being structurally impossible.
        let far = step("email", i32::MAX, i32::MAX, i32::MAX);
        assert!(far.delay_minutes_total() > 0);
    }

    #[test]
    fn only_email_steps_put_a_message_on_the_wire() {
        assert!(step("email", 0, 0, 0).is_email());
        for kind in [
            "manual_task",
            "branch",
            "wait",
            "update",
            "webhook",
            "goal",
            "exit",
        ] {
            assert!(!step(kind, 0, 0, 0).is_email(), "{kind} is not a send");
        }
    }

    #[test]
    fn sending_days_is_the_default_basis() {
        assert!(step("email", 3, 0, 0).counts_sending_days());
        let mut calendar = step("email", 3, 0, 0);
        calendar.delay_day_basis = "calendar_days".to_owned();
        assert!(!calendar.counts_sending_days());
    }

    fn variant(enabled: bool, weight: i16, paused: bool) -> SequenceVariantRow {
        SequenceVariantRow {
            id: SequenceVariantId::new(),
            sequence_step_id: SequenceStepId::new(),
            label: "A".to_owned(),
            subject: Some("Hello".to_owned()),
            body_html: None,
            body_text: Some("Hi".to_owned()),
            preheader: None,
            enabled,
            weight,
            content_hash: None,
            entered_at: DateTime::UNIX_EPOCH,
            paused_at: paused.then_some(DateTime::UNIX_EPOCH),
            paused_by_promotion: false,
        }
    }

    #[test]
    fn a_variant_is_drawable_only_when_enabled_unpaused_and_weighted() {
        assert!(variant(true, 50, false).is_drawable());
        assert!(!variant(false, 50, false).is_drawable());
        assert!(!variant(true, 50, true).is_drawable());
        assert!(
            !variant(true, 0, false).is_drawable(),
            "a zero-weight variant is authored but not in the split"
        );
    }

    #[test]
    fn a_variable_with_no_resolution_is_the_one_pre_flight_blocks_on() {
        let make = |resolution: &str| SequenceVariableRow {
            sequence_variant_id: SequenceVariantId::new(),
            variable_key: "company".to_owned(),
            source: "builtin".to_owned(),
            custom_field_id: None,
            fallback_chain: Vec::new(),
            resolution: resolution.to_owned(),
            transform: None,
            slots: vec!["subject".to_owned()],
            occurrences: 1,
        };
        assert!(!make("none").has_resolution());
        assert!(make("fallback_text").has_resolution());
        assert!(make("hold_lead").holds_lead());
        assert!(!make("drop_sentence").holds_lead());
    }

    #[test]
    fn a_published_version_is_neither_a_draft_nor_editable() {
        let make = |status: &str| SequenceVersionRow {
            id: SequenceVersionId::new(),
            campaign_id: CampaignId::new(),
            version_no: 1,
            status: status.to_owned(),
            content_hash: None,
            parent_version_id: None,
            notes: None,
            created_at: DateTime::UNIX_EPOCH,
            published_at: None,
            superseded_at: None,
        };
        assert!(make("draft").is_draft());
        assert!(!make("draft").is_published());
        assert!(make("published").is_published());
        assert!(!make("superseded").is_published());
    }
}
