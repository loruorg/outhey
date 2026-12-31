//! Queries and row structs for the `campaign` aggregate.
//!
//! Covers `campaign`, `campaign_policy`, `campaign_mailbox`,
//! `campaign_esp_routing_rule`, `campaign_event`, `campaign_schedule`,
//! `holiday_calendar` / `holiday_date`, `campaign_audience_rule`,
//! `campaign_refill_run`, `clearance_run` / `clearance_check` and
//! `campaign_lead_admission` — the tables `backend/migrations/0100`–`0108`
//! create. The migration is authoritative for names and types; nothing here
//! invents a column.
//!
//! # Enums are read and written as text
//!
//! `campaign.status` is a native Postgres enum. Every read selects it as
//! `status::text` and every write casts `$n::campaign_status`, so no runtime
//! OID lookup is involved and the Rust side is a plain [`CampaignStatus`] with
//! an exhaustive `parse`. A value the database can hold that this binary cannot
//! name is then a `None` at one obvious place rather than a decode error in the
//! middle of a list query.
//!
//! # Tenancy
//!
//! Every function takes the workspace immediately after the executor and names
//! `workspace_id = $1` as its first predicate, on top of the forced RLS policy
//! `0109_campaign_rls.sql` installs (design-backend.md §6.5).

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignEventId, CampaignId, CampaignLeadAdmissionId, CampaignRefillRunId, CampaignScheduleId,
    ClearanceCheckId, ClearanceId, HolidayCalendarId, LeadId, MailboxId, SegmentId, SequenceStepId,
    SequenceVersionId, TrackingDomainId, UserId, WorkspaceId,
};

use crate::error::DbError;

// ─────────────────────────────────────────────────────────────────────────────
// Status vocabularies
// ─────────────────────────────────────────────────────────────────────────────

/// `campaign_status`. SPEC.md §3.3 fixes this set at five values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CampaignStatus {
    /// Never launched, or unpublished. Nothing is planned.
    Draft,
    /// Launched. The planner may enqueue for it.
    Active,
    /// Launched, then held. In-flight work finishes; nothing new is planned.
    Paused,
    /// Every enrolled lead reached a terminal state, or the end condition hit.
    Completed,
    /// Stopped by the system. `status_reason` is required and names why.
    Blocked,
}

impl CampaignStatus {
    /// The value stored in the column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Blocked => "blocked",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "draft" => Some(Self::Draft),
            "active" => Some(Self::Active),
            "paused" => Some(Self::Paused),
            "completed" => Some(Self::Completed),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    /// May the planner enqueue new sends for a campaign in this status?
    #[must_use]
    pub const fn admits_new_sends(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Is this a state nothing leaves without an operator?
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed)
    }
}

/// `campaign.activity_state` — the display diagnosis.
///
/// Never read for authorization or send eligibility; [`CampaignStatus`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityState {
    /// Created, never launched.
    NotStarted,
    /// Cleared and launchable.
    Ready,
    /// Launched with a future `starts_at`.
    Scheduled,
    /// Actively placing sends.
    Sending,
    /// Wants to send and a limit is holding it.
    Throttled,
    /// Nothing due right now.
    Idle,
    /// Stop requested, in-flight work finishing.
    WindingDown,
    /// Paused or blocked.
    Stopped,
    /// Completed.
    Finished,
}

impl ActivityState {
    /// The value stored in the column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Ready => "ready",
            Self::Scheduled => "scheduled",
            Self::Sending => "sending",
            Self::Throttled => "throttled",
            Self::Idle => "idle",
            Self::WindingDown => "winding_down",
            Self::Stopped => "stopped",
            Self::Finished => "finished",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not_started" => Some(Self::NotStarted),
            "ready" => Some(Self::Ready),
            "scheduled" => Some(Self::Scheduled),
            "sending" => Some(Self::Sending),
            "throttled" => Some(Self::Throttled),
            "idle" => Some(Self::Idle),
            "winding_down" => Some(Self::WindingDown),
            "stopped" => Some(Self::Stopped),
            "finished" => Some(Self::Finished),
            _ => None,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign
// ─────────────────────────────────────────────────────────────────────────────

/// The `campaign` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CampaignRow {
    /// Primary key.
    pub id: CampaignId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Display name, unique per workspace case-insensitively.
    pub name: String,
    /// `campaign_status`, as text.
    pub status: String,
    /// Machine reason. Required when `status = 'blocked'`.
    pub status_reason: Option<String>,
    /// Cached display diagnosis.
    pub activity_state: String,
    /// When the diagnosis was written.
    pub activity_state_at: DateTime<Utc>,
    /// Who owns it.
    pub owner_user_id: Option<UserId>,
    /// Who created it.
    pub created_by_user_id: Option<UserId>,
    /// `manual` | `at_time` | `on_clearance`.
    pub start_mode: String,
    /// When it starts, for `at_time`.
    pub starts_at: Option<DateTime<Utc>>,
    /// `none` | `on_date` | `after_sends`.
    pub end_mode: String,
    /// When it ends, for `on_date`.
    pub ends_at: Option<DateTime<Utc>>,
    /// Send ceiling, for `after_sends`.
    pub end_after_sends: Option<i64>,
    /// `explicit` | `tag` | `all_healthy`.
    pub selection_mode: String,
    /// Tags selecting mailboxes, for `tag`.
    pub mailbox_tag_filter: Vec<String>,
    /// The open draft, when there is one.
    pub draft_sequence_version_id: Option<SequenceVersionId>,
    /// The published version enrolled leads walk.
    pub live_sequence_version_id: Option<SequenceVersionId>,
    /// The clearance in force.
    pub active_clearance_run_id: Option<ClearanceId>,
    /// Bumped by any audience mutation.
    pub audience_revision: i64,
    /// When it was paused.
    pub paused_at: Option<DateTime<Utc>>,
    /// `all` | `new_leads_only`.
    pub pause_mode: Option<String>,
    /// Free text.
    pub pause_reason: Option<String>,
    /// `shift` | `catchup`.
    pub resume_policy: String,
    /// How many days of missed sends a `catchup` resume replays.
    pub resume_catchup_days: i32,
    /// When a stop was asked for.
    pub stop_requested_at: Option<DateTime<Utc>>,
    /// Whether a stop lets in-flight work finish.
    pub stop_finish_in_flight: bool,
    /// When it last went active.
    pub activated_at: Option<DateTime<Utc>>,
    /// The first time it ever went active.
    pub first_launched_at: Option<DateTime<Utc>>,
    /// When it completed.
    pub completed_at: Option<DateTime<Utc>>,
    /// When it was archived.
    pub archived_at: Option<DateTime<Utc>>,
    /// Optimistic-concurrency counter.
    pub row_version: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl CampaignRow {
    /// The parsed status. `None` only if the database holds a value this binary
    /// does not know, which a schema/binary mismatch could produce.
    #[must_use]
    pub fn status(&self) -> Option<CampaignStatus> {
        CampaignStatus::parse(&self.status)
    }

    /// A pause on new entrants leaves the current sequences running.
    #[must_use]
    pub fn continues_sequences(&self) -> bool {
        self.status == "active"
            || (self.status == "paused" && self.pause_mode.as_deref() == Some("new_leads_only"))
    }

    /// The parsed activity state.
    #[must_use]
    pub fn activity_state(&self) -> Option<ActivityState> {
        ActivityState::parse(&self.activity_state)
    }

    /// Is a stop in progress?
    #[must_use]
    pub const fn is_stopping(&self) -> bool {
        self.stop_requested_at.is_some()
    }
}

macro_rules! campaign_columns {
    () => {
        "id, workspace_id, name, status::text as status, status_reason, activity_state, \
         activity_state_at, owner_user_id, created_by_user_id, start_mode, starts_at, \
         end_mode, ends_at, end_after_sends, selection_mode, mailbox_tag_filter, \
         draft_sequence_version_id, live_sequence_version_id, active_clearance_run_id, \
         audience_revision, paused_at, pause_mode, pause_reason, resume_policy, \
         resume_catchup_days, stop_requested_at, stop_finish_in_flight, activated_at, \
         first_launched_at, completed_at, archived_at, row_version, created_at, updated_at"
    };
}

/// What [`insert`] needs.
#[derive(Debug, Clone)]
pub struct NewCampaign {
    /// The id, minted by the caller so the campaign, its policy and its first
    /// sequence version land in one transaction.
    pub id: CampaignId,
    /// Display name.
    pub name: String,
    /// Owner.
    pub owner_user_id: Option<UserId>,
    /// Creator.
    pub created_by_user_id: Option<UserId>,
    /// `manual` | `at_time` | `on_clearance`.
    pub start_mode: String,
    /// Required when `start_mode = 'at_time'`.
    pub starts_at: Option<DateTime<Utc>>,
    /// `none` | `on_date` | `after_sends`.
    pub end_mode: String,
    /// Required when `end_mode = 'on_date'`.
    pub ends_at: Option<DateTime<Utc>>,
    /// Required when `end_mode = 'after_sends'`.
    pub end_after_sends: Option<i64>,
    /// `explicit` | `tag` | `all_healthy`.
    pub selection_mode: String,
    /// Non-empty when `selection_mode = 'tag'`.
    pub mailbox_tag_filter: Vec<String>,
}

/// Create a campaign in `draft`.
///
/// A duplicate name surfaces as [`DbError::Conflict`] on `campaign_name_uniq`.
pub async fn insert(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    new: &NewCampaign,
) -> Result<CampaignRow, DbError> {
    sqlx::query_as::<_, CampaignRow>(concat!(
        "insert into campaign (id, workspace_id, name, owner_user_id, created_by_user_id, \
                               start_mode, starts_at, end_mode, ends_at, end_after_sends, \
                               selection_mode, mailbox_tag_filter) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) returning ",
        campaign_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(&new.name)
    .bind(new.owner_user_id.map(|id| id.as_uuid()))
    .bind(new.created_by_user_id.map(|id| id.as_uuid()))
    .bind(&new.start_mode)
    .bind(new.starts_at)
    .bind(&new.end_mode)
    .bind(new.ends_at)
    .bind(new.end_after_sends)
    .bind(&new.selection_mode)
    .bind(&new.mailbox_tag_filter)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Read one campaign.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
) -> Result<Option<CampaignRow>, DbError> {
    sqlx::query_as::<_, CampaignRow>(concat!(
        "select ",
        campaign_columns!(),
        " from campaign where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// [`find`], where absence is an error.
pub async fn require(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
) -> Result<CampaignRow, DbError> {
    find(conn, workspace, id)
        .await?
        .ok_or(DbError::NotFound { entity: "campaign" })
}

/// Read one campaign and hold it for the rest of the transaction.
///
/// Every lifecycle transition takes this lock. Row locking rather than
/// optimistic concurrency because a launch and a pause arriving together must
/// **serialise** — one of them retrying would mean a campaign that briefly
/// enqueued work after the pause committed.
pub async fn lock(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
) -> Result<CampaignRow, DbError> {
    sqlx::query_as::<_, CampaignRow>(concat!(
        "select ",
        campaign_columns!(),
        " from campaign where workspace_id = $1 and id = $2 and deleted_at is null for update"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound { entity: "campaign" })
}

/// How [`list`] narrows the index.
#[derive(Debug, Clone, Default)]
pub struct CampaignFilter {
    /// Restrict to one status.
    pub status: Option<CampaignStatus>,
    /// Restrict to one owner.
    pub owner_user_id: Option<UserId>,
    /// Include archived campaigns. Off by default.
    pub include_archived: bool,
    /// Case-insensitive substring of the name.
    pub name_contains: Option<String>,
    /// Keyset cursor: rows with an id strictly below this one.
    pub before_id: Option<CampaignId>,
    /// Page size.
    pub limit: i64,
}

/// The campaigns index: newest first, deleted always hidden.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &CampaignFilter,
) -> Result<Vec<CampaignRow>, DbError> {
    sqlx::query_as::<_, CampaignRow>(concat!(
        "select ",
        campaign_columns!(),
        " from campaign \
          where workspace_id = $1 \
            and deleted_at is null \
            and ($2::text is null or status::text = $2) \
            and ($3::uuid is null or owner_user_id = $3) \
            and ($4::boolean or archived_at is null) \
            and ($5::text is null or name ilike '%' || $5 || '%') \
            and ($6::uuid is null or id < $6) \
          order by id desc limit $7"
    ))
    .bind(workspace.as_uuid())
    .bind(filter.status.map(CampaignStatus::as_str))
    .bind(filter.owner_user_id.map(|id| id.as_uuid()))
    .bind(filter.include_archived)
    .bind(filter.name_contains.as_deref())
    .bind(filter.before_id.map(|id| id.as_uuid()))
    .bind(filter.limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Set the status, and the timestamps that go with it.
///
/// The caller has already decided the transition is legal — [`CampaignStatus`]
/// is a value, not a state machine, and the machine lives in the service so it
/// can write the timeline event in the same transaction.
pub async fn set_status(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    status: CampaignStatus,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<CampaignRow, DbError> {
    let row = sqlx::query_as::<_, CampaignRow>(concat!(
        "update campaign set \
            status = $3::campaign_status, \
            status_reason = $4, \
            row_version = row_version + 1, \
            activated_at = case when $3 = 'active' then $5 else activated_at end, \
            first_launched_at = case when $3 = 'active' then coalesce(first_launched_at, $5) \
                                     else first_launched_at end, \
            paused_at = case when $3 = 'paused' then $5 \
                             when $3 = 'active' then null else paused_at end, \
            pause_mode = case when $3 = 'active' then null else pause_mode end, \
            pause_reason = case when $3 = 'active' then null else pause_reason end, \
            completed_at = case when $3 = 'completed' then coalesce(completed_at, $5) \
                                else completed_at end, \
            stop_requested_at = case when $3 = 'active' then null else stop_requested_at end \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        campaign_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(status.as_str())
    .bind(reason)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound { entity: "campaign" })?;
    let kind = match status {
        CampaignStatus::Draft => return Ok(row),
        CampaignStatus::Active => "campaign_started",
        CampaignStatus::Paused => "campaign_paused",
        CampaignStatus::Completed => "campaign_completed",
        CampaignStatus::Blocked => "campaign_blocked",
    };
    let mut event = super::event::NewEvent::system(
        workspace,
        now,
        kind,
        "campaign",
        id.as_uuid(),
        serde_json::json!({ "campaign_id": id, "status": status, "reason": reason }),
    );
    event.campaign_id = Some(id);
    event.publish(conn).await?;
    Ok(row)
}

/// Record a pause's mode and reason, without changing the status.
pub async fn set_pause_details(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    mode: &str,
    reason: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set pause_mode = $3, pause_reason = $4 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(mode)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

/// Ask for a stop. `finish_in_flight = false` is the hard stop.
pub async fn request_stop(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    finish_in_flight: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set stop_requested_at = coalesce(stop_requested_at, $3), \
                             stop_finish_in_flight = $4 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .bind(finish_in_flight)
    .execute(conn)
    .await?;
    Ok(())
}

/// Write the cached display diagnosis.
pub async fn set_activity_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    state: ActivityState,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set activity_state = $3, activity_state_at = $4 \
          where workspace_id = $1 and id = $2 and activity_state is distinct from $3",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(state.as_str())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Point the campaign at a draft and/or a live sequence version.
///
/// `draft = None` leaves the draft pointer alone; `draft = Some(None)` clears
/// it. The two pointers move together on publish, where a new live version and
/// a closed draft must not be observable apart.
#[allow(
    clippy::option_option,
    reason = "`None` leaves the draft pointer alone; `Some(None)` clears it — see the doc comment"
)]
pub async fn set_sequence_versions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    draft: Option<Option<SequenceVersionId>>,
    live: Option<SequenceVersionId>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set \
            draft_sequence_version_id = case when $3 then $4 else draft_sequence_version_id end, \
            live_sequence_version_id  = coalesce($5, live_sequence_version_id) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(draft.is_some())
    .bind(draft.flatten().map(|id| id.as_uuid()))
    .bind(live.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// Point the campaign at the clearance run in force, or clear it.
pub async fn set_active_clearance(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    run: Option<ClearanceId>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set active_clearance_run_id = $3 where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(run.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// Bump `audience_revision` and return the new value.
///
/// Called by every audience mutation. Deliberately **not** part of the
/// clearance key: adding leads to a running campaign must not invalidate its
/// clearance (design-ux-flows §2.8.9).
pub async fn bump_audience_revision(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
) -> Result<i64, DbError> {
    sqlx::query_scalar::<_, i64>(
        "update campaign set audience_revision = audience_revision + 1 \
          where workspace_id = $1 and id = $2 returning audience_revision",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound { entity: "campaign" })
}

/// Rename, re-own, or change the start/end conditions.
///
/// `Option<Option<T>>` is deliberate on the nullable columns and is the reason
/// this is not a plain struct of options: `None` means "leave it alone" and
/// `Some(None)` means "clear it". Collapsing the two would make it impossible
/// to unset an end date through this API.
#[derive(Debug, Clone, Default)]
#[allow(
    clippy::option_option,
    reason = "the outer Option is presence in the patch, the inner is the column's nullability; they are different questions"
)]
pub struct CampaignPatch {
    /// New name.
    pub name: Option<String>,
    /// New owner.
    pub owner_user_id: Option<UserId>,
    /// New start mode.
    pub start_mode: Option<String>,
    /// New start instant. `Some(None)` clears it.
    pub starts_at: Option<Option<DateTime<Utc>>>,
    /// New end mode.
    pub end_mode: Option<String>,
    /// New end instant. `Some(None)` clears it.
    pub ends_at: Option<Option<DateTime<Utc>>>,
    /// New send ceiling. `Some(None)` clears it.
    pub end_after_sends: Option<Option<i64>>,
    /// New mailbox selection mode.
    pub selection_mode: Option<String>,
    /// New mailbox tag filter.
    pub mailbox_tag_filter: Option<Vec<String>>,
}

/// Apply a patch, optionally guarded by `row_version`.
///
/// A stale `row_version` matches no row and yields [`DbError::NotFound`], which
/// the API renders as `412 precondition_failed`: the caller read the campaign,
/// somebody else changed it, and applying the patch anyway would silently
/// discard their edit.
#[allow(
    clippy::option_option,
    reason = "CampaignPatch's fields carry the same presence-versus-null distinction"
)]
pub async fn patch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    expected_row_version: Option<i32>,
    change: &CampaignPatch,
) -> Result<CampaignRow, DbError> {
    sqlx::query_as::<_, CampaignRow>(concat!(
        "update campaign set \
            name = coalesce($4, name), \
            owner_user_id = coalesce($5, owner_user_id), \
            start_mode = coalesce($6, start_mode), \
            starts_at = case when $7 then $8 else starts_at end, \
            end_mode = coalesce($9, end_mode), \
            ends_at = case when $10 then $11 else ends_at end, \
            end_after_sends = case when $12 then $13 else end_after_sends end, \
            selection_mode = coalesce($14, selection_mode), \
            mailbox_tag_filter = coalesce($15, mailbox_tag_filter), \
            row_version = row_version + 1 \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and ($3::int is null or row_version = $3) returning ",
        campaign_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(expected_row_version)
    .bind(change.name.as_deref())
    .bind(change.owner_user_id.map(|id| id.as_uuid()))
    .bind(change.start_mode.as_deref())
    .bind(change.starts_at.is_some())
    .bind(change.starts_at.flatten())
    .bind(change.end_mode.as_deref())
    .bind(change.ends_at.is_some())
    .bind(change.ends_at.flatten())
    .bind(change.end_after_sends.is_some())
    .bind(change.end_after_sends.flatten())
    .bind(change.selection_mode.as_deref())
    .bind(change.mailbox_tag_filter.as_deref())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound { entity: "campaign" })
}

/// Archive or unarchive.
pub async fn set_archived(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    archived: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set archived_at = case when $3 then $4 else null end \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(archived)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Soft-delete. Frees the name for reuse: `campaign_name_uniq` is partial on
/// `deleted_at is null`.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: CampaignId,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign set deleted_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Campaigns that can plan a send, including follow-ups during a partial pause.
///
/// # Why this takes a workspace
///
/// It used to read every workspace's campaigns in one statement under a bare
/// `WorkspaceScope::system()`. That returns **zero rows** as `outhey_app`:
/// `campaign_tenant` is `workspace_id = tp_current_workspace()` and that scope
/// leaves `app.workspace_id` empty, so the comparison is `null` for every row.
/// The planner found no active campaigns, queued no `campaign.tick`, and
/// reported success — outbound sending stops, silently. Only the shipped
/// deployment's `rolbypassrls` superuser ever made the old shape work.
///
/// The planner now enumerates `workspace` — the one table a bare system scope
/// can read — and calls this once per workspace under
/// `WorkspaceScope::system_for`. The pair is still returned with its workspace
/// so the caller's enqueue keeps its tenancy without a second lookup.
pub async fn active_ids(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    limit: i64,
) -> Result<Vec<(WorkspaceId, CampaignId)>, DbError> {
    sqlx::query_as::<_, (WorkspaceId, CampaignId)>(
        "select workspace_id, id from campaign \
          where workspace_id = $1 and deleted_at is null and stop_requested_at is null \
            and (status = 'active' or (status = 'paused' and pause_mode = 'new_leads_only' \
                 and exists (select 1 from campaign_lead cl where cl.workspace_id = $1 \
                     and cl.campaign_id = campaign.id and cl.state = 'in_sequence'))) \
          order by id limit $2",
    )
    .bind(workspace.as_uuid())
    .bind(limit.clamp(1, 5_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One workspace's campaigns whose `starts_at` has arrived and which have never
/// activated.
///
/// Same shape and same reason as [`active_ids`], including the workspace
/// parameter: this has no caller today, and the day it gets one it must not be
/// wired to a bare system scope, where it would read nothing and report that as
/// "no campaign is due to start".
pub async fn due_to_start(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<(WorkspaceId, CampaignId)>, DbError> {
    sqlx::query_as::<_, (WorkspaceId, CampaignId)>(
        "select workspace_id, id from campaign \
          where workspace_id = $1 and status = 'active' and starts_at is not null \
            and activated_at is null and deleted_at is null and starts_at <= $2 \
          order by starts_at limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_policy
// ─────────────────────────────────────────────────────────────────────────────

/// The `campaign_policy` row — one per campaign, column names identical to the
/// JSON field names of design-api.md §4.10.5.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the sending policy is a flat sheet of independent operator switches; grouping them would hide which ones exist"
)]
pub struct CampaignPolicyRow {
    /// The campaign.
    pub campaign_id: CampaignId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Bumped on every write; a clearance binds to it.
    pub revision: i32,
    /// sha256 of the canonical serialisation.
    pub policy_hash: Option<Vec<u8>>,
    /// Campaign-wide sends per day.
    pub daily_limit: Option<i32>,
    /// New leads entering the sequence per day.
    pub max_new_leads_per_day: Option<i32>,
    /// Sends per sending domain per day.
    pub per_domain_daily_limit: Option<i32>,
    /// Sends to one recipient company per day.
    pub limit_per_company_per_day: Option<i32>,
    /// Serve new leads before follow-ups.
    pub prioritize_new_leads: bool,
    /// Ramp daily volume rather than starting at the ceiling.
    pub slow_ramp_enabled: bool,
    /// Day-one volume.
    pub slow_ramp_start: i32,
    /// Daily increment.
    pub slow_ramp_step: i32,
    /// Minutes between two sends of this campaign.
    pub time_gap_minutes: i32,
    /// Extra random minutes, uniform in `[0, this]`.
    pub random_extra_minutes_max: i32,
    /// Floor on the gap between two sends from one mailbox.
    pub mailbox_min_gap_seconds: i32,
    /// Ceiling on the same gap.
    pub mailbox_max_gap_seconds: i32,
    /// Stop the sequence for a lead that replies.
    pub stop_on_reply: bool,
    /// Treat an auto-reply as a reply.
    pub stop_on_auto_reply: bool,
    /// Stop on a click.
    pub stop_on_click: bool,
    /// Stop on an open.
    pub stop_on_open: bool,
    /// Stop every lead at the replying lead's company.
    pub stop_company_on_reply: bool,
    /// Stop when the goal label is applied.
    pub stop_on_goal_reached: bool,
    /// How long an out-of-office defers a lead.
    pub ooo_defer_days: i32,
    /// Open tracking. Off by default; the reason travels with the setting.
    pub open_tracking: bool,
    /// Link tracking.
    pub link_tracking: bool,
    /// The CNAME'd host tracking runs on.
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// `off` | `text_only` | `text_only_first`.
    pub delivery_optimization: String,
    /// Thread follow-ups under the first message.
    pub same_thread_followups: bool,
    /// Match the sending ESP to the recipient's ESP. On by default.
    pub provider_matching: bool,
    /// How long a send waits for a matching mailbox before giving up the match.
    pub provider_matching_wait_minutes: i32,
    /// Send to addresses verification could not confirm.
    pub allow_risky_emails: bool,
    /// Hold sends to a domain that just bounced.
    pub bounce_shield: bool,
    /// Keep a lead on the mailbox that first contacted them.
    pub sticky_mailbox: bool,
    /// `List-Unsubscribe` and `List-Unsubscribe-Post`.
    pub insert_unsubscribe_header: bool,
    /// A visible unsubscribe link in the body.
    pub insert_unsubscribe_link: bool,
    /// The physical-address block.
    pub sender_identification_block: bool,
    /// Static CC.
    pub cc: Vec<String>,
    /// Static BCC.
    pub bcc: Vec<String>,
    /// Reply-To override.
    pub reply_to_override: Option<String>,
    /// Send in each lead's own timezone.
    pub per_lead_timezone: bool,
    /// `lead` | `campaign` | `mailbox`.
    pub timezone_mode: String,
    /// The zone used when a lead has none.
    pub fallback_tz: String,
    /// Let the system promote a winning variant.
    pub auto_optimize_variants: bool,
    /// The metric it optimises.
    pub auto_optimize_metric: String,
    /// Minimum sends per variant before a verdict.
    pub auto_optimize_min_sends_per_variant: i32,
    /// Minimum outcome events before a verdict.
    pub auto_optimize_min_events: i32,
    /// Minimum posterior probability of being best.
    pub auto_optimize_min_p_best: f64,
    /// Minimum runtime in days.
    pub auto_optimize_min_days: i32,
    /// Traffic kept on the losers after a promotion.
    pub auto_optimize_holdout_rate: f64,
    /// `consistent_letter` | `independent_per_step`.
    pub variant_assignment_mode: String,
    /// Rebalance the daily split so a day's variants stay comparable.
    pub variant_daily_balancing: bool,
    /// The per-campaign salt that makes the draw reproducible and unguessable.
    pub variant_assignment_salt: String,
    /// Participate in the protection registry.
    pub protection_enabled: bool,
    /// The acknowledged high-volume mode.
    pub hyper_mode: bool,
    /// Last writer.
    pub updated_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

macro_rules! policy_columns {
    () => {
        "campaign_id, workspace_id, revision, policy_hash, daily_limit, max_new_leads_per_day, \
         per_domain_daily_limit, limit_per_company_per_day, prioritize_new_leads, \
         slow_ramp_enabled, slow_ramp_start, slow_ramp_step, time_gap_minutes, \
         random_extra_minutes_max, mailbox_min_gap_seconds, mailbox_max_gap_seconds, \
         stop_on_reply, stop_on_auto_reply, stop_on_click, stop_on_open, \
         stop_company_on_reply, stop_on_goal_reached, ooo_defer_days, open_tracking, \
         link_tracking, tracking_domain_id, delivery_optimization, same_thread_followups, \
         provider_matching, provider_matching_wait_minutes, allow_risky_emails, bounce_shield, \
         sticky_mailbox, insert_unsubscribe_header, insert_unsubscribe_link, \
         sender_identification_block, cc, bcc, reply_to_override, per_lead_timezone, \
         timezone_mode, fallback_tz, auto_optimize_variants, auto_optimize_metric, \
         auto_optimize_min_sends_per_variant, auto_optimize_min_events, \
         auto_optimize_min_p_best, auto_optimize_min_days, auto_optimize_holdout_rate, \
         variant_assignment_mode, variant_daily_balancing, variant_assignment_salt, \
         protection_enabled, hyper_mode, updated_by_user_id, created_at, updated_at"
    };
}

/// The mutable half of a policy: everything except the identity columns,
/// `revision`, `hyper_mode` and the stamps the database maintains.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors CampaignPolicyRow one-for-one; see the note there"
)]
pub struct PolicyValues {
    /// See [`CampaignPolicyRow::daily_limit`].
    pub daily_limit: Option<i32>,
    /// See [`CampaignPolicyRow::max_new_leads_per_day`].
    pub max_new_leads_per_day: Option<i32>,
    /// See [`CampaignPolicyRow::per_domain_daily_limit`].
    pub per_domain_daily_limit: Option<i32>,
    /// See [`CampaignPolicyRow::limit_per_company_per_day`].
    pub limit_per_company_per_day: Option<i32>,
    /// See [`CampaignPolicyRow::prioritize_new_leads`].
    pub prioritize_new_leads: bool,
    /// See [`CampaignPolicyRow::slow_ramp_enabled`].
    pub slow_ramp_enabled: bool,
    /// See [`CampaignPolicyRow::slow_ramp_start`].
    pub slow_ramp_start: i32,
    /// See [`CampaignPolicyRow::slow_ramp_step`].
    pub slow_ramp_step: i32,
    /// See [`CampaignPolicyRow::time_gap_minutes`].
    pub time_gap_minutes: i32,
    /// See [`CampaignPolicyRow::random_extra_minutes_max`].
    pub random_extra_minutes_max: i32,
    /// See [`CampaignPolicyRow::mailbox_min_gap_seconds`].
    pub mailbox_min_gap_seconds: i32,
    /// See [`CampaignPolicyRow::mailbox_max_gap_seconds`].
    pub mailbox_max_gap_seconds: i32,
    /// See [`CampaignPolicyRow::stop_on_reply`].
    pub stop_on_reply: bool,
    /// See [`CampaignPolicyRow::stop_on_auto_reply`].
    pub stop_on_auto_reply: bool,
    /// See [`CampaignPolicyRow::stop_on_click`].
    pub stop_on_click: bool,
    /// See [`CampaignPolicyRow::stop_on_open`].
    pub stop_on_open: bool,
    /// See [`CampaignPolicyRow::stop_company_on_reply`].
    pub stop_company_on_reply: bool,
    /// See [`CampaignPolicyRow::stop_on_goal_reached`].
    pub stop_on_goal_reached: bool,
    /// See [`CampaignPolicyRow::ooo_defer_days`].
    pub ooo_defer_days: i32,
    /// See [`CampaignPolicyRow::open_tracking`].
    pub open_tracking: bool,
    /// See [`CampaignPolicyRow::link_tracking`].
    pub link_tracking: bool,
    /// See [`CampaignPolicyRow::tracking_domain_id`].
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// See [`CampaignPolicyRow::delivery_optimization`].
    pub delivery_optimization: String,
    /// See [`CampaignPolicyRow::same_thread_followups`].
    pub same_thread_followups: bool,
    /// See [`CampaignPolicyRow::provider_matching`].
    pub provider_matching: bool,
    /// See [`CampaignPolicyRow::provider_matching_wait_minutes`].
    pub provider_matching_wait_minutes: i32,
    /// See [`CampaignPolicyRow::allow_risky_emails`].
    pub allow_risky_emails: bool,
    /// See [`CampaignPolicyRow::bounce_shield`].
    pub bounce_shield: bool,
    /// See [`CampaignPolicyRow::sticky_mailbox`].
    pub sticky_mailbox: bool,
    /// See [`CampaignPolicyRow::insert_unsubscribe_header`].
    pub insert_unsubscribe_header: bool,
    /// See [`CampaignPolicyRow::insert_unsubscribe_link`].
    pub insert_unsubscribe_link: bool,
    /// See [`CampaignPolicyRow::sender_identification_block`].
    pub sender_identification_block: bool,
    /// See [`CampaignPolicyRow::cc`].
    pub cc: Vec<String>,
    /// See [`CampaignPolicyRow::bcc`].
    pub bcc: Vec<String>,
    /// See [`CampaignPolicyRow::reply_to_override`].
    pub reply_to_override: Option<String>,
    /// See [`CampaignPolicyRow::per_lead_timezone`].
    pub per_lead_timezone: bool,
    /// See [`CampaignPolicyRow::timezone_mode`].
    pub timezone_mode: String,
    /// See [`CampaignPolicyRow::fallback_tz`].
    pub fallback_tz: String,
    /// See [`CampaignPolicyRow::auto_optimize_variants`].
    pub auto_optimize_variants: bool,
    /// See [`CampaignPolicyRow::auto_optimize_metric`].
    pub auto_optimize_metric: String,
    /// See [`CampaignPolicyRow::auto_optimize_min_sends_per_variant`].
    pub auto_optimize_min_sends_per_variant: i32,
    /// See [`CampaignPolicyRow::auto_optimize_min_events`].
    pub auto_optimize_min_events: i32,
    /// See [`CampaignPolicyRow::auto_optimize_min_p_best`].
    pub auto_optimize_min_p_best: f64,
    /// See [`CampaignPolicyRow::auto_optimize_min_days`].
    pub auto_optimize_min_days: i32,
    /// See [`CampaignPolicyRow::auto_optimize_holdout_rate`].
    pub auto_optimize_holdout_rate: f64,
    /// See [`CampaignPolicyRow::variant_assignment_mode`].
    pub variant_assignment_mode: String,
    /// See [`CampaignPolicyRow::variant_daily_balancing`].
    pub variant_daily_balancing: bool,
    /// See [`CampaignPolicyRow::variant_assignment_salt`].
    pub variant_assignment_salt: String,
    /// See [`CampaignPolicyRow::protection_enabled`].
    pub protection_enabled: bool,
}

impl From<&CampaignPolicyRow> for PolicyValues {
    fn from(row: &CampaignPolicyRow) -> Self {
        Self {
            daily_limit: row.daily_limit,
            max_new_leads_per_day: row.max_new_leads_per_day,
            per_domain_daily_limit: row.per_domain_daily_limit,
            limit_per_company_per_day: row.limit_per_company_per_day,
            prioritize_new_leads: row.prioritize_new_leads,
            slow_ramp_enabled: row.slow_ramp_enabled,
            slow_ramp_start: row.slow_ramp_start,
            slow_ramp_step: row.slow_ramp_step,
            time_gap_minutes: row.time_gap_minutes,
            random_extra_minutes_max: row.random_extra_minutes_max,
            mailbox_min_gap_seconds: row.mailbox_min_gap_seconds,
            mailbox_max_gap_seconds: row.mailbox_max_gap_seconds,
            stop_on_reply: row.stop_on_reply,
            stop_on_auto_reply: row.stop_on_auto_reply,
            stop_on_click: row.stop_on_click,
            stop_on_open: row.stop_on_open,
            stop_company_on_reply: row.stop_company_on_reply,
            stop_on_goal_reached: row.stop_on_goal_reached,
            ooo_defer_days: row.ooo_defer_days,
            open_tracking: row.open_tracking,
            link_tracking: row.link_tracking,
            tracking_domain_id: row.tracking_domain_id,
            delivery_optimization: row.delivery_optimization.clone(),
            same_thread_followups: row.same_thread_followups,
            provider_matching: row.provider_matching,
            provider_matching_wait_minutes: row.provider_matching_wait_minutes,
            allow_risky_emails: row.allow_risky_emails,
            bounce_shield: row.bounce_shield,
            sticky_mailbox: row.sticky_mailbox,
            insert_unsubscribe_header: row.insert_unsubscribe_header,
            insert_unsubscribe_link: row.insert_unsubscribe_link,
            sender_identification_block: row.sender_identification_block,
            cc: row.cc.clone(),
            bcc: row.bcc.clone(),
            reply_to_override: row.reply_to_override.clone(),
            per_lead_timezone: row.per_lead_timezone,
            timezone_mode: row.timezone_mode.clone(),
            fallback_tz: row.fallback_tz.clone(),
            auto_optimize_variants: row.auto_optimize_variants,
            auto_optimize_metric: row.auto_optimize_metric.clone(),
            auto_optimize_min_sends_per_variant: row.auto_optimize_min_sends_per_variant,
            auto_optimize_min_events: row.auto_optimize_min_events,
            auto_optimize_min_p_best: row.auto_optimize_min_p_best,
            auto_optimize_min_days: row.auto_optimize_min_days,
            auto_optimize_holdout_rate: row.auto_optimize_holdout_rate,
            variant_assignment_mode: row.variant_assignment_mode.clone(),
            variant_daily_balancing: row.variant_daily_balancing,
            variant_assignment_salt: row.variant_assignment_salt.clone(),
            protection_enabled: row.protection_enabled,
        }
    }
}

/// The policy upsert.
///
/// `revision` advances on every write, and that is what invalidates a clearance
/// bound to the previous one. `variant_assignment_salt` appears in the insert
/// list and deliberately **not** in the update list.
const POLICY_UPSERT_SQL: &str = r"
insert into campaign_policy (
    campaign_id, workspace_id, policy_hash, daily_limit, max_new_leads_per_day,
    per_domain_daily_limit, limit_per_company_per_day, prioritize_new_leads,
    slow_ramp_enabled, slow_ramp_start, slow_ramp_step, time_gap_minutes,
    random_extra_minutes_max, mailbox_min_gap_seconds, mailbox_max_gap_seconds,
    stop_on_reply, stop_on_auto_reply, stop_on_click, stop_on_open,
    stop_company_on_reply, stop_on_goal_reached, ooo_defer_days, open_tracking,
    link_tracking, tracking_domain_id, delivery_optimization, same_thread_followups,
    provider_matching, provider_matching_wait_minutes, allow_risky_emails, bounce_shield,
    sticky_mailbox, insert_unsubscribe_header, insert_unsubscribe_link,
    sender_identification_block, cc, bcc, reply_to_override, per_lead_timezone,
    timezone_mode, fallback_tz, auto_optimize_variants, auto_optimize_metric,
    auto_optimize_min_sends_per_variant, auto_optimize_min_events,
    auto_optimize_min_p_best, auto_optimize_min_days, auto_optimize_holdout_rate,
    variant_assignment_mode, variant_daily_balancing, variant_assignment_salt,
    protection_enabled, updated_by_user_id)
values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
        $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,
        $39,$40,$41,$42,$43,$44,$45,$46,$47,$48,$49,$50,$51,$52,$53)
on conflict (campaign_id) do update set
    revision = campaign_policy.revision + 1,
    policy_hash = excluded.policy_hash,
    daily_limit = excluded.daily_limit,
    max_new_leads_per_day = excluded.max_new_leads_per_day,
    per_domain_daily_limit = excluded.per_domain_daily_limit,
    limit_per_company_per_day = excluded.limit_per_company_per_day,
    prioritize_new_leads = excluded.prioritize_new_leads,
    slow_ramp_enabled = excluded.slow_ramp_enabled,
    slow_ramp_start = excluded.slow_ramp_start,
    slow_ramp_step = excluded.slow_ramp_step,
    time_gap_minutes = excluded.time_gap_minutes,
    random_extra_minutes_max = excluded.random_extra_minutes_max,
    mailbox_min_gap_seconds = excluded.mailbox_min_gap_seconds,
    mailbox_max_gap_seconds = excluded.mailbox_max_gap_seconds,
    stop_on_reply = excluded.stop_on_reply,
    stop_on_auto_reply = excluded.stop_on_auto_reply,
    stop_on_click = excluded.stop_on_click,
    stop_on_open = excluded.stop_on_open,
    stop_company_on_reply = excluded.stop_company_on_reply,
    stop_on_goal_reached = excluded.stop_on_goal_reached,
    ooo_defer_days = excluded.ooo_defer_days,
    open_tracking = excluded.open_tracking,
    link_tracking = excluded.link_tracking,
    tracking_domain_id = excluded.tracking_domain_id,
    delivery_optimization = excluded.delivery_optimization,
    same_thread_followups = excluded.same_thread_followups,
    provider_matching = excluded.provider_matching,
    provider_matching_wait_minutes = excluded.provider_matching_wait_minutes,
    allow_risky_emails = excluded.allow_risky_emails,
    bounce_shield = excluded.bounce_shield,
    sticky_mailbox = excluded.sticky_mailbox,
    insert_unsubscribe_header = excluded.insert_unsubscribe_header,
    insert_unsubscribe_link = excluded.insert_unsubscribe_link,
    sender_identification_block = excluded.sender_identification_block,
    cc = excluded.cc,
    bcc = excluded.bcc,
    reply_to_override = excluded.reply_to_override,
    per_lead_timezone = excluded.per_lead_timezone,
    timezone_mode = excluded.timezone_mode,
    fallback_tz = excluded.fallback_tz,
    auto_optimize_variants = excluded.auto_optimize_variants,
    auto_optimize_metric = excluded.auto_optimize_metric,
    auto_optimize_min_sends_per_variant = excluded.auto_optimize_min_sends_per_variant,
    auto_optimize_min_events = excluded.auto_optimize_min_events,
    auto_optimize_min_p_best = excluded.auto_optimize_min_p_best,
    auto_optimize_min_days = excluded.auto_optimize_min_days,
    auto_optimize_holdout_rate = excluded.auto_optimize_holdout_rate,
    variant_assignment_mode = excluded.variant_assignment_mode,
    variant_daily_balancing = excluded.variant_daily_balancing,
    protection_enabled = excluded.protection_enabled,
    updated_by_user_id = excluded.updated_by_user_id
returning ";

/// Insert or replace a campaign's sending policy.
///
/// `variant_assignment_salt` is written on insert and never overwritten:
/// changing it would silently re-draw every lead's variant and make the whole
/// experiment un-auditable.
pub async fn upsert_policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    values: &PolicyValues,
    policy_hash: Option<&[u8]>,
    updated_by: Option<UserId>,
) -> Result<CampaignPolicyRow, DbError> {
    let sql = format!("{POLICY_UPSERT_SQL}{}", policy_columns!());
    sqlx::query_as::<_, CampaignPolicyRow>(sqlx::AssertSqlSafe(sql))
        .bind(campaign.as_uuid())
        .bind(workspace.as_uuid())
        .bind(policy_hash)
        .bind(values.daily_limit)
        .bind(values.max_new_leads_per_day)
        .bind(values.per_domain_daily_limit)
        .bind(values.limit_per_company_per_day)
        .bind(values.prioritize_new_leads)
        .bind(values.slow_ramp_enabled)
        .bind(values.slow_ramp_start)
        .bind(values.slow_ramp_step)
        .bind(values.time_gap_minutes)
        .bind(values.random_extra_minutes_max)
        .bind(values.mailbox_min_gap_seconds)
        .bind(values.mailbox_max_gap_seconds)
        .bind(values.stop_on_reply)
        .bind(values.stop_on_auto_reply)
        .bind(values.stop_on_click)
        .bind(values.stop_on_open)
        .bind(values.stop_company_on_reply)
        .bind(values.stop_on_goal_reached)
        .bind(values.ooo_defer_days)
        .bind(values.open_tracking)
        .bind(values.link_tracking)
        .bind(values.tracking_domain_id.map(|id| id.as_uuid()))
        .bind(&values.delivery_optimization)
        .bind(values.same_thread_followups)
        .bind(values.provider_matching)
        .bind(values.provider_matching_wait_minutes)
        .bind(values.allow_risky_emails)
        .bind(values.bounce_shield)
        .bind(values.sticky_mailbox)
        .bind(values.insert_unsubscribe_header)
        .bind(values.insert_unsubscribe_link)
        .bind(values.sender_identification_block)
        .bind(&values.cc)
        .bind(&values.bcc)
        .bind(values.reply_to_override.as_deref())
        .bind(values.per_lead_timezone)
        .bind(&values.timezone_mode)
        .bind(&values.fallback_tz)
        .bind(values.auto_optimize_variants)
        .bind(&values.auto_optimize_metric)
        .bind(values.auto_optimize_min_sends_per_variant)
        .bind(values.auto_optimize_min_events)
        .bind(values.auto_optimize_min_p_best)
        .bind(values.auto_optimize_min_days)
        .bind(values.auto_optimize_holdout_rate)
        .bind(&values.variant_assignment_mode)
        .bind(values.variant_daily_balancing)
        .bind(&values.variant_assignment_salt)
        .bind(values.protection_enabled)
        .bind(updated_by.map(|id| id.as_uuid()))
        .fetch_one(conn)
        .await
        .map_err(DbError::from)
}

/// Read a campaign's policy.
pub async fn find_policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Option<CampaignPolicyRow>, DbError> {
    sqlx::query_as::<_, CampaignPolicyRow>(concat!(
        "select ",
        policy_columns!(),
        " from campaign_policy where workspace_id = $1 and campaign_id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// [`find_policy`], where absence is an error.
pub async fn require_policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<CampaignPolicyRow, DbError> {
    find_policy(conn, workspace, campaign)
        .await?
        .ok_or(DbError::NotFound {
            entity: "campaign_policy",
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_mailbox
// ─────────────────────────────────────────────────────────────────────────────

/// A mailbox attached to a campaign, with its cached eligibility.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CampaignMailboxRow {
    /// The campaign.
    pub campaign_id: CampaignId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `explicit` | `tag` | `all_healthy`.
    pub added_by: String,
    /// Operator switch.
    pub enabled: bool,
    /// Relative share of the rotation.
    pub weight: i16,
    /// Cached; the clearance run is authoritative.
    pub eligible: bool,
    /// Why not, from the closed catalogue in `0100_campaign_core.sql`.
    pub ineligible_reason: Option<String>,
    /// When it was last eligible.
    pub last_eligible_at: Option<DateTime<Utc>>,
    /// When it was removed.
    pub excluded_at: Option<DateTime<Utc>>,
}

/// Attach a mailbox, or update how it is attached.
pub async fn attach_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    mailbox: MailboxId,
    added_by: &str,
    weight: i16,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into campaign_mailbox (campaign_id, mailbox_id, workspace_id, added_by, weight) \
         values ($1,$2,$3,$4,$5) \
         on conflict (campaign_id, mailbox_id) do update \
            set added_by = excluded.added_by, weight = excluded.weight, \
                enabled = true, excluded_at = null",
    )
    .bind(campaign.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(workspace.as_uuid())
    .bind(added_by)
    .bind(weight.clamp(0, 1_000))
    .execute(conn)
    .await?;
    Ok(())
}

/// Remove a mailbox from the rotation, naming why.
///
/// The row is kept: the picker greys it out with the reason rather than hiding
/// it, and `campaign_mailbox_excluded_needs_reason` makes a silent removal
/// impossible.
pub async fn exclude_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    mailbox: MailboxId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_mailbox \
            set enabled = false, eligible = false, ineligible_reason = $4, excluded_at = $5 \
          where workspace_id = $1 and campaign_id = $2 and mailbox_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(reason)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Write the cached eligibility a clearance run computed.
#[allow(
    clippy::too_many_arguments,
    reason = "identity (workspace, campaign, mailbox) plus the verdict and its reason; all five are required together"
)]
pub async fn set_mailbox_eligibility(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    mailbox: MailboxId,
    eligible: bool,
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_mailbox \
            set eligible = $4, ineligible_reason = $5, \
                last_eligible_at = case when $4 then $6 else last_eligible_at end \
          where workspace_id = $1 and campaign_id = $2 and mailbox_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(eligible)
    .bind(reason)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every mailbox attached to a campaign, excluded ones included.
pub async fn list_mailboxes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<CampaignMailboxRow>, DbError> {
    sqlx::query_as::<_, CampaignMailboxRow>(
        "select campaign_id, mailbox_id, workspace_id, added_by, enabled, weight, eligible, \
                ineligible_reason, last_eligible_at, excluded_at \
           from campaign_mailbox where workspace_id = $1 and campaign_id = $2 \
          order by mailbox_id",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_esp_routing_rule
// ─────────────────────────────────────────────────────────────────────────────

/// One ordered ESP routing rule.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EspRoutingRuleRow {
    /// Evaluation order, ascending. First match wins.
    pub position: i16,
    /// Sending ESP, or `any`.
    pub from_esp: String,
    /// Recipient ESP, or `any`.
    pub to_esp: String,
    /// `allow` | `deny`.
    pub action: String,
}

/// The rules for one campaign, in evaluation order.
pub async fn list_esp_rules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<EspRoutingRuleRow>, DbError> {
    sqlx::query_as::<_, EspRoutingRuleRow>(
        "select position, from_esp, to_esp, action from campaign_esp_routing_rule \
          where workspace_id = $1 and campaign_id = $2 order by position",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Replace the whole rule list. Call inside a transaction.
pub async fn replace_esp_rules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    rules: &[EspRoutingRuleRow],
) -> Result<(), DbError> {
    sqlx::query(
        "delete from campaign_esp_routing_rule where workspace_id = $1 and campaign_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .execute(&mut *conn)
    .await?;
    for rule in rules {
        sqlx::query(
            "insert into campaign_esp_routing_rule \
                 (id, workspace_id, campaign_id, position, from_esp, to_esp, action) \
             values ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(rule.position)
        .bind(&rule.from_esp)
        .bind(&rule.to_esp)
        .bind(&rule.action)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_event
// ─────────────────────────────────────────────────────────────────────────────

/// One entry of the campaign timeline.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CampaignEventRow {
    /// Primary key.
    pub id: CampaignEventId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// From the closed catalogue in `0100_campaign_core.sql`.
    pub kind: String,
    /// `user` | `api_key` | `system`.
    pub actor_kind: String,
    /// The user, when a human did it.
    pub actor_user_id: Option<UserId>,
    /// Whether the operator ticked the in-row risk acknowledgement.
    pub risk_acknowledged: bool,
    /// One line.
    pub summary: Option<String>,
    /// The audit payload.
    pub detail: serde_json::Value,
    /// When.
    pub created_at: DateTime<Utc>,
}

/// Append to the campaign timeline. The table has no `UPDATE` grant.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per column of an append-only audit row"
)]
pub async fn record_event(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    kind: &str,
    actor_kind: &str,
    actor_user_id: Option<UserId>,
    summary: Option<&str>,
    detail: &serde_json::Value,
) -> Result<CampaignEventId, DbError> {
    let id = CampaignEventId::new();
    sqlx::query(
        "insert into campaign_event \
             (id, workspace_id, campaign_id, kind, actor_kind, actor_user_id, summary, detail) \
         values ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(kind)
    .bind(actor_kind)
    .bind(actor_user_id.map(|id| id.as_uuid()))
    .bind(summary)
    .bind(detail)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The timeline, newest first.
pub async fn list_events(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    limit: i64,
) -> Result<Vec<CampaignEventRow>, DbError> {
    sqlx::query_as::<_, CampaignEventRow>(
        "select id, campaign_id, kind, actor_kind, actor_user_id, risk_acknowledged, \
                summary, detail, created_at \
           from campaign_event where workspace_id = $1 and campaign_id = $2 \
          order by created_at desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(limit.clamp(1, 200))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_schedule, holidays
// ─────────────────────────────────────────────────────────────────────────────

/// One sending window: weekdays, a local time range, and the zone it is in.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CampaignScheduleRow {
    /// Primary key.
    pub id: CampaignScheduleId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// Operator label.
    pub name: Option<String>,
    /// ISO-8601 weekdays, Monday = 1.
    pub days: Vec<i16>,
    /// Local start.
    pub from_time: NaiveTime,
    /// Local end. Strictly after `from_time`; a window over midnight is two
    /// windows.
    pub to_time: NaiveTime,
    /// IANA zone.
    pub schedule_tz: String,
    /// Lower wins when two windows overlap.
    pub priority: i32,
    /// Currently only `shift_forward_once`.
    pub dst_policy: String,
    /// Operator switch.
    pub enabled: bool,
}

/// Every window for a campaign, in priority order.
pub async fn list_schedules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<CampaignScheduleRow>, DbError> {
    sqlx::query_as::<_, CampaignScheduleRow>(
        "select id, campaign_id, name, days, from_time, to_time, schedule_tz, priority, \
                dst_policy, enabled \
           from campaign_schedule where workspace_id = $1 and campaign_id = $2 \
          order by priority, id",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Replace a campaign's whole window set. Call inside a transaction.
///
/// Whole-set replacement rather than per-window edits: a schedule is read as a
/// unit by the planner, and a half-applied edit is a campaign sending at times
/// nobody chose.
pub async fn replace_schedules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    windows: &[CampaignScheduleRow],
) -> Result<(), DbError> {
    sqlx::query("delete from campaign_schedule where workspace_id = $1 and campaign_id = $2")
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .execute(&mut *conn)
        .await?;
    for window in windows {
        sqlx::query(
            "insert into campaign_schedule \
                 (id, workspace_id, campaign_id, name, days, from_time, to_time, schedule_tz, \
                  priority, dst_policy, enabled) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(window.id.as_uuid())
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(window.name.as_deref())
        .bind(&window.days)
        .bind(window.from_time)
        .bind(window.to_time)
        .bind(&window.schedule_tz)
        .bind(window.priority)
        .bind(&window.dst_policy)
        .bind(window.enabled)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Every excluded date for a campaign inside a range, from every calendar it is
/// attached to.
///
/// `recurring_annually` rows are expanded here rather than stored per year, so
/// a calendar entered once keeps working.
pub async fn holiday_dates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<NaiveDate>, DbError> {
    sqlx::query_scalar::<_, NaiveDate>(
        "select distinct g::date \
           from campaign_holiday_calendar ch \
           join holiday_calendar c on c.id = ch.holiday_calendar_id and c.enabled \
           join holiday_date d on d.holiday_calendar_id = c.id \
          cross join generate_series($3::date, $4::date, interval '1 day') g \
          where ch.workspace_id = $1 and ch.campaign_id = $2 \
            and (( not d.recurring_annually and g::date = d.holiday_on) \
                 or (d.recurring_annually \
                     and extract(month from g) = extract(month from d.holiday_on) \
                     and extract(day   from g) = extract(day   from d.holiday_on))) \
          order by 1",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(from)
    .bind(to)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Attach a holiday calendar to a campaign.
pub async fn attach_holiday_calendar(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    calendar: HolidayCalendarId,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into campaign_holiday_calendar (campaign_id, holiday_calendar_id, workspace_id) \
         values ($1,$2,$3) on conflict do nothing",
    )
    .bind(campaign.as_uuid())
    .bind(calendar.as_uuid())
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_audience_rule / campaign_refill_run  (evergreen)
// ─────────────────────────────────────────────────────────────────────────────

/// The evergreen rule attached to a campaign.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AudienceRuleRow {
    /// The campaign.
    pub campaign_id: CampaignId,
    /// `snapshot` | `rule`.
    pub mode: String,
    /// The saved filter that defines the audience, for `rule`.
    pub segment_id: Option<SegmentId>,
    /// `none` | `schedule` | `low_water_mark`.
    pub refill_trigger: String,
    /// `hourly` | `daily`, for `schedule`.
    pub refill_interval: Option<String>,
    /// Refill when fewer than this many leads remain, for `low_water_mark`.
    pub refill_low_water_mark: Option<i32>,
    /// Hard ceiling on new entrants per period.
    pub refill_cap: Option<i32>,
    /// `day` | `week`.
    pub refill_cap_period: String,
    /// `never` | `after_cooldown`.
    pub re_entry_policy: String,
    /// The cooldown, for `after_cooldown`.
    pub re_entry_cooldown_days: Option<i32>,
    /// The whole refill holds above this held fraction.
    pub held_fraction_threshold: f64,
    /// Skip leads already live in another campaign.
    pub exclude_active_in_other_campaigns: bool,
    /// Operator switch.
    pub enabled: bool,
    /// Last refill.
    pub last_refill_at: Option<DateTime<Utc>>,
    /// Next scheduled refill.
    pub next_refill_at: Option<DateTime<Utc>>,
}

/// Read a campaign's evergreen rule.
pub async fn find_audience_rule(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Option<AudienceRuleRow>, DbError> {
    sqlx::query_as::<_, AudienceRuleRow>(
        "select campaign_id, mode, segment_id, refill_trigger, refill_interval, \
                refill_low_water_mark, refill_cap, refill_cap_period, re_entry_policy, \
                re_entry_cooldown_days, held_fraction_threshold, \
                exclude_active_in_other_campaigns, enabled, last_refill_at, next_refill_at \
           from campaign_audience_rule where workspace_id = $1 and campaign_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Insert or replace the evergreen rule.
pub async fn upsert_audience_rule(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    rule: &AudienceRuleRow,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into campaign_audience_rule \
             (campaign_id, workspace_id, mode, segment_id, refill_trigger, refill_interval, \
              refill_low_water_mark, refill_cap, refill_cap_period, re_entry_policy, \
              re_entry_cooldown_days, held_fraction_threshold, \
              exclude_active_in_other_campaigns, enabled, next_refill_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
         on conflict (campaign_id) do update set \
             mode = excluded.mode, segment_id = excluded.segment_id, \
             refill_trigger = excluded.refill_trigger, refill_interval = excluded.refill_interval, \
             refill_low_water_mark = excluded.refill_low_water_mark, \
             refill_cap = excluded.refill_cap, refill_cap_period = excluded.refill_cap_period, \
             re_entry_policy = excluded.re_entry_policy, \
             re_entry_cooldown_days = excluded.re_entry_cooldown_days, \
             held_fraction_threshold = excluded.held_fraction_threshold, \
             exclude_active_in_other_campaigns = excluded.exclude_active_in_other_campaigns, \
             enabled = excluded.enabled, next_refill_at = excluded.next_refill_at",
    )
    .bind(campaign.as_uuid())
    .bind(workspace.as_uuid())
    .bind(&rule.mode)
    .bind(rule.segment_id.map(|id| id.as_uuid()))
    .bind(&rule.refill_trigger)
    .bind(rule.refill_interval.as_deref())
    .bind(rule.refill_low_water_mark)
    .bind(rule.refill_cap)
    .bind(&rule.refill_cap_period)
    .bind(&rule.re_entry_policy)
    .bind(rule.re_entry_cooldown_days)
    .bind(rule.held_fraction_threshold)
    .bind(rule.exclude_active_in_other_campaigns)
    .bind(rule.enabled)
    .bind(rule.next_refill_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// One workspace's campaigns whose evergreen refill is due.
///
/// Same shape and same reason as [`active_ids`], including the workspace
/// parameter. This has no caller today; it was found by the annotation gate in
/// `tests/rls_system_scope.rs` while task #71 was repairing its siblings, and
/// it carried the identical defect — an instance-wide read of
/// `campaign_audience_rule` joined to `campaign`, neither of which a bare
/// system scope can see, so as `outhey_app` it would have returned nothing
/// and the refill scheduler would have reported "no campaign needs topping up"
/// for ever. Fixed here rather than left for whoever wires it, because the
/// failure is silent and would not have looked like a bug.
pub async fn due_refills(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<(WorkspaceId, CampaignId)>, DbError> {
    sqlx::query_as::<_, (WorkspaceId, CampaignId)>(
        "select r.workspace_id, r.campaign_id from campaign_audience_rule r \
           join campaign c on c.id = r.campaign_id and c.workspace_id = r.workspace_id \
          where r.workspace_id = $1 and r.enabled and r.refill_trigger <> 'none' \
            and (r.next_refill_at is null or r.next_refill_at <= $2) \
            and c.status = 'active' and c.deleted_at is null \
          order by r.next_refill_at nulls first limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record that a refill happened and when the next one is due.
pub async fn mark_refilled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    at: DateTime<Utc>,
    next: Option<DateTime<Utc>>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_audience_rule set last_refill_at = $3, next_refill_at = $4 \
          where workspace_id = $1 and campaign_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(at)
    .bind(next)
    .execute(conn)
    .await?;
    Ok(())
}

/// The tallies one refill run produced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefillTally {
    /// Leads the segment matched.
    pub candidates: i64,
    /// Leads admitted into the sequence.
    pub admitted: i64,
    /// Leads held for a fixable reason.
    pub held: i64,
    /// Leads permanently excluded.
    pub excluded: i64,
}

/// Write the record of one refill run.
#[allow(
    clippy::too_many_arguments,
    reason = "identity, trigger, status, tallies and outcome; each is a distinct column of campaign_refill_run"
)]
pub async fn record_refill_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    triggered_by: &str,
    status: &str,
    tally: RefillTally,
    held_fraction: Option<f64>,
    cap_applied: Option<i32>,
    message: Option<&str>,
    finished_at: Option<DateTime<Utc>>,
) -> Result<CampaignRefillRunId, DbError> {
    let id = CampaignRefillRunId::new();
    sqlx::query(
        "insert into campaign_refill_run \
             (id, workspace_id, campaign_id, triggered_by, status, candidates_count, \
              admitted_count, held_count, excluded_count, held_fraction, cap_applied, \
              message, finished_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(triggered_by)
    .bind(status)
    .bind(tally.candidates)
    .bind(tally.admitted)
    .bind(tally.held)
    .bind(tally.excluded)
    .bind(held_fraction)
    .bind(cap_applied)
    .bind(message)
    .bind(finished_at)
    .execute(conn)
    .await?;
    Ok(id)
}

// ─────────────────────────────────────────────────────────────────────────────
// clearance_run / clearance_check
// ─────────────────────────────────────────────────────────────────────────────

/// A clearance run: the campaign-level pre-flight record.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClearanceRunRow {
    /// Primary key.
    pub id: ClearanceId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// `running` | `cleared` | `blocked` | `stale` | `degraded` | `cancelled`.
    pub status: String,
    /// What asked for it.
    pub trigger: String,
    /// The sequence version it bound.
    pub sequence_version_id: SequenceVersionId,
    /// The policy revision it bound.
    pub policy_revision: i32,
    /// sha256 over the four bound facts. The launch call must present it.
    pub clearance_hash: Vec<u8>,
    /// How many checks ran.
    pub checks_total: i32,
    /// How many passed.
    pub checks_passed: i32,
    /// How many block launch.
    pub blocking_count: i32,
    /// How many warn.
    pub warning_count: i32,
    /// How many could not be evaluated.
    pub degraded_count: i32,
    /// Informational findings.
    pub info_count: i32,
    /// Started.
    pub started_at: DateTime<Utc>,
    /// Finished.
    pub finished_at: Option<DateTime<Utc>>,
    /// When the clearance goes stale on its own.
    pub expires_at: Option<DateTime<Utc>>,
    /// When something invalidated it.
    pub invalidated_at: Option<DateTime<Utc>>,
    /// Why.
    pub invalidation_reason: Option<String>,
}

impl ClearanceRunRow {
    /// May a launch proceed on this run?
    #[must_use]
    pub fn is_cleared(&self) -> bool {
        self.status == "cleared" && self.invalidated_at.is_none() && self.blocking_count == 0
    }
}

macro_rules! clearance_columns {
    () => {
        "id, campaign_id, status, trigger, sequence_version_id, policy_revision, \
         clearance_hash, checks_total, checks_passed, blocking_count, warning_count, \
         degraded_count, info_count, started_at, finished_at, expires_at, \
         invalidated_at, invalidation_reason"
    };
}

/// The four facts a clearance binds, plus their digest.
#[derive(Debug, Clone)]
pub struct ClearanceBinding {
    /// The published sequence version.
    pub sequence_version_id: SequenceVersionId,
    /// The policy revision.
    pub policy_revision: i32,
    /// sha256 over the ordered eligible mailbox ids.
    pub mailbox_set_hash: Vec<u8>,
    /// sha256 over the sending identity (domains, DKIM selectors, tracking).
    pub identity_hash: Vec<u8>,
    /// sha256 over the four above. The launch call must present this.
    pub clearance_hash: Vec<u8>,
}

/// Open a clearance run.
pub async fn open_clearance_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    trigger: &str,
    binding: &ClearanceBinding,
    started_by: Option<UserId>,
) -> Result<ClearanceId, DbError> {
    let id = ClearanceId::new();
    sqlx::query(
        "insert into clearance_run \
             (id, workspace_id, campaign_id, trigger, sequence_version_id, policy_revision, \
              mailbox_set_hash, identity_hash, clearance_hash, started_by_user_id) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(trigger)
    .bind(binding.sequence_version_id.as_uuid())
    .bind(binding.policy_revision)
    .bind(&binding.mailbox_set_hash)
    .bind(&binding.identity_hash)
    .bind(&binding.clearance_hash)
    .bind(started_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

/// One recorded check.
#[derive(Debug, Clone)]
pub struct NewClearanceCheck {
    /// From the closed code catalogue in `0107_clearance.sql`.
    pub code: String,
    /// `sending_identity` | `content` | `audience` | `capacity`.
    pub check_group: String,
    /// `blocking` | `warning` | `info`.
    pub severity: String,
    /// `pass` | `fail` | `degraded` | `skipped`.
    pub outcome: String,
    /// What the check was about.
    pub subject_kind: Option<String>,
    /// Its id.
    pub subject_id: Option<uuid::Uuid>,
    /// Its human label.
    pub subject_label: Option<String>,
    /// What was measured.
    pub observed: Option<i64>,
    /// What was required.
    pub expected: Option<i64>,
    /// One sentence, rendered as-is.
    pub message: Option<String>,
    /// Deep-link target for the Fix button: the control, not the tab.
    pub fix_target: Option<String>,
    /// Structured evidence.
    pub evidence: serde_json::Value,
}

/// Write one check into a run.
pub async fn record_clearance_check(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: ClearanceId,
    check: &NewClearanceCheck,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into clearance_check \
             (id, workspace_id, clearance_run_id, code, check_group, severity, outcome, \
              subject_kind, subject_id, subject_label, observed, expected, message, \
              fix_target, evidence) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
         on conflict (clearance_run_id, code, \
                      coalesce(subject_id, '00000000-0000-0000-0000-000000000000'::uuid)) \
         do update set outcome = excluded.outcome, observed = excluded.observed, \
                       expected = excluded.expected, message = excluded.message, \
                       evidence = excluded.evidence, checked_at = now()",
    )
    .bind(ClearanceCheckId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .bind(&check.code)
    .bind(&check.check_group)
    .bind(&check.severity)
    .bind(&check.outcome)
    .bind(check.subject_kind.as_deref())
    .bind(check.subject_id)
    .bind(check.subject_label.as_deref())
    .bind(check.observed)
    .bind(check.expected)
    .bind(check.message.as_deref())
    .bind(check.fix_target.as_deref())
    .bind(&check.evidence)
    .execute(conn)
    .await?;
    Ok(())
}

/// The tallies that close a clearance run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClearanceTally {
    /// Checks that ran.
    pub total: i32,
    /// Checks that passed.
    pub passed: i32,
    /// Blocking failures.
    pub blocking: i32,
    /// Warnings.
    pub warning: i32,
    /// Checks that could not be evaluated.
    pub degraded: i32,
    /// Informational findings.
    pub info: i32,
}

/// Close a run, writing the tallies the launch gate reads.
pub async fn finish_clearance_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: ClearanceId,
    status: &str,
    tally: ClearanceTally,
    now: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<ClearanceRunRow, DbError> {
    sqlx::query_as::<_, ClearanceRunRow>(concat!(
        "update clearance_run set status = $3, checks_total = $4, checks_passed = $5, \
            blocking_count = $6, warning_count = $7, degraded_count = $8, info_count = $9, \
            finished_at = $10, expires_at = $11 \
          where workspace_id = $1 and id = $2 returning ",
        clearance_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .bind(status)
    .bind(tally.total)
    .bind(tally.passed)
    .bind(tally.blocking)
    .bind(tally.warning)
    .bind(tally.degraded)
    .bind(tally.info)
    .bind(now)
    .bind(expires_at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?
    .ok_or(DbError::NotFound {
        entity: "clearance_run",
    })
}

/// The most recent run for a campaign.
pub async fn latest_clearance_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Option<ClearanceRunRow>, DbError> {
    sqlx::query_as::<_, ClearanceRunRow>(concat!(
        "select ",
        clearance_columns!(),
        " from clearance_run where workspace_id = $1 and campaign_id = $2 \
          order by started_at desc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Read one run by id.
pub async fn find_clearance_run(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: ClearanceId,
) -> Result<Option<ClearanceRunRow>, DbError> {
    sqlx::query_as::<_, ClearanceRunRow>(concat!(
        "select ",
        clearance_columns!(),
        " from clearance_run where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One check of one run, as read back.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClearanceCheckRow {
    /// The check code.
    pub code: String,
    /// Which group it belongs to.
    pub check_group: String,
    /// `blocking` | `warning` | `info`.
    pub severity: String,
    /// `pass` | `fail` | `degraded` | `skipped`.
    pub outcome: String,
    /// What it was about.
    pub subject_kind: Option<String>,
    /// Its id.
    pub subject_id: Option<uuid::Uuid>,
    /// Its label.
    pub subject_label: Option<String>,
    /// What was measured.
    pub observed: Option<i64>,
    /// What was required.
    pub expected: Option<i64>,
    /// One sentence.
    pub message: Option<String>,
    /// The Fix deep link.
    pub fix_target: Option<String>,
    /// Structured evidence.
    pub evidence: serde_json::Value,
    /// When it ran.
    pub checked_at: DateTime<Utc>,
}

/// Every check of one run, blockers first.
pub async fn list_clearance_checks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: ClearanceId,
) -> Result<Vec<ClearanceCheckRow>, DbError> {
    sqlx::query_as::<_, ClearanceCheckRow>(
        "select code, check_group, severity, outcome, subject_kind, subject_id, subject_label, \
                observed, expected, message, fix_target, evidence, checked_at \
           from clearance_check where workspace_id = $1 and clearance_run_id = $2 \
          order by case severity when 'blocking' then 0 when 'warning' then 1 else 2 end, \
                   case outcome when 'fail' then 0 when 'degraded' then 1 else 2 end, \
                   check_group, code",
    )
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Invalidate every live clearance for a campaign.
///
/// Called from the same transaction as the edit that caused it, so a campaign
/// can never be launchable against a state that no longer exists.
pub async fn invalidate_clearances(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update clearance_run \
            set invalidated_at = $3, invalidation_reason = $4, \
                status = case when status = 'cleared' then 'stale' else status end \
          where workspace_id = $1 and campaign_id = $2 and invalidated_at is null \
            and status in ('cleared', 'running', 'degraded')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(now)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Acknowledge a warning on a run, so a launch may proceed past it.
#[allow(
    clippy::too_many_arguments,
    reason = "the acknowledgement is (workspace, campaign, run, code, note, actor); none is derivable from the others"
)]
pub async fn acknowledge_warning(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    run: ClearanceId,
    code: &str,
    note: Option<&str>,
    by: UserId,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into clearance_warning_ack \
             (id, workspace_id, campaign_id, clearance_run_id, code, note, \
              acknowledged_by_user_id) \
         values ($1,$2,$3,$4,$5,$6,$7) on conflict (clearance_run_id, code) do nothing",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(run.as_uuid())
    .bind(code)
    .bind(note)
    .bind(by.as_uuid())
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "update clearance_run set warning_acknowledged_count = \
             (select count(*) from clearance_warning_ack where clearance_run_id = $2) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Which warning codes were acknowledged on a run.
pub async fn acknowledged_warnings(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: ClearanceId,
) -> Result<Vec<String>, DbError> {
    sqlx::query_scalar::<_, String>(
        "select code from clearance_warning_ack where workspace_id = $1 and clearance_run_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(run.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_lead_admission
// ─────────────────────────────────────────────────────────────────────────────

/// One per-lead, per-step enqueue decision.
#[derive(Debug, Clone)]
pub struct NewAdmission {
    /// The lead.
    pub lead_id: LeadId,
    /// The step it was being admitted to.
    pub sequence_step_id: SequenceStepId,
    /// The version that step belongs to.
    pub sequence_version_id: SequenceVersionId,
    /// The clearance in force, for audit.
    pub clearance_run_id: Option<ClearanceId>,
    /// `admitted` | `held` | `excluded`.
    pub decision: String,
    /// From the closed catalogue in `0108_admission.sql`.
    pub reason: String,
    /// The variables the lead has no value for.
    pub missing_variables: Vec<String>,
    /// Structured detail.
    pub detail: serde_json::Value,
}

/// Record an admission decision.
///
/// Upsert on `(campaign, lead, step)`: re-evaluating a held lead after an
/// enrichment write updates the decision and bumps `evaluation_count` rather
/// than growing the highest-volume table in the slice by one row per sweep.
/// `resolved_at` is stamped the moment a previously held lead is admitted,
/// which is what makes "how many of yesterday's held leads did the enrichment
/// fix" answerable.
pub async fn record_admission(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    admission: &NewAdmission,
    now: DateTime<Utc>,
) -> Result<CampaignLeadAdmissionId, DbError> {
    let stored = sqlx::query_scalar::<_, uuid::Uuid>(
        "insert into campaign_lead_admission \
             (id, workspace_id, campaign_id, lead_id, sequence_step_id, sequence_version_id, \
              clearance_run_id, decision, reason, missing_variables, detail, \
              first_decided_at, decided_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12) \
         on conflict (campaign_id, lead_id, sequence_step_id) do update set \
             sequence_version_id = excluded.sequence_version_id, \
             clearance_run_id = excluded.clearance_run_id, \
             decision = excluded.decision, \
             reason = excluded.reason, \
             missing_variables = excluded.missing_variables, \
             detail = excluded.detail, \
             evaluation_count = campaign_lead_admission.evaluation_count + 1, \
             decided_at = excluded.decided_at, \
             resolved_at = case \
                 when campaign_lead_admission.decision = 'held' \
                  and excluded.decision = 'admitted' \
                 then excluded.decided_at else campaign_lead_admission.resolved_at end \
         returning id",
    )
    .bind(CampaignLeadAdmissionId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(admission.lead_id.as_uuid())
    .bind(admission.sequence_step_id.as_uuid())
    .bind(admission.sequence_version_id.as_uuid())
    .bind(admission.clearance_run_id.map(|id| id.as_uuid()))
    .bind(&admission.decision)
    .bind(&admission.reason)
    .bind(&admission.missing_variables)
    .bind(&admission.detail)
    .bind(now)
    .fetch_one(conn)
    .await?;
    Ok(CampaignLeadAdmissionId::from_uuid(stored))
}

/// `(reason, count)` for one decision bucket — the Audience screen's grouping.
pub async fn admission_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    decision: &str,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select reason, count(*) from campaign_lead_admission \
          where workspace_id = $1 and campaign_id = $2 and decision = $3 \
          group by reason order by count(*) desc",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(decision)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// `(variable_key, held_lead_count)` — "what happens to a lead missing
/// `{{company}}`", answered from the GIN index on `missing_variables`.
pub async fn held_by_missing_variable(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select v as variable_key, count(distinct a.lead_id) \
           from campaign_lead_admission a, unnest(a.missing_variables) v \
          where a.workspace_id = $1 and a.campaign_id = $2 and a.decision = 'held' \
          group by v order by count(distinct a.lead_id) desc",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The standing facts about one enrolled lead that the admission ladder reads.
///
/// One statement, one row. It exists so the send path can re-decide admission
/// against the world **as it stands at send time** rather than as it stood when
/// the tick planned the row: a lead recycled, unsubscribed or taken out of the
/// audience between planning and transmission is exactly the case the check is
/// for, and re-reading is the only way to see it.
///
/// Every column here is a fact the schema states directly. Facts the schema
/// cannot answer in one statement — "did somebody at this company reply",
/// "is this person out of office", "has the goal label been applied" — are
/// deliberately **not** in this row; see the caller in
/// `tp_app::services::sending` for which ladder rungs are therefore left
/// unevaluated on this path and where they are enforced instead.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent standing fact about a person that the admission ladder reads in its own order; grouping them into an enum or a bitset would hide which facts the statement actually answers, and the ladder's order is the specification"
)]
pub struct AdmissionFactsRow {
    /// The lead.
    pub lead_id: LeadId,
    /// Its address, as stored. Empty when the lead has none.
    pub email: String,
    /// Its company domain, for the per-company cap.
    pub company_domain: Option<String>,
    /// The lead is in the recycle bin. Recycling does **not** withdraw planned
    /// sends, so without this the outbox keeps emailing deleted people.
    pub deleted: bool,
    /// The enrolment is gone, or an operator took this lead out of the
    /// audience.
    pub removed_from_list: bool,
    /// The person asked never to be contacted again.
    pub unsubscribed: bool,
    /// The workspace suppression mirror on the lead row.
    pub suppressed: bool,
    /// The person answered in this campaign.
    pub replied: bool,
    /// The address hard-bounced in this campaign.
    pub bounced: bool,
    /// Verification's verdict is literally `risky`. Not `unverified`, which is
    /// the column default and means nobody has looked.
    pub risky_unverified: bool,
    /// The lead's own IANA zone, when it has one.
    pub timezone: Option<String>,
    /// The step the enrolment is on, for `campaign_lead_admission`'s key.
    pub sequence_step_id: Option<SequenceStepId>,
    /// The version that step belongs to.
    pub sequence_version_id: Option<SequenceVersionId>,
}

/// Read the admission facts for one enrolled lead.
///
/// `Ok(None)` only when the lead row itself is gone — a hard delete or a
/// cross-workspace id. A lead whose *enrolment* has been removed still comes
/// back, with `removed_from_list = true`, because "this person is no longer in
/// the audience" is a decision the caller has to record, not a row it can fail
/// to find.
pub async fn admission_facts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
) -> Result<Option<AdmissionFactsRow>, DbError> {
    sqlx::query_as::<_, AdmissionFactsRow>(
        // Every expression that touches `cl` is wrapped in `coalesce(…, false)`
        // and every flag is `not null`, because this is a LEFT JOIN: with no
        // enrolment row, `false or (null = 'unsubscribed')` is **null**, not
        // false, and null does not decode into `bool`. Only
        // `removed_from_list` is safe without it — `true or null` is true —
        // and it is wrapped anyway so the next column added here inherits the
        // right shape rather than the exception.
        "select l.id                                    as lead_id, \
                coalesce(l.email, '')                   as email, \
                l.company_domain                        as company_domain, \
                (l.deleted_at is not null)              as deleted, \
                coalesce(cl.lead_id is null \
                         or cl.state = 'stopped', true) as removed_from_list, \
                coalesce(cl.unsubscribed_at is not null \
                         or cl.state = 'unsubscribed', false) as unsubscribed, \
                (l.suppressed_at is not null)           as suppressed, \
                coalesce(cl.first_replied_at is not null \
                         or cl.state = 'replied', false) as replied, \
                coalesce(cl.bounced_at is not null \
                         or cl.state = 'bounced', false) as bounced, \
                (l.email_status = 'risky')              as risky_unverified, \
                l.timezone_tz                           as timezone, \
                cl.current_step_id                      as sequence_step_id, \
                cl.entered_sequence_version_id          as sequence_version_id \
           from lead l \
           left join campaign_lead cl \
                  on cl.workspace_id = l.workspace_id \
                 and cl.lead_id = l.id \
                 and cl.campaign_id = $2 \
          where l.workspace_id = $1 and l.id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// How many messages this campaign has already put on the wire today to one
/// recipient company.
///
/// The denominator of `campaign_policy.limit_per_company_per_day`. `sent` is
/// the attempt event, so an attempt the receiver refused still counts against
/// the company's day: the cap exists to stop one organisation seeing a burst
/// from us, and a refused attempt was still a burst.
///
/// `from` is the UTC instant the campaign's local day began — computed by the
/// caller in the campaign's own reset zone, for the same reason
/// [`super::scheduled_send::reserve_mailbox_day`] takes a `local_day`.
pub async fn company_sends_today(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    company_domain: &str,
    from: DateTime<Utc>,
) -> Result<i64, DbError> {
    sqlx::query_scalar::<_, i64>(
        "select count(*) from scheduled_send s \
           join lead l on l.workspace_id = s.workspace_id and l.id = s.lead_id \
          where s.workspace_id = $1 and s.campaign_id = $2 \
            and s.status = 'sent' and s.sent_at >= $4 \
            and lower(btrim(l.company_domain)) = lower(btrim($3::text))",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(company_domain)
    .bind(from)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_variable_coverage
// ─────────────────────────────────────────────────────────────────────────────

/// Coverage of one merge tag across the audience.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VariableCoverageRow {
    /// The merge tag.
    pub variable_key: String,
    /// The audience revision it was computed against.
    pub audience_revision: i64,
    /// Leads in the audience.
    pub leads_total: i64,
    /// Leads with a value.
    pub leads_covered: i64,
    /// Leads without one.
    pub leads_missing: i64,
    /// `leads_covered / leads_total`, or 1.0 for an empty audience.
    pub coverage_rate: f64,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
}

/// Write one coverage figure.
#[allow(
    clippy::too_many_arguments,
    reason = "the composite key is (campaign, version, variable) and the body is (revision, total, covered); none is derivable"
)]
pub async fn upsert_variable_coverage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    version: SequenceVersionId,
    variable_key: &str,
    audience_revision: i64,
    leads_total: i64,
    leads_covered: i64,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let total = leads_total.max(0);
    let covered = leads_covered.clamp(0, total);
    let missing = total.saturating_sub(covered);
    let rate = coverage_ratio(covered, total);
    sqlx::query(
        "insert into campaign_variable_coverage \
             (campaign_id, sequence_version_id, variable_key, workspace_id, audience_revision, \
              leads_total, leads_covered, leads_missing, coverage_rate, computed_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) \
         on conflict (campaign_id, sequence_version_id, variable_key) do update set \
             audience_revision = excluded.audience_revision, \
             leads_total = excluded.leads_total, leads_covered = excluded.leads_covered, \
             leads_missing = excluded.leads_missing, coverage_rate = excluded.coverage_rate, \
             computed_at = excluded.computed_at",
    )
    .bind(campaign.as_uuid())
    .bind(version.as_uuid())
    .bind(variable_key)
    .bind(workspace.as_uuid())
    .bind(audience_revision)
    .bind(total)
    .bind(covered)
    .bind(missing)
    .bind(rate)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Coverage for every variable of one version, worst first.
pub async fn list_variable_coverage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    version: SequenceVersionId,
) -> Result<Vec<VariableCoverageRow>, DbError> {
    sqlx::query_as::<_, VariableCoverageRow>(
        "select variable_key, audience_revision, leads_total, leads_covered, leads_missing, \
                coverage_rate, computed_at \
           from campaign_variable_coverage \
          where workspace_id = $1 and campaign_id = $2 and sequence_version_id = $3 \
          order by leads_missing desc, variable_key",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(version.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// `covered / total`, with an empty audience reported as fully covered rather
/// than as a division by zero.
///
/// Zero leads is not a coverage problem — `audience_non_empty` is the check
/// that catches it — so returning 1.0 here keeps the two findings separate
/// instead of reporting one bug as two.
fn coverage_ratio(covered: i64, total: i64) -> f64 {
    if total <= 0 {
        return 1.0;
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a coverage rate is a display figure in a double precision column; the imprecision above 2^53 leads is not something this value decides on"
    )]
    let value = covered as f64 / total as f64;
    value.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_campaign_status_round_trips_through_its_stored_form() {
        for status in [
            CampaignStatus::Draft,
            CampaignStatus::Active,
            CampaignStatus::Paused,
            CampaignStatus::Completed,
            CampaignStatus::Blocked,
        ] {
            assert_eq!(CampaignStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(CampaignStatus::parse("running"), None);
    }

    #[test]
    fn only_an_active_campaign_admits_new_sends() {
        assert!(CampaignStatus::Active.admits_new_sends());
        for status in [
            CampaignStatus::Draft,
            CampaignStatus::Paused,
            CampaignStatus::Completed,
            CampaignStatus::Blocked,
        ] {
            assert!(
                !status.admits_new_sends(),
                "{status:?} must not enqueue new work"
            );
        }
        assert!(CampaignStatus::Completed.is_terminal());
        assert!(!CampaignStatus::Paused.is_terminal());
    }

    #[test]
    fn every_activity_state_round_trips() {
        for state in [
            ActivityState::NotStarted,
            ActivityState::Ready,
            ActivityState::Scheduled,
            ActivityState::Sending,
            ActivityState::Throttled,
            ActivityState::Idle,
            ActivityState::WindingDown,
            ActivityState::Stopped,
            ActivityState::Finished,
        ] {
            assert_eq!(ActivityState::parse(state.as_str()), Some(state));
        }
        assert_eq!(ActivityState::parse("sending_slowly"), None);
    }

    #[test]
    fn coverage_of_an_empty_audience_is_not_a_division_by_zero() {
        assert!((coverage_ratio(0, 0) - 1.0).abs() < f64::EPSILON);
        assert!((coverage_ratio(5, 10) - 0.5).abs() < f64::EPSILON);
        // A miscounted "covered" above "total" must still land inside the
        // column's `check (coverage_rate between 0 and 1)`.
        assert!((coverage_ratio(20, 10) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn the_policy_upsert_never_overwrites_the_variant_salt() {
        // Re-drawing every lead's variant on a policy edit would make the
        // experiment un-auditable, so `variant_assignment_salt` must appear in
        // the insert column list and never in the `do update set` list.
        let (insert, update) = POLICY_UPSERT_SQL
            .split_once("do update set")
            .expect("the statement is an upsert");
        assert!(insert.contains("variant_assignment_salt"));
        assert!(
            !update.contains("variant_assignment_salt"),
            "the salt must survive a policy edit"
        );
    }

    #[test]
    fn a_policy_edit_advances_the_revision_a_clearance_binds_to() {
        assert!(POLICY_UPSERT_SQL.contains("revision = campaign_policy.revision + 1"));
    }

    #[test]
    fn the_policy_upsert_binds_exactly_as_many_placeholders_as_it_declares() {
        // A miscounted `$n` is a runtime failure on the single most important
        // write in this module, so it is checked here rather than discovered
        // against a live database.
        let highest = (1..=99)
            .filter(|n| {
                POLICY_UPSERT_SQL.contains(&format!("${n},"))
                    || POLICY_UPSERT_SQL.contains(&format!("${n})"))
            })
            .max()
            .expect("the statement has placeholders");
        assert_eq!(highest, 53, "the values list must end at $53");
    }

    #[test]
    fn a_cleared_run_is_only_cleared_while_neither_invalidated_nor_blocking() {
        let build =
            |status: &str, blocking: i32, invalidated: Option<DateTime<Utc>>| ClearanceRunRow {
                id: ClearanceId::new(),
                campaign_id: CampaignId::new(),
                status: status.to_owned(),
                trigger: "launch".to_owned(),
                sequence_version_id: SequenceVersionId::new(),
                policy_revision: 1,
                clearance_hash: vec![0; 32],
                checks_total: 10,
                checks_passed: 10,
                blocking_count: blocking,
                warning_count: 0,
                degraded_count: 0,
                info_count: 0,
                started_at: DateTime::UNIX_EPOCH,
                finished_at: None,
                expires_at: None,
                invalidated_at: invalidated,
                invalidation_reason: invalidated.map(|_| "policy_changed".to_owned()),
            };
        assert!(build("cleared", 0, None).is_cleared());
        assert!(!build("blocked", 1, None).is_cleared());
        assert!(!build("cleared", 1, None).is_cleared());
        assert!(!build("cleared", 0, Some(DateTime::UNIX_EPOCH)).is_cleared());
    }
}
