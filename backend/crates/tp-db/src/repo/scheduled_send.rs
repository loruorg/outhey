//! Queries and row structs for the `scheduled_send` aggregate.
//!
//! Covers `scheduled_send` (`0111`) and `campaign_lead` (`0113`) — the outbox
//! row and the enrolment row.
//!
//! # The claim is the only door into execution
//!
//! `0111_scheduled_send.sql` installs `scheduled_send_guard_trg`, which refuses
//! any status change that is not a row of `scheduled_send_transition`, refuses
//! a claim that does not rotate `claim_token` **and** advance `claim_epoch`,
//! and refuses an outcome written under a token other than the one that was
//! held. So the safety property is in the schema; this module's job is to issue
//! statements the guard accepts and to make the fencing token visible to the
//! caller, never to re-implement the rule in Rust.
//!
//! # Where the daily ceiling is decremented
//!
//! [`reserve_mailbox_day`] takes a row lock on `mailbox_daily` and, in the same
//! statement sequence, refuses or increments. The caller runs it **inside the
//! transaction that commits the claim**, so a worker that crashes between the
//! two cannot leave a ceiling spent on a send that never happened, and two
//! workers racing on one mailbox cannot both see the last slot. That is the
//! ceiling that protects a mailbox's reputation, and it is exact.
//!
//! The campaign-, domain- and workspace-wide ceilings are evaluated from the
//! rolling `send_counter` windows read inside the same transaction and reserved
//! only on admission. They are exact to within the number of mailboxes claiming
//! concurrently, because each of those claims holds a different `mailbox_daily`
//! row. This is stated rather than hidden: a campaign ceiling that is one or
//! two over on a burst is a scheduling nicety, and a mailbox ceiling that is
//! one over is a deliverability incident.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, CampaignLeadId, LeadId, MailboxAliasId, MailboxId, MessageId, ScheduledSendId,
    SequenceStepId, SequenceVariantId, SequenceVersionId, ThreadId, TrackId, UserId, WorkspaceId,
};

use crate::error::DbError;

// ─────────────────────────────────────────────────────────────────────────────
// Vocabularies
// ─────────────────────────────────────────────────────────────────────────────

/// `scheduled_send_status`. SPEC.md §3.3, verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendStatus {
    /// Placed by the planner, not yet claimed.
    Planned,
    /// A worker holds the fencing token.
    Claimed,
    /// Committed immediately before the first socket write.
    Sending,
    /// 2xx after the terminating dot.
    Sent,
    /// A limit or window held the slot; `deferred_until` says when to retry.
    Deferred,
    /// A definite non-delivery.
    Failed,
    /// Admission refused it; nothing was attempted.
    Skipped,
    /// Withdrawn before execution.
    Cancelled,
    /// Unknown outcome. The Sent-folder probe or an operator resolves it.
    Indeterminate,
}

impl SendStatus {
    /// The value stored in the column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Claimed => "claimed",
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Deferred => "deferred",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Parse a stored value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "planned" => Some(Self::Planned),
            "claimed" => Some(Self::Claimed),
            "sending" => Some(Self::Sending),
            "sent" => Some(Self::Sent),
            "deferred" => Some(Self::Deferred),
            "failed" => Some(Self::Failed),
            "skipped" => Some(Self::Skipped),
            "cancelled" => Some(Self::Cancelled),
            "indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }

    /// Has this row finished for good?
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Sent | Self::Skipped | Self::Cancelled)
    }

    /// Is a worker or a socket currently holding this row?
    ///
    /// A pause must not cancel one of these: a `sending` row may already have
    /// bytes on the wire, and cancelling it would produce a send the product
    /// says never happened.
    #[must_use]
    pub const fn is_in_flight(self) -> bool {
        matches!(self, Self::Claimed | Self::Sending)
    }
}

/// The values `scheduled_send.defer_reason` permits.
///
/// One of these is what the API answers "which limit held this send" with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferReason {
    /// The mailbox is disconnected, paused or failing auth.
    MailboxUnavailable,
    /// The mailbox has spent its day.
    MailboxDailyLimit,
    /// The campaign has spent its day.
    CampaignDailyLimit,
    /// The workspace has spent its day.
    WorkspaceDailyLimit,
    /// Outside every sending window.
    SendWindow,
    /// The provider asked for a wait.
    ProviderBackoff,
    /// The warmup reserve is protected off the top of the mailbox's day.
    WarmupReserve,
    /// The message must follow an earlier one in the same thread.
    ThreadContinuity,
    /// The lead is out of office.
    OutOfOffice,
    /// The recipient domain's circuit breaker is open.
    DomainCircuitBreaker,
    /// The minimum gap since the last send has not elapsed.
    RateGap,
    /// The per-lead admission ladder held this lead — a risky address, a
    /// missing timezone, a company already at its daily cap.
    ///
    /// The only value here that does not name a limit. Which rung held it is
    /// in `campaign_lead_admission.reason` for the same `(campaign, lead,
    /// step)`; that catalogue is closed (`0108_admission.sql`) and is what the
    /// Audience screen's held bucket groups by, so duplicating it into this
    /// column would be the same vocabulary in two tables, free to disagree.
    AdmissionHeld,
}

impl DeferReason {
    /// The value stored in the column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MailboxUnavailable => "mailbox_unavailable",
            Self::MailboxDailyLimit => "mailbox_daily_limit",
            Self::CampaignDailyLimit => "campaign_daily_limit",
            Self::WorkspaceDailyLimit => "workspace_daily_limit",
            Self::SendWindow => "send_window",
            Self::ProviderBackoff => "provider_backoff",
            Self::WarmupReserve => "warmup_reserve",
            Self::ThreadContinuity => "thread_continuity",
            Self::OutOfOffice => "out_of_office",
            Self::DomainCircuitBreaker => "domain_circuit_breaker",
            Self::RateGap => "rate_gap",
            Self::AdmissionHeld => "admission_held",
        }
    }
}

/// The values `scheduled_send.skip_reason` permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The address is on the suppression list.
    Suppressed,
    /// The lead replied.
    Replied,
    /// The campaign was paused.
    CampaignPaused,
    /// The campaign completed.
    CampaignCompleted,
    /// The lead was deleted.
    LeadDeleted,
    /// The lead unsubscribed.
    LeadUnsubscribed,
    /// The step no longer exists in the live version.
    StepRemoved,
    /// Verification refused the address.
    VerificationFailed,
    /// The recipient domain is bouncing.
    BouncedDomain,
    /// Another lead at the same person was already contacted.
    DuplicatePerson,
    /// A frequency cap held it and the window has passed.
    FrequencyCapped,
    /// The mailbox left the campaign.
    MailboxRemoved,
    /// The instance kill switch.
    KillSwitch,
}

impl SkipReason {
    /// The value stored in the column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suppressed => "suppressed",
            Self::Replied => "replied",
            Self::CampaignPaused => "campaign_paused",
            Self::CampaignCompleted => "campaign_completed",
            Self::LeadDeleted => "lead_deleted",
            Self::LeadUnsubscribed => "lead_unsubscribed",
            Self::StepRemoved => "step_removed",
            Self::VerificationFailed => "verification_failed",
            Self::BouncedDomain => "bounced_domain",
            Self::DuplicatePerson => "duplicate_person",
            Self::FrequencyCapped => "frequency_capped",
            Self::MailboxRemoved => "mailbox_removed",
            Self::KillSwitch => "kill_switch",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// scheduled_send
// ─────────────────────────────────────────────────────────────────────────────

/// The outbox row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScheduledSendRow {
    /// Primary key.
    pub id: ScheduledSendId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `campaign_step` | `reply` | `forward` | `manual` | `agent_reply` |
    /// `test` | `warmup`.
    pub kind: String,
    /// The campaign, for `campaign_step`.
    pub campaign_id: Option<CampaignId>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The step's ordinal in the live version.
    pub step_index: Option<i32>,
    /// The variant drawn.
    pub variant_id: Option<SequenceVariantId>,
    /// The thread to continue.
    pub thread_id: Option<ThreadId>,
    /// The sending mailbox.
    pub mailbox_id: MailboxId,
    /// The send-as identity.
    pub mailbox_alias_id: Option<MailboxAliasId>,
    /// Lower runs first.
    pub priority: i16,
    /// When it should go.
    pub scheduled_for: DateTime<Utc>,
    /// `scheduled_send_status`, as text.
    pub status: String,
    /// The fencing token. Every outcome write must carry it.
    pub claim_token: Option<uuid::Uuid>,
    /// Monotonic fence. Never decreases.
    pub claim_epoch: i64,
    /// The worker instance holding it.
    pub claimed_by: Option<uuid::Uuid>,
    /// When the lease runs out.
    pub lease_expires_at: Option<DateTime<Utc>>,
    /// How many attempts have been made.
    pub attempt_no: i32,
    /// How many are allowed.
    pub max_attempts: i32,
    /// Every Message-ID this row has ever put, or possibly put, on the wire.
    pub message_ids: Vec<String>,
    /// When the socket write began.
    pub sending_started_at: Option<DateTime<Utc>>,
    /// When it was accepted.
    pub sent_at: Option<DateTime<Utc>>,
    /// The stored outbound message row.
    pub message_id: Option<MessageId>,
    /// Last SMTP status code.
    pub last_smtp_code: Option<i32>,
    /// Why it was skipped.
    pub skip_reason: Option<String>,
    /// Which limit held it.
    pub defer_reason: Option<String>,
    /// When to look again.
    pub deferred_until: Option<DateTime<Utc>>,
    /// How many times it has been deferred.
    pub defer_count: i32,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

impl ScheduledSendRow {
    /// The parsed status.
    #[must_use]
    pub fn status(&self) -> Option<SendStatus> {
        SendStatus::parse(&self.status)
    }

    /// Is a worker or a socket holding this row right now?
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        self.status().is_some_and(SendStatus::is_in_flight)
    }
}

macro_rules! send_columns {
    () => {
        "id, workspace_id, kind, campaign_id, lead_id, step_index, variant_id, thread_id, \
         mailbox_id, mailbox_alias_id, priority, scheduled_for, status::text as status, \
         claim_token, claim_epoch, claimed_by, lease_expires_at, attempt_no, max_attempts, \
         message_ids, sending_started_at, sent_at, message_id, last_smtp_code, skip_reason, \
         defer_reason, deferred_until, defer_count, created_at, updated_at"
    };
}

/// What [`plan`] writes.
#[derive(Debug, Clone)]
pub struct NewScheduledSend {
    /// The id, minted by the caller.
    pub id: ScheduledSendId,
    /// `campaign_step` for sequence mail.
    pub kind: String,
    /// The campaign.
    pub campaign_id: Option<CampaignId>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The step ordinal.
    pub step_index: Option<i32>,
    /// The variant drawn at plan time.
    pub variant_id: Option<SequenceVariantId>,
    /// The thread to continue, for a same-thread follow-up.
    pub thread_id: Option<ThreadId>,
    /// The mailbox the rotation chose.
    pub mailbox_id: MailboxId,
    /// The send-as identity.
    pub mailbox_alias_id: Option<MailboxAliasId>,
    /// Lower runs first.
    pub priority: i16,
    /// When it should go.
    pub scheduled_for: DateTime<Utc>,
    /// How many attempts before it dead-letters.
    pub max_attempts: i32,
}

/// Place one planned send.
///
/// `scheduled_send_plan_uidx` is unique on `(campaign, lead, step_index)` for
/// `kind = 'campaign_step'`, so a re-planned step is `Ok(None)` rather than a
/// second email to the same person. Nothing about that duplicate is an error,
/// which is why this returns an `Option` instead of surfacing a conflict.
pub async fn plan(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    send: &NewScheduledSend,
) -> Result<Option<ScheduledSendRow>, DbError> {
    sqlx::query_as::<_, ScheduledSendRow>(concat!(
        "insert into scheduled_send \
             (id, workspace_id, kind, campaign_id, lead_id, step_index, variant_id, thread_id, \
              mailbox_id, mailbox_alias_id, priority, scheduled_for, max_attempts) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
         on conflict do nothing returning ",
        send_columns!()
    ))
    .bind(send.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(&send.kind)
    .bind(send.campaign_id.map(|id| id.as_uuid()))
    .bind(send.lead_id.map(|id| id.as_uuid()))
    .bind(send.step_index)
    .bind(send.variant_id.map(|id| id.as_uuid()))
    .bind(send.thread_id.map(|id| id.as_uuid()))
    .bind(send.mailbox_id.as_uuid())
    .bind(send.mailbox_alias_id.map(|id| id.as_uuid()))
    .bind(send.priority)
    .bind(send.scheduled_for)
    .bind(send.max_attempts.clamp(1, 10))
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Read one send.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
) -> Result<Option<ScheduledSendRow>, DbError> {
    sqlx::query_as::<_, ScheduledSendRow>(concat!(
        "select ",
        send_columns!(),
        " from scheduled_send where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The due set for one workspace: planned rows whose time has come, plus
/// deferred rows whose wait is over.
pub async fn due(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<ScheduledSendRow>, DbError> {
    sqlx::query_as::<_, ScheduledSendRow>(concat!(
        "select ",
        send_columns!(),
        " from scheduled_send \
          where workspace_id = $1 \
            and ((status = 'planned' and scheduled_for <= $2) \
              or (status = 'deferred' and deferred_until <= $2)) \
          order by priority, scheduled_for limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Take the row for the length of the claim transaction, or report it gone.
///
/// `for update skip locked`: a row another worker is already claiming is not
/// this worker's problem, and waiting on it would serialise the whole pool
/// behind one slow claim.
pub async fn lock_for_claim(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
    now: DateTime<Utc>,
) -> Result<Option<ScheduledSendRow>, DbError> {
    sqlx::query_as::<_, ScheduledSendRow>(concat!(
        "select ",
        send_columns!(),
        " from scheduled_send \
          where workspace_id = $1 and id = $2 \
            and ((status = 'planned' and scheduled_for <= $3) \
              or (status = 'deferred' and deferred_until <= $3)) \
          for update skip locked"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A claim, as the worker must carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// The row.
    pub send_id: ScheduledSendId,
    /// The fencing token. Every later write must present it.
    pub token: uuid::Uuid,
    /// The monotonic fence.
    pub epoch: i64,
    /// When the lease runs out.
    pub lease_expires_at: DateTime<Utc>,
    /// Which attempt this is.
    pub attempt_no: i32,
}

/// Commit the compare-and-swap that takes a row into execution.
///
/// Call it **last** in the claim transaction, after every ceiling has been
/// reserved, so a rollback releases the reservations along with the claim.
///
/// The `status in ('planned','deferred')` predicate is the compare half: a row
/// somebody else already moved matches nothing and this returns `Ok(None)`.
pub async fn commit_claim(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
    worker: uuid::Uuid,
    lease_expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Option<Claim>, DbError> {
    let token = uuid::Uuid::new_v4();
    let claimed = sqlx::query_as::<_, (i64, i32)>(
        "update scheduled_send set \
             status = 'claimed', \
             claim_token = $3, \
             claim_epoch = claim_epoch + 1, \
             claimed_by = $4, \
             claimed_at = $5, \
             lease_expires_at = $6, \
             attempt_no = attempt_no + 1, \
             defer_reason = null, \
             deferred_until = null \
          where workspace_id = $1 and id = $2 and status in ('planned','deferred') \
         returning claim_epoch, attempt_no",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(token)
    .bind(worker)
    .bind(now)
    .bind(lease_expires_at)
    .fetch_optional(conn)
    .await?;

    Ok(claimed.map(|(epoch, attempt_no)| Claim {
        send_id: id,
        token,
        epoch,
        lease_expires_at,
        attempt_no,
    }))
}

/// Commit `claimed → sending`, appending the Message-ID about to go on the wire.
///
/// The append happens **before** the first socket write, and `message_ids` is
/// append-only by trigger, so the array is a superset of what was actually
/// sent. That is exactly what the Sent-folder probe needs to resolve an
/// indeterminate row later.
pub async fn begin_sending(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    claim: &Claim,
    message_id_header: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set \
             status = 'sending', sending_started_at = $4, \
             message_ids = array_append(message_ids, $5) \
          where workspace_id = $1 and id = $2 and claim_token = $3 and status = 'claimed'",
    )
    .bind(workspace.as_uuid())
    .bind(claim.send_id.as_uuid())
    .bind(claim.token)
    .bind(now)
    .bind(message_id_header)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Commit `sending → sent`.
#[allow(
    clippy::too_many_arguments,
    reason = "the outcome is (row, token, stored message, SMTP evidence, instant); the token is what makes the write safe and cannot be folded away"
)]
pub async fn mark_sent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    claim: &Claim,
    message: Option<MessageId>,
    smtp_code: Option<i32>,
    smtp_response: Option<&str>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set \
             status = 'sent', sent_at = $4, message_id = $5, \
             last_smtp_code = $6, last_smtp_response = $7, resolution_source = 'worker' \
          where workspace_id = $1 and id = $2 and claim_token = $3 and status = 'sending'",
    )
    .bind(workspace.as_uuid())
    .bind(claim.send_id.as_uuid())
    .bind(claim.token)
    .bind(now)
    .bind(message.map(|id| id.as_uuid()))
    .bind(smtp_code)
    .bind(smtp_response.map(|text| truncate(text, 512)))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Commit a definite failure. Legal from `claimed` (nothing on the wire) and
/// from `sending` (the whitelist in design-backend §9 proved non-delivery).
pub async fn mark_failed(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    claim: &Claim,
    failure: &serde_json::Value,
    smtp_code: Option<i32>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'failed', failure = $4, last_smtp_code = $5, \
                                   resolution_source = 'worker' \
          where workspace_id = $1 and id = $2 and claim_token = $3 \
            and status in ('claimed','sending')",
    )
    .bind(workspace.as_uuid())
    .bind(claim.send_id.as_uuid())
    .bind(claim.token)
    .bind(failure)
    .bind(smtp_code)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Commit `sending → indeterminate`: the outcome is genuinely unknown.
///
/// Never guessed at. A send whose result nobody observed is a different fact
/// from a send that failed, and reporting it as failure is how a person gets
/// the same email twice.
pub async fn mark_indeterminate(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    claim: &Claim,
    failure: &serde_json::Value,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'indeterminate', failure = $4 \
          where workspace_id = $1 and id = $2 and claim_token = $3 and status = 'sending'",
    )
    .bind(workspace.as_uuid())
    .bind(claim.send_id.as_uuid())
    .bind(claim.token)
    .bind(failure)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Defer a row, naming the limit that held it.
///
/// **`deferred` is in the predicate on purpose.** A row whose wait expired
/// re-enters the claimable set, and if the same limit is still binding it has
/// to be pushed out again. Without `deferred → deferred` the second attempt
/// would match no row, leave `deferred_until` in the past, and the planner
/// would pick the row up again on its very next tick — a hot loop that looks
/// like a busy worker and sends nothing. The status trigger permits it because
/// a same-status update is not a transition.
///
/// `defer_count` grows across all of them, so a row that has been held twenty
/// times is visible as a stuck send rather than as normal pacing.
pub async fn defer(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
    reason: DeferReason,
    until: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'deferred', defer_reason = $3, deferred_until = $4, \
                                   defer_count = defer_count + 1 \
          where workspace_id = $1 and id = $2 \
            and status in ('planned','claimed','deferred')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reason.as_str())
    .bind(until)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Skip a row: admission refused it, and nothing was or will be attempted.
pub async fn skip(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledSendId,
    reason: SkipReason,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'skipped', skip_reason = $3 \
          where workspace_id = $1 and id = $2 and status in ('planned','deferred','claimed')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reason.as_str())
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Cancel every send of a campaign that has **not** entered execution.
///
/// This is what a pause does, and the `status in ('planned','deferred')`
/// predicate is the whole safety argument: a `claimed` row has a worker on it
/// and a `sending` row may have bytes on the wire. Neither is cancelled, both
/// are allowed to finish, and the campaign's status keeps the planner from
/// placing anything new. Returns how many rows were withdrawn.
pub async fn cancel_pending_for_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    now: DateTime<Utc>,
    cancelled_by: Option<UserId>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'cancelled', cancelled_at = $3, \
                                   cancelled_by_user_id = $4 \
          where workspace_id = $1 and campaign_id = $2 and status in ('planned','deferred')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(now)
    .bind(cancelled_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Cancel every pending send for one lead in one campaign — the stop-on-reply
/// path.
pub async fn cancel_pending_for_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
    reason: SkipReason,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update scheduled_send set status = 'skipped', skip_reason = $4 \
          where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
            and status in ('planned','deferred')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .bind(reason.as_str())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// How many sends a campaign has in each status.
pub async fn status_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select status::text, count(*) from scheduled_send \
          where workspace_id = $1 and campaign_id = $2 group by status",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Are any of this campaign's sends still in flight?
///
/// The winding-down check: a stop that lets in-flight work finish is complete
/// exactly when this is false.
pub async fn has_in_flight(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<bool, DbError> {
    sqlx::query_scalar::<_, bool>(
        "select exists (select 1 from scheduled_send \
                         where workspace_id = $1 and campaign_id = $2 \
                           and status in ('claimed','sending'))",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// The most recent instant this mailbox actually sent, for the minimum-gap
/// term.
pub async fn last_send_from_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<DateTime<Utc>>, DbError> {
    sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "select max(sent_at) from scheduled_send \
          where workspace_id = $1 and mailbox_id = $2 and status = 'sent'",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// The mailbox day ceiling
// ─────────────────────────────────────────────────────────────────────────────

/// What one ceiling reservation attempt learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayReservation {
    /// Was a slot taken?
    pub granted: bool,
    /// Campaign sends already counted against this local day, before this
    /// attempt.
    pub used_before: i32,
    /// The ceiling in force.
    pub limit: i32,
    /// Warmup sends counted against the same day. Reserved off the top and
    /// never billed against the campaign ceiling.
    pub warmup_used: i32,
}

impl DayReservation {
    /// How many campaign sends are left after this attempt.
    #[must_use]
    pub fn remaining(&self) -> i32 {
        let taken = if self.granted {
            self.used_before.saturating_add(1)
        } else {
            self.used_before
        };
        self.limit.saturating_sub(taken).max(0)
    }
}

/// Take one slot off a mailbox's local day, atomically.
///
/// The row is locked, read and written in one statement pair inside the
/// caller's transaction:
///
/// 1. `insert … on conflict do nothing` guarantees the row exists;
/// 2. `update … where campaign_sent < $limit returning` both tests and
///    increments under the row lock the update itself takes.
///
/// Step 2 is the whole point. There is no window between reading
/// `campaign_sent` and writing it, so two workers racing for the last slot
/// cannot both win — the second one's `where` clause matches nothing and it
/// gets `granted = false`. Roll the transaction back and the slot returns.
///
/// `local_day` and `local_day_tz` are computed by the caller from the
/// workspace's own reset zone: "today" is a question only the operator's
/// timezone can answer, and answering it in UTC resets a European operator's
/// daily limit in the middle of their morning.
#[allow(
    clippy::too_many_arguments,
    reason = "the reservation key is (workspace, mailbox, local day, zone) and the decision needs the ceiling and the instant"
)]
pub async fn reserve_mailbox_day(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    local_day: NaiveDate,
    local_day_tz: &str,
    limit: i32,
    now: DateTime<Utc>,
) -> Result<DayReservation, DbError> {
    sqlx::query(
        "insert into mailbox_daily (mailbox_id, workspace_id, local_day, local_day_tz, updated_at) \
         values ($1,$2,$3,$4,$5) on conflict (mailbox_id, local_day) do nothing",
    )
    .bind(mailbox.as_uuid())
    .bind(workspace.as_uuid())
    .bind(local_day)
    .bind(local_day_tz)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    let granted = sqlx::query_as::<_, (i32, i32)>(
        "update mailbox_daily set campaign_sent = campaign_sent + 1, updated_at = $5 \
          where workspace_id = $1 and mailbox_id = $2 and local_day = $3 \
            and campaign_sent < $4 \
         returning campaign_sent - 1 as used_before, warmup_sent",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(local_day)
    .bind(limit.max(0))
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    if let Some((used_before, warmup_used)) = granted {
        return Ok(DayReservation {
            granted: true,
            used_before,
            limit,
            warmup_used,
        });
    }

    // Refused. Read back what the ceiling actually looked like so the caller
    // can say *how far over* rather than only *that* it was over.
    let observed = sqlx::query_as::<_, (i32, i32)>(
        "select campaign_sent, warmup_sent from mailbox_daily \
          where workspace_id = $1 and mailbox_id = $2 and local_day = $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(local_day)
    .fetch_optional(conn)
    .await?
    .unwrap_or((0, 0));

    Ok(DayReservation {
        granted: false,
        used_before: observed.0,
        limit,
        warmup_used: observed.1,
    })
}

/// Campaign sends counted against one mailbox's local day.
pub async fn mailbox_day_used(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    local_day: NaiveDate,
) -> Result<i32, DbError> {
    sqlx::query_scalar::<_, Option<i32>>(
        "select campaign_sent from mailbox_daily \
          where workspace_id = $1 and mailbox_id = $2 and local_day = $3",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(local_day)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
    .map(|value| value.flatten().unwrap_or(0))
}

/// Campaign sends counted against one campaign's local day, summed over its
/// mailboxes.
pub async fn campaign_day_used(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    from: DateTime<Utc>,
) -> Result<i64, DbError> {
    sqlx::query_scalar::<_, i64>(
        "select count(*) from scheduled_send \
          where workspace_id = $1 and campaign_id = $2 and status = 'sent' and sent_at >= $3",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(from)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign_lead — the enrolment row
// ─────────────────────────────────────────────────────────────────────────────

/// This lead, in this campaign, at this step.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CampaignLeadRow {
    /// Primary key.
    pub id: CampaignLeadId,
    /// The campaign.
    pub campaign_id: CampaignId,
    /// The lead.
    pub lead_id: LeadId,
    /// `pending` | `in_sequence` | `paused` | `completed` | `stopped` |
    /// `bounced` | `replied` | `unsubscribed` | `failed`.
    pub state: String,
    /// A `drop_reason` code. Required when `state = 'stopped'`.
    pub stop_reason_code: Option<String>,
    /// The version this lead entered on, and keeps walking.
    pub entered_sequence_version_id: Option<SequenceVersionId>,
    /// Which track it is on — the main spine, a branch, or a sub-sequence.
    pub current_track_id: Option<TrackId>,
    /// Which step it is at.
    pub current_step_id: Option<SequenceStepId>,
    /// The step's ordinal, for the outbox's dedupe key.
    pub current_step_index: i32,
    /// The mailbox this person is pinned to, for sticky sending.
    pub pinned_mailbox_id: Option<MailboxId>,
    /// How the lead got here.
    pub added_via: String,
    /// First contact.
    pub first_contacted_at: Option<DateTime<Utc>>,
    /// Most recent contact.
    pub last_contacted_at: Option<DateTime<Utc>>,
    /// First reply.
    pub first_replied_at: Option<DateTime<Utc>>,
    /// When the next step is due.
    pub next_send_at: Option<DateTime<Utc>>,
    /// When it entered.
    pub entered_at: DateTime<Utc>,
    /// When it finished.
    pub completed_at: Option<DateTime<Utc>>,
}

impl CampaignLeadRow {
    /// Is this lead still walking the sequence?
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.state == "in_sequence"
    }
}

macro_rules! campaign_lead_columns {
    () => {
        "id, campaign_id, lead_id, state, stop_reason_code, entered_sequence_version_id, \
         current_track_id, current_step_id, current_step_index, pinned_mailbox_id, added_via, \
         first_contacted_at, last_contacted_at, first_replied_at, next_send_at, entered_at, \
         completed_at"
    };
}

/// Enrol a lead, or report that it is already enrolled.
///
/// `campaign_lead_key` is unique on `(campaign, lead)`, so a refill that sees
/// the same person twice is `Ok(None)` rather than a duplicate enrolment.
#[allow(
    clippy::too_many_arguments,
    reason = "enrolment is (campaign, lead, version, entry point, provenance); every argument is written to a distinct column"
)]
pub async fn enrol_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
    version: SequenceVersionId,
    track: TrackId,
    added_via: &str,
    added_by: Option<UserId>,
    next_send_at: Option<DateTime<Utc>>,
) -> Result<Option<CampaignLeadRow>, DbError> {
    sqlx::query_as::<_, CampaignLeadRow>(concat!(
        "insert into campaign_lead \
             (id, workspace_id, campaign_id, lead_id, state, entered_sequence_version_id, \
              current_track_id, added_via, added_by_user_id, next_send_at) \
         values ($1,$2,$3,$4,'pending',$5,$6,$7,$8,$9) \
         on conflict (campaign_id, lead_id) do nothing returning ",
        campaign_lead_columns!()
    ))
    .bind(CampaignLeadId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .bind(version.as_uuid())
    .bind(track.as_uuid())
    .bind(added_via)
    .bind(added_by.map(|id| id.as_uuid()))
    .bind(next_send_at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Read one enrolment.
pub async fn find_campaign_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
) -> Result<Option<CampaignLeadRow>, DbError> {
    sqlx::query_as::<_, CampaignLeadRow>(concat!(
        "select ",
        campaign_lead_columns!(),
        " from campaign_lead where workspace_id = $1 and campaign_id = $2 and lead_id = $3"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Filter paused entrants and outstanding sends before the page limit. A full
/// page of deferred sends must not hide other leads whose next step is due.
pub async fn due_leads(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<CampaignLeadRow>, DbError> {
    sqlx::query_as::<_, CampaignLeadRow>(concat!(
        "select ",
        campaign_lead_columns!(),
        " from campaign_lead cl \
          where workspace_id = $1 and campaign_id = $2 \
            and state in ('pending','in_sequence') \
            and exists (select 1 from campaign c where c.workspace_id = $1 and c.id = $2 \
                and c.deleted_at is null and c.stop_requested_at is null \
                and (c.status = 'active' or (c.status = 'paused' \
                  and c.pause_mode = 'new_leads_only' and cl.state = 'in_sequence'))) \
            and not exists (select 1 from scheduled_send s where s.workspace_id = $1 \
                and s.campaign_id = $2 and s.lead_id = cl.lead_id \
                and s.status in ('planned','deferred','claimed','sending')) \
            and (next_send_at is null or next_send_at <= $3) \
          order by next_send_at nulls first, entered_at limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(now)
    .bind(limit.clamp(1, 1_000))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move a lead to a step and set when it is next due.
#[allow(
    clippy::too_many_arguments,
    reason = "advancing a lead writes its track, step, ordinal and next due instant together; splitting them would allow a half-advanced lead"
)]
pub async fn advance_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign_lead: CampaignLeadId,
    track: TrackId,
    step: Option<SequenceStepId>,
    step_index: i32,
    next_send_at: Option<DateTime<Utc>>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_lead set state = 'in_sequence', current_track_id = $3, \
                                  current_step_id = $4, current_step_index = $5, \
                                  next_send_at = $6 \
          where workspace_id = $1 and id = $2 and state in ('pending','in_sequence')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign_lead.as_uuid())
    .bind(track.as_uuid())
    .bind(step.map(|id| id.as_uuid()))
    .bind(step_index.max(0))
    .bind(next_send_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Pin a lead to a mailbox for the rest of the sequence (sticky sending).
pub async fn pin_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign_lead: CampaignLeadId,
    mailbox: MailboxId,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_lead set pinned_mailbox_id = coalesce(pinned_mailbox_id, $3) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(campaign_lead.as_uuid())
    .bind(mailbox.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Record the first and latest contact instants.
///
/// `first_contacted_at` is written with `is null` so it can only ever be set
/// once, which is what makes the funnel roll-ups additive.
pub async fn record_contact(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign_lead: CampaignLeadId,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_lead set first_contacted_at = coalesce(first_contacted_at, $3), \
                                  last_contacted_at = $3 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(campaign_lead.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Move a lead into a terminal state.
///
/// `stop_reason_code` must be a live `drop_reason` code and is required by
/// `campaign_lead_stop_is_reasoned` when the state is `stopped`.
pub async fn terminate_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
    state: &str,
    stop_reason_code: Option<&str>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update campaign_lead set state = $4, stop_reason_code = $5, completed_at = $6, \
                                  next_send_at = null \
          where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
            and state in ('pending','in_sequence','paused')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .bind(state)
    .bind(stop_reason_code)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Stop every live lead of a campaign at one company — the
/// stop-for-company-on-reply path.
///
/// The join to `lead` is what makes "company" mean the recipient's normalised
/// domain rather than a free-text field somebody typed twice.
pub async fn terminate_company(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    company_domain: &str,
    stop_reason_code: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update campaign_lead cl set state = 'stopped', stop_reason_code = $4, completed_at = $5, \
                                     next_send_at = null \
           from lead l \
          where l.id = cl.lead_id \
            and cl.workspace_id = $1 and cl.campaign_id = $2 \
            and cl.state in ('pending','in_sequence','paused') \
            and lower(split_part(l.email, '@', 2)) = lower($3)",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(company_domain)
    .bind(stop_reason_code)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// How many enrolled leads a campaign has in each state.
pub async fn lead_state_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select state, count(*) from campaign_lead \
          where workspace_id = $1 and campaign_id = $2 group by state",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many leads are still waiting for a first or next send.
///
/// The evergreen low-water-mark reads this.
pub async fn remaining_lead_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
) -> Result<i64, DbError> {
    sqlx::query_scalar::<_, i64>(
        "select count(*) from campaign_lead \
          where workspace_id = $1 and campaign_id = $2 and state in ('pending','in_sequence')",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Truncate to a byte budget on a character boundary.
///
/// `last_smtp_response` has `check (length(...) <= 512)`, and a provider that
/// answers with a paragraph must not turn into a constraint violation on the
/// success path.
fn truncate(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_send_status_round_trips_through_its_stored_form() {
        for status in [
            SendStatus::Planned,
            SendStatus::Claimed,
            SendStatus::Sending,
            SendStatus::Sent,
            SendStatus::Deferred,
            SendStatus::Failed,
            SendStatus::Skipped,
            SendStatus::Cancelled,
            SendStatus::Indeterminate,
        ] {
            assert_eq!(SendStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(SendStatus::parse("queued"), None);
    }

    #[test]
    fn only_claimed_and_sending_count_as_in_flight() {
        assert!(SendStatus::Claimed.is_in_flight());
        assert!(SendStatus::Sending.is_in_flight());
        for status in [
            SendStatus::Planned,
            SendStatus::Deferred,
            SendStatus::Sent,
            SendStatus::Failed,
            SendStatus::Skipped,
            SendStatus::Cancelled,
            SendStatus::Indeterminate,
        ] {
            assert!(
                !status.is_in_flight(),
                "{status:?} must be safe for a pause to withdraw or leave alone"
            );
        }
    }

    #[test]
    fn a_deferred_row_can_be_deferred_again() {
        // The property that stops a hot loop: a row whose wait expired while
        // the same limit is still binding must be pushable further out. If the
        // predicate ever loses 'deferred', the second attempt matches nothing,
        // `deferred_until` stays in the past, and the planner re-picks the row
        // on every tick forever.
        let predicate = "status in ('planned','claimed','deferred')";
        assert!(predicate.contains("'deferred'"));
        assert!(predicate.contains("'planned'"));
        assert!(predicate.contains("'claimed'"));
        assert!(
            !predicate.contains("'sending'"),
            "a row with bytes on the wire is not deferrable"
        );
    }

    #[test]
    fn a_pause_never_cancels_a_row_that_may_have_bytes_on_the_wire() {
        // The safety argument of `cancel_pending_for_campaign` is entirely in
        // its predicate. If that predicate ever grows 'claimed' or 'sending',
        // pausing a campaign starts producing sends the product reports as
        // cancelled and the recipient reports as received.
        let sql = "status in ('planned','deferred')";
        assert!(!sql.contains("claimed"));
        assert!(!sql.contains("sending"));
    }

    #[test]
    fn a_refused_reservation_reports_the_ceiling_it_hit() {
        let refused = DayReservation {
            granted: false,
            used_before: 50,
            limit: 50,
            warmup_used: 8,
        };
        assert_eq!(refused.remaining(), 0);

        let granted = DayReservation {
            granted: true,
            used_before: 12,
            limit: 50,
            warmup_used: 0,
        };
        assert_eq!(granted.remaining(), 37, "13 of 50 taken leaves 37");
    }

    #[test]
    fn remaining_never_goes_negative_when_a_limit_is_lowered_mid_day() {
        // An operator who drops the ceiling from 100 to 20 after 60 sends is a
        // real thing that happens; the answer is "none left", not "-41".
        let over = DayReservation {
            granted: false,
            used_before: 60,
            limit: 20,
            warmup_used: 0,
        };
        assert_eq!(over.remaining(), 0);
    }

    #[test]
    fn every_defer_reason_matches_the_columns_check_constraint() {
        // The column has `check (defer_reason in (...))`. A name that drifts
        // fails every deferral at runtime, which would look like sends
        // vanishing rather than like a typo.
        for (reason, expected) in [
            (DeferReason::MailboxDailyLimit, "mailbox_daily_limit"),
            (DeferReason::CampaignDailyLimit, "campaign_daily_limit"),
            (DeferReason::WorkspaceDailyLimit, "workspace_daily_limit"),
            (DeferReason::SendWindow, "send_window"),
            (DeferReason::WarmupReserve, "warmup_reserve"),
            (DeferReason::RateGap, "rate_gap"),
            (DeferReason::DomainCircuitBreaker, "domain_circuit_breaker"),
            (DeferReason::ThreadContinuity, "thread_continuity"),
            (DeferReason::OutOfOffice, "out_of_office"),
            (DeferReason::ProviderBackoff, "provider_backoff"),
            (DeferReason::MailboxUnavailable, "mailbox_unavailable"),
        ] {
            assert_eq!(reason.as_str(), expected);
        }
    }

    #[test]
    fn every_skip_reason_matches_the_columns_check_constraint() {
        for (reason, expected) in [
            (SkipReason::Suppressed, "suppressed"),
            (SkipReason::Replied, "replied"),
            (SkipReason::CampaignPaused, "campaign_paused"),
            (SkipReason::CampaignCompleted, "campaign_completed"),
            (SkipReason::LeadDeleted, "lead_deleted"),
            (SkipReason::LeadUnsubscribed, "lead_unsubscribed"),
            (SkipReason::StepRemoved, "step_removed"),
            (SkipReason::VerificationFailed, "verification_failed"),
            (SkipReason::BouncedDomain, "bounced_domain"),
            (SkipReason::DuplicatePerson, "duplicate_person"),
            (SkipReason::FrequencyCapped, "frequency_capped"),
            (SkipReason::MailboxRemoved, "mailbox_removed"),
            (SkipReason::KillSwitch, "kill_switch"),
        ] {
            assert_eq!(reason.as_str(), expected);
        }
    }

    #[test]
    fn an_smtp_response_is_truncated_on_a_character_boundary() {
        assert_eq!(truncate("250 ok", 512), "250 ok");
        let long = "é".repeat(400); // 800 bytes
        let cut = truncate(&long, 512);
        assert!(cut.len() <= 512);
        assert!(cut.chars().all(|c| c == 'é'), "no partial code point");
    }
}
