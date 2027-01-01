//! Queries and row structs for the `thread` aggregate — the unified inbox.
//!
//! # Where the rest of the inbox lives
//!
//! `repo/mod.rs` is WP-01's registration file and is never edited by a later
//! package (SPEC.md §5.0 rule 2). It declares `thread` but not `agent`, so the
//! agent tables are attached from here with `#[path]` and their full path is
//! `tp_db::repo::thread::agent`. Same technique WP-04 used for `member`.
//!
//! # The shape of the list query
//!
//! One prepared statement with every filter expressed as
//! `($n is null or <predicate>)`, not a string built at runtime. Two reasons: a
//! query assembled from fragments cannot be reviewed for a missing
//! `workspace_id`, and Postgres re-plans every distinct statement text, which at
//! the rate the inbox is read is a measurable cost for no benefit.
//!
//! The list is keyset-paginated on `(last_message_at, id)` descending, which is
//! exactly what `thread_inbox_idx` provides. Offset paging on the inbox would
//! drift under the operator while they triage, and drifting is worse than slow.
//!
//! # `needs_you` is a stored column, not a computed one
//!
//! The landing view has to be one index probe. Every write that could change
//! whether a thread needs a human sets the column in the same statement, so the
//! queue that empties never scans.

#[path = "agent.rs"]
pub mod agent;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, ClassificationCorrectionId, ClassificationId, ClassificationRuleId, LeadId,
    LeadLabelId, MailboxId, MessageId, OutOfOfficeId, ScheduledSendId, ThreadAssignmentId,
    ThreadId, ThreadNoteId, UserId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// Which pane a thread belongs to.
///
/// `unmatched` is not a status: it is a folder, because an unmatched thread is
/// a real conversation we could not attach to a lead, and it must be visible
/// and resolvable rather than dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize, serde::Deserialize)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ThreadFolder {
    /// Matched to a known lead.
    Primary,
    /// A real conversation with somebody who is not a lead, or whose lead was
    /// deleted.
    Others,
    /// Inbound we could not attach. Never silently dropped.
    Unmatched,
}

impl ThreadFolder {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Others => "others",
            Self::Unmatched => "unmatched",
        }
    }
}

/// Open, handled, or archived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize, serde::Deserialize)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    /// Still needs work.
    Open,
    /// Dealt with.
    Handled,
    /// Out of the way, still searchable.
    Archived,
}

impl ThreadStatus {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Handled => "handled",
            Self::Archived => "archived",
        }
    }
}

/// Which rung of the reconstruction ladder attached this thread.
///
/// Stored so that a wrong match is a debuggable bug rather than a mystery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMethod {
    /// The VERP return path we minted.
    Verp,
    /// `In-Reply-To` named a message we sent.
    InReplyTo,
    /// The `References` chain named a message we sent.
    References,
    /// The provider's own message id.
    ProviderMessageId,
    /// The provider's own conversation id.
    ProviderThread,
    /// Exchange's `Thread-Index`.
    ThreadIndex,
    /// The quoted region hashed to something we sent.
    QuotedBody,
    /// Only the address matched.
    Address,
    /// A scored guess above the auto-attach threshold.
    Inference,
    /// A human attached it.
    Manual,
    /// Nothing matched. The thread is unmatched and visible.
    None,
}

impl MatchMethod {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verp => "verp",
            Self::InReplyTo => "in_reply_to",
            Self::References => "references",
            Self::ProviderMessageId => "provider_message_id",
            Self::ProviderThread => "provider_thread",
            Self::ThreadIndex => "thread_index",
            Self::QuotedBody => "quoted_body",
            Self::Address => "address",
            Self::Inference => "inference",
            Self::Manual => "manual",
            Self::None => "none",
        }
    }
}

/// How much the match is worth trusting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchConfidence {
    /// An identifier we minted came back to us.
    High,
    /// Provider-side identifiers, or several weak signals agreeing.
    Medium,
    /// Address or inference alone.
    Low,
}

impl MatchConfidence {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// A reconstructed conversation.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors the `thread` row: attachments, auto-reply, muted and needs_you are \
              independent facts that occur in every combination"
)]
pub struct ThreadRow {
    /// Primary key.
    pub id: ThreadId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Subject of the first message.
    pub subject: Option<String>,
    /// Reply/forward prefixes stripped, whitespace folded.
    pub subject_normalised: Option<String>,
    /// Denormalised participant list, so the list view does not join per row.
    pub participants: serde_json::Value,
    /// The lead, when one is attached.
    pub lead_id: Option<LeadId>,
    /// The campaign this conversation came out of.
    pub campaign_id: Option<CampaignId>,
    /// The mailbox that owns the conversation — the one a reply goes out of.
    pub mailbox_id: Option<MailboxId>,
    /// The provider's conversation id.
    pub provider_thread_id: Option<String>,
    /// Pane.
    pub folder: ThreadFolder,
    /// Lifecycle.
    pub status: ThreadStatus,
    /// Which rung attached it.
    pub match_method: Option<String>,
    /// How much to trust that.
    pub match_confidence: Option<String>,
    /// How many independent signals agreed.
    pub match_signal_count: i32,
    /// The current label, whoever set it.
    pub label_id: Option<LeadLabelId>,
    /// `ai`, `rule`, `human` or `deterministic`.
    pub label_set_by: Option<String>,
    /// Model confidence, when a model set it.
    pub label_confidence: Option<f64>,
    /// Who owns this thread right now.
    pub assignee_user_id: Option<UserId>,
    /// Messages in the thread.
    pub message_count: i32,
    /// Unread inbound messages.
    pub unread_count: i32,
    /// Internal notes.
    pub note_count: i32,
    /// Any message carries an attachment.
    pub has_attachments: bool,
    /// The latest inbound message scored as an auto-responder.
    pub is_auto_reply: bool,
    /// Muted threads never enter `needs you`.
    pub muted: bool,
    /// In the queue that empties.
    pub needs_you: bool,
    /// Snoozed until this instant.
    pub snoozed_until: Option<DateTime<Utc>>,
    /// Why it was snoozed.
    pub snooze_note: Option<String>,
    /// When it was archived.
    pub archived_at: Option<DateTime<Utc>>,
    /// Local delete. Never deletes at the provider.
    pub deleted_at: Option<DateTime<Utc>>,
    /// First message.
    pub first_message_at: Option<DateTime<Utc>>,
    /// Newest message, the sort key.
    pub last_message_at: Option<DateTime<Utc>>,
    /// Newest inbound message.
    pub last_inbound_at: Option<DateTime<Utc>>,
    /// Newest outbound message.
    pub last_outbound_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The columns every thread read selects.
macro_rules! thread_columns {
    ($p:literal) => {
        concat!(
            $p,
            "id, ",
            $p,
            "workspace_id, ",
            $p,
            "subject, ",
            $p,
            "subject_normalised, ",
            $p,
            "participants, ",
            $p,
            "lead_id, ",
            $p,
            "campaign_id, ",
            $p,
            "mailbox_id, ",
            $p,
            "provider_thread_id, ",
            $p,
            "folder, ",
            $p,
            "status, ",
            $p,
            "match_method, ",
            $p,
            "match_confidence, ",
            $p,
            "match_signal_count, ",
            $p,
            "label_id, ",
            $p,
            "label_set_by, ",
            $p,
            "label_confidence, ",
            $p,
            "assignee_user_id, ",
            $p,
            "message_count, ",
            $p,
            "unread_count, ",
            $p,
            "note_count, ",
            $p,
            "has_attachments, ",
            $p,
            "is_auto_reply, ",
            $p,
            "muted, ",
            $p,
            "needs_you, ",
            $p,
            "snoozed_until, ",
            $p,
            "snooze_note, ",
            $p,
            "archived_at, ",
            $p,
            "deleted_at, ",
            $p,
            "first_message_at, ",
            $p,
            "last_message_at, ",
            $p,
            "last_inbound_at, ",
            $p,
            "last_outbound_at, ",
            $p,
            "created_at, ",
            $p,
            "updated_at"
        )
    };
}

/// A new conversation.
#[derive(Debug, Clone)]
pub struct NewThread {
    /// Minted before the insert.
    pub id: ThreadId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Subject, verbatim.
    pub subject: Option<String>,
    /// Normalised subject.
    pub subject_normalised: Option<String>,
    /// Lead, when the ladder attached one.
    pub lead_id: Option<LeadId>,
    /// Campaign.
    pub campaign_id: Option<CampaignId>,
    /// Mailbox — the address a reply must come from.
    pub mailbox_id: Option<MailboxId>,
    /// The provider's conversation id.
    pub provider_thread_id: Option<String>,
    /// Pane.
    pub folder: ThreadFolder,
    /// Which rung attached it.
    pub match_method: MatchMethod,
    /// How much to trust that.
    pub match_confidence: Option<MatchConfidence>,
    /// How many signals agreed.
    pub match_signal_count: i32,
}

/// Create a thread.
pub async fn insert(conn: &mut PgConnection, thread: &NewThread) -> Result<(), DbError> {
    sqlx::query(
        "insert into thread \
             (id, workspace_id, subject, subject_normalised, lead_id, campaign_id, mailbox_id, \
              provider_thread_id, folder, match_method, match_confidence, match_signal_count) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(thread.id.as_uuid())
    .bind(thread.workspace_id.as_uuid())
    .bind(thread.subject.as_deref())
    .bind(thread.subject_normalised.as_deref())
    .bind(thread.lead_id.map(|id| id.as_uuid()))
    .bind(thread.campaign_id.map(|id| id.as_uuid()))
    .bind(thread.mailbox_id.map(|id| id.as_uuid()))
    .bind(thread.provider_thread_id.as_deref())
    .bind(thread.folder.as_str())
    .bind(thread.match_method.as_str())
    .bind(thread.match_confidence.map(MatchConfidence::as_str))
    .bind(thread.match_signal_count)
    .execute(conn)
    .await?;
    Ok(())
}

/// One thread.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ThreadId,
) -> Result<Option<ThreadRow>, DbError> {
    sqlx::query_as::<_, ThreadRow>(concat!(
        "select ",
        thread_columns!(""),
        " from thread where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ── The list ────────────────────────────────────────────────────────────────

/// The saved queries the inbox rail is made of.
///
/// They are views over one table, not folders a message is moved between, so a
/// thread has exactly one home and nothing appears in two places at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxView {
    /// The landing view, and the one that empties.
    #[default]
    NeedsYou,
    /// Assigned to the caller.
    Mine,
    /// Nobody has taken it.
    Unassigned,
    /// Everything not deleted.
    All,
    /// Waiting for its wake time.
    Snoozed,
    /// Inbound we could not attach, below the auto-attach threshold. A thread
    /// above the threshold is in `needs_you` and is deliberately **not** here.
    Unmatched,
    /// Dealt with.
    Handled,
}

impl InboxView {
    /// The discriminator bound into the list query.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeedsYou => "needs_you",
            Self::Mine => "mine",
            Self::Unassigned => "unassigned",
            Self::All => "all",
            Self::Snoozed => "snoozed",
            Self::Unmatched => "unmatched",
            Self::Handled => "handled",
        }
    }

    /// Parse a view name from a query string. An unknown name is rejected
    /// rather than silently widened to `all`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "needs_you" => Some(Self::NeedsYou),
            "mine" => Some(Self::Mine),
            "unassigned" => Some(Self::Unassigned),
            "all" => Some(Self::All),
            "snoozed" => Some(Self::Snoozed),
            "unmatched" => Some(Self::Unmatched),
            "handled" => Some(Self::Handled),
            _ => None,
        }
    }
}

/// Everything `GET /threads` can filter on (design-api.md §4.14.2).
///
/// Every field is `None` by default, and `None` means "no filter", never "match
/// nothing" — the difference between an empty inbox and an unfiltered one is
/// the difference between a working screen and a support ticket.
#[derive(Debug, Clone, Default)]
pub struct ThreadFilter {
    /// Which saved query.
    pub view: InboxView,
    /// The caller, for `mine`.
    pub viewer: Option<UserId>,
    /// Restrict to one pane.
    pub folder: Option<ThreadFolder>,
    /// `Some(true)` = fully read.
    pub read: Option<bool>,
    /// `Some(true)` = archived only, `Some(false)` = not archived.
    pub archived: Option<bool>,
    /// Any of these labels.
    pub label_ids: Vec<LeadLabelId>,
    /// One campaign.
    pub campaign_id: Option<CampaignId>,
    /// One mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// One lead.
    pub lead_id: Option<LeadId>,
    /// One assignee.
    pub assignee_user_id: Option<UserId>,
    /// Attachments present.
    pub has_attachments: Option<bool>,
    /// Auto-replies only, or never.
    pub is_auto_reply: Option<bool>,
    /// Newest message at or after.
    pub received_after: Option<DateTime<Utc>>,
    /// Newest message at or before.
    pub received_before: Option<DateTime<Utc>>,
    /// Full-text over message bodies, not just subject and sender.
    pub query: Option<String>,
}

impl ThreadFilter {
    /// The label ids as a bindable array, or `None` for "no label filter".
    fn label_array(&self) -> Option<Vec<Uuid>> {
        if self.label_ids.is_empty() {
            None
        } else {
            Some(self.label_ids.iter().map(LeadLabelId::as_uuid).collect())
        }
    }
}

/// The keyset cursor: the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadCursor {
    /// `last_message_at` of that row.
    pub last_message_at: Option<DateTime<Utc>>,
    /// Its id, which breaks ties.
    pub id: ThreadId,
}

/// The list body, shared by [`list`] and [`ids_matching`].
///
/// A macro rather than a `const` so that every statement using it is a string
/// literal assembled by `concat!` at compile time. sqlx 0.9 only accepts
/// `&'static str` without an explicit "I audited this for injection" wrapper,
/// and the honest way to satisfy that is to have no runtime string at all.
macro_rules! list_predicate {
    () => {
        "t.workspace_id = $1 and t.deleted_at is null \
    and ($2::text = 'all' \
         or ($2 = 'needs_you'  and t.needs_you and t.archived_at is null) \
         or ($2 = 'mine'       and t.assignee_user_id = $3) \
         or ($2 = 'unassigned' and t.assignee_user_id is null and t.archived_at is null) \
         or ($2 = 'snoozed'    and t.snoozed_until is not null) \
         or ($2 = 'unmatched'  and t.folder = 'unmatched' and not t.needs_you) \
         or ($2 = 'handled'    and t.status = 'handled')) \
    and ($4::text is null or t.folder = $4) \
    and ($5::boolean is null or (t.unread_count = 0) = $5) \
    and ($6::boolean is null or (t.archived_at is not null) = $6) \
    and ($7::uuid[] is null or t.label_id = any($7)) \
    and ($8::uuid is null or t.campaign_id = $8) \
    and ($9::uuid is null or t.mailbox_id = $9) \
    and ($10::uuid is null or t.lead_id = $10) \
    and ($11::uuid is null or t.assignee_user_id = $11) \
    and ($12::boolean is null or t.has_attachments = $12) \
    and ($13::boolean is null or t.is_auto_reply = $13) \
    and ($14::timestamptz is null or t.last_message_at >= $14) \
    and ($15::timestamptz is null or t.last_message_at <= $15) \
    and ($16::text is null or exists ( \
            select 1 from message m \
             where m.thread_id = t.id and m.workspace_id = $1 \
               and m.search_tsv @@ plainto_tsquery('simple', $16)))"
    };
}

/// The same text, for the tests that assert what it filters on.
#[cfg(test)]
const LIST_PREDICATE: &str = list_predicate!();

/// One page of the inbox, newest activity first.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &ThreadFilter,
    cursor: Option<ThreadCursor>,
    limit: i64,
) -> Result<Vec<ThreadRow>, DbError> {
    sqlx::query_as::<_, ThreadRow>(concat!(
        "select ",
        thread_columns!("t."),
        " from thread t where ",
        list_predicate!(),
        " and ($17::uuid is null \
                 or (t.last_message_at, t.id) < ($18::timestamptz, $17::uuid)) \
          order by t.last_message_at desc nulls last, t.id desc \
          limit $19"
    ))
    .bind(workspace.as_uuid())
    .bind(filter.view.as_str())
    .bind(filter.viewer.map(|id| id.as_uuid()))
    .bind(filter.folder.map(ThreadFolder::as_str))
    .bind(filter.read)
    .bind(filter.archived)
    .bind(filter.label_array())
    .bind(filter.campaign_id.map(|id| id.as_uuid()))
    .bind(filter.mailbox_id.map(|id| id.as_uuid()))
    .bind(filter.lead_id.map(|id| id.as_uuid()))
    .bind(filter.assignee_user_id.map(|id| id.as_uuid()))
    .bind(filter.has_attachments)
    .bind(filter.is_auto_reply)
    .bind(filter.received_after)
    .bind(filter.received_before)
    .bind(filter.query.as_deref())
    .bind(cursor.map(|c| c.id.as_uuid()))
    .bind(cursor.and_then(|c| c.last_message_at))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The ids a filter matches, capped.
///
/// This is what "select all 4,312 matching" resolves to: a bulk action takes a
/// filter, not a list the client had to page through and hold in memory. The
/// cap is the caller's, and the caller states it in its response.
pub async fn ids_matching(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &ThreadFilter,
    cap: i64,
) -> Result<Vec<ThreadId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(concat!(
        "select t.id from thread t where ",
        list_predicate!(),
        " order by t.last_message_at desc nulls last, t.id desc limit $17"
    ))
    .bind(workspace.as_uuid())
    .bind(filter.view.as_str())
    .bind(filter.viewer.map(|id| id.as_uuid()))
    .bind(filter.folder.map(ThreadFolder::as_str))
    .bind(filter.read)
    .bind(filter.archived)
    .bind(filter.label_array())
    .bind(filter.campaign_id.map(|id| id.as_uuid()))
    .bind(filter.mailbox_id.map(|id| id.as_uuid()))
    .bind(filter.lead_id.map(|id| id.as_uuid()))
    .bind(filter.assignee_user_id.map(|id| id.as_uuid()))
    .bind(filter.has_attachments)
    .bind(filter.is_auto_reply)
    .bind(filter.received_after)
    .bind(filter.received_before)
    .bind(filter.query.as_deref())
    .bind(cap)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| ThreadId::from_uuid(id))
        .collect())
}

/// The rail counts, in one round trip.
///
/// Six `count(*) filter (where …)` over one scan rather than six queries: the
/// rail is rendered on every inbox load and each count must not cost a scan.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow, serde::Serialize)]
pub struct InboxCounts {
    /// The queue that empties.
    pub needs_you: i64,
    /// Assigned to the caller.
    pub mine: i64,
    /// Nobody owns it.
    pub unassigned: i64,
    /// Sleeping.
    pub snoozed: i64,
    /// Visible and resolvable, never dropped.
    pub unmatched: i64,
    /// Everything live.
    pub total: i64,
}

/// Count every rail at once.
pub async fn counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    viewer: Option<UserId>,
) -> Result<InboxCounts, DbError> {
    sqlx::query_as::<_, InboxCounts>(
        "select \
             count(*) filter (where needs_you and archived_at is null) as needs_you, \
             count(*) filter (where assignee_user_id = $2)             as mine, \
             count(*) filter (where assignee_user_id is null and archived_at is null) \
                                                                       as unassigned, \
             count(*) filter (where snoozed_until is not null)         as snoozed, \
             count(*) filter (where folder = 'unmatched' and not needs_you) as unmatched, \
             count(*)                                                  as total \
           from thread where workspace_id = $1 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(viewer.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

// ── Counters and participants ───────────────────────────────────────────────

/// What one newly stored message does to its thread's denormalised counters.
#[derive(Debug, Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "four independent properties of one arriving message, each of which folds \
              into a different counter"
)]
pub struct MessageEffect {
    /// When it happened.
    pub occurred_at: DateTime<Utc>,
    /// Inbound messages move `last_inbound_at`.
    pub inbound: bool,
    /// Unread on arrival. An outbound message is never unread.
    pub unread: bool,
    /// Carries an attachment.
    pub has_attachments: bool,
    /// Scored as an auto-responder — which never puts a thread in `needs you`,
    /// because replying to an autoresponder is a mail loop.
    pub auto_reply: bool,
    /// Whether this message should put the thread in front of a human.
    pub needs_you: bool,
}

/// Fold one message into its thread's counters.
///
/// One statement, so two workers ingesting two messages of the same thread
/// concurrently cannot lose a count to a read-modify-write race.
pub async fn apply_message(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    effect: MessageEffect,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set \
             message_count    = message_count + 1, \
             unread_count     = unread_count + case when $4 then 1 else 0 end, \
             has_attachments  = has_attachments or $5, \
             is_auto_reply    = case when $3 then $6 else is_auto_reply end, \
             first_message_at = least(coalesce(first_message_at, $7), $7), \
             last_message_at  = greatest(coalesce(last_message_at, $7), $7), \
             last_inbound_at  = case when $3 \
                                     then greatest(coalesce(last_inbound_at, $7), $7) \
                                     else last_inbound_at end, \
             last_outbound_at = case when $3 then last_outbound_at \
                                     else greatest(coalesce(last_outbound_at, $7), $7) end, \
             needs_you        = (needs_you or $8) and not muted, \
             status           = case when $8 then 'open' else status end \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(effect.inbound)
    .bind(effect.unread)
    .bind(effect.has_attachments)
    .bind(effect.auto_reply)
    .bind(effect.occurred_at)
    .bind(effect.needs_you)
    .execute(conn)
    .await?;
    Ok(())
}

/// Add or refresh a participant on a thread.
pub async fn upsert_participant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    email_normalised: &str,
    display_name: Option<&str>,
    role: &str,
    seen_at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into thread_participant \
             (thread_id, email_normalised, workspace_id, display_name, role, first_seen_at, \
              last_seen_at, message_count) \
         values ($2, $3, $1, $4, $5, $6, $6, 1) \
         on conflict (thread_id, email_normalised) do update \
             set last_seen_at  = greatest(thread_participant.last_seen_at, excluded.last_seen_at), \
                 display_name  = coalesce(excluded.display_name, thread_participant.display_name), \
                 message_count = thread_participant.message_count + 1",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(email_normalised)
    .bind(display_name)
    .bind(role)
    .bind(seen_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Refresh the denormalised participant summary the list view renders.
pub async fn refresh_participants(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set participants = coalesce(( \
             select jsonb_agg(jsonb_build_object( \
                        'email', p.email_normalised, 'name', p.display_name, 'role', p.role) \
                        order by p.first_seen_at) \
               from thread_participant p where p.thread_id = $2), '[]'::jsonb) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

// ── Triage actions ──────────────────────────────────────────────────────────

/// Mark read or unread.
///
/// Reading a thread does not clear `needs_you`: having looked at something is
/// not having dealt with it, and a queue that empties when you glance at it is
/// a queue that lies.
pub async fn set_read(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    read: bool,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set unread_count = case when $3 then 0 else greatest(unread_count, 1) end \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(read)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Archive or unarchive. Archiving takes a thread out of `needs you`.
pub async fn set_archived(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    archived: bool,
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set \
             archived_at = case when $3 then $4 else null end, \
             status      = case when $3 then 'archived' else 'open' end, \
             needs_you   = case when $3 then false else needs_you end \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(archived)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Mark handled — the action that empties the queue.
pub async fn set_handled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set status = 'handled', needs_you = false \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Put a thread back in front of a human.
///
/// Used by an expired snooze and by an agent escalation. A muted thread stays
/// muted: muting is the operator's decision and nothing automatic overrides it.
pub async fn raise_needs_you(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set needs_you = true, status = 'open', snoozed_until = null \
          where workspace_id = $1 and id = $2 and deleted_at is null and not muted",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Assign or unassign, refusing if somebody else already holds the thread.
///
/// `expected_assignee` is the value the caller believed was current — a
/// compare-and-swap, so two operators clicking `Take` on the same thread do not
/// both go on to write a reply. `Ok(false)` means somebody got there first, and
/// the caller renders `409`.
pub async fn assign_if_unchanged(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    expected_assignee: Option<UserId>,
    to_user: Option<UserId>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update thread set assignee_user_id = $4 \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and assignee_user_id is not distinct from $3",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(expected_assignee.map(|id| id.as_uuid()))
    .bind(to_user.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Assign in bulk, without the compare-and-swap.
///
/// Bulk assignment is a deliberate act on a selection the operator just looked
/// at, so it overwrites. The single-thread path is the one that has to stop two
/// people answering the same reply.
pub async fn assign_bulk(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    to_user: Option<UserId>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set assignee_user_id = $3 \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(to_user.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Record who handed a thread to whom, and why.
#[allow(
    clippy::too_many_arguments,
    reason = "an assignment record is who, from, to, by, source and reason; \
              bundling them would only move the same six values one level down"
)]
pub async fn record_assignment(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    from_user: Option<UserId>,
    to_user: Option<UserId>,
    by_user: Option<UserId>,
    source: &str,
    reason: Option<&str>,
) -> Result<ThreadAssignmentId, DbError> {
    let id = ThreadAssignmentId::new();
    sqlx::query(
        "insert into thread_assignment \
             (id, workspace_id, thread_id, from_user_id, to_user_id, assigned_by_user_id, \
              source, reason) \
         values ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(from_user.map(|value| value.as_uuid()))
    .bind(to_user.map(|value| value.as_uuid()))
    .bind(by_user.map(|value| value.as_uuid()))
    .bind(source)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Snooze until an instant, taking the thread out of `needs you` until then.
pub async fn snooze(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    until: Option<DateTime<Utc>>,
    note: Option<&str>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set \
             snoozed_until = $3, \
             snooze_note   = case when $3::timestamptz is null then null else $4 end, \
             needs_you     = case when $3::timestamptz is null then needs_you else false end \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(until)
    .bind(note)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Wake every snooze that is due and put those threads back in `needs you`.
///
/// Returns the woken threads so the caller can notify. Runs under the system
/// scope from the scheduler, so it names no workspace.
//
// outhey:cross-tenant-ok background sweep: the scheduler wakes due snoozes for
// every tenant and returns each thread's own `workspace_id`, which the caller
// re-enters before notifying.
//
// The statement is the *only* thing scoping this read, and the reason used to
// claim otherwise — "the `thread` policy still admits only rows a system scope
// may see". It does not. `thread_tenant_isolation` is the generic policy
// `tp_apply_tenant_rls` (0001) installs, `using (workspace_id =
// tp_current_workspace())`, with no `tp_is_system()` arm, so under the system
// scope it admits nothing rather than everything. Measured on a clean
// 100-migration database, 2026-08-10: as `outhey_app` with
// `app.actor_kind = 'system'` this statement wakes 0 of 1 due snoozes; as the
// BYPASSRLS superuser `docker-compose.yaml` actually ships, it wakes 1.
// Re-derived against this statement on 2026-08-11, on a database built by
// `outhey migrate` (103 migrations, schema 207) with two tenants and one due
// snooze each: the owner's UPDATE returns 2 rows and a non-superuser
// `nobypassrls` member of `outhey_app` returns 0. The sweep works today only
// because RLS is inert on the role the deployment uses — see #67 and #69. Do
// not read the policy as a second mechanism behind this statement.
//
// It is also, re-confirmed 2026-08-11, unreachable: `wake_due_snoozes` has no
// caller outside this definition, so no tick wakes a snooze at all (the #47
// class). Whoever wires it up owns the policy gap above — under a hardened
// role the sweep will match nothing and report success. The zero is pinned by
// the `thread` entry in `tests/rls_system_scope.rs::TRIAGED`, so wiring the
// sweep without a per-workspace descent fails a test instead of shipping.
pub async fn wake_due_snoozes(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<(WorkspaceId, ThreadId)>, DbError> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "update thread set snoozed_until = null, needs_you = not muted, status = 'open' \
          where id in (select id from thread \
                        where snoozed_until is not null and snoozed_until <= $1 \
                          and deleted_at is null \
                        order by snoozed_until limit $2) \
      returning workspace_id, id",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(ws, id)| (WorkspaceId::from_uuid(ws), ThreadId::from_uuid(id)))
        .collect())
}

/// Mute a thread. A muted thread never enters `needs you` again.
pub async fn set_muted(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    muted: bool,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set muted = $3, needs_you = case when $3 then false else needs_you end \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(muted)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Local delete. Never deletes at the provider.
pub async fn soft_delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[ThreadId],
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(ThreadId::as_uuid).collect();
    let result = sqlx::query(
        "update thread set deleted_at = $3, needs_you = false \
          where workspace_id = $1 and id = any($2) and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Attach a thread to a lead, moving it out of the unmatched folder.
///
/// `match_method` becomes `manual` when a human did it, which is the only value
/// the classifier and the agent treat as certain.
pub async fn attach_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    lead: LeadId,
    campaign: Option<CampaignId>,
    method: MatchMethod,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set \
             lead_id          = $3, \
             campaign_id      = coalesce($4, campaign_id), \
             folder           = 'primary', \
             match_method     = $5, \
             match_confidence = case when $5 = 'manual' then 'high' else match_confidence end \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(lead.as_uuid())
    .bind(campaign.map(|id| id.as_uuid()))
    .bind(method.as_str())
    .execute(conn)
    .await?;
    Ok(())
}

/// Set the mailbox a reply must be sent from, if the thread has none yet.
pub async fn set_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    mailbox: MailboxId,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set mailbox_id = $3 \
          where workspace_id = $1 and id = $2 and mailbox_id is null",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(mailbox.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

// ── Unmatched inbound ───────────────────────────────────────────────────────

/// One candidate the ladder scored but did not act on.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MatchCandidateRow {
    /// The unmatched thread.
    pub thread_id: ThreadId,
    /// 1 is the best guess.
    pub rank: i16,
    /// The lead we think it is.
    pub lead_id: Option<LeadId>,
    /// The campaign it would belong to.
    pub campaign_id: Option<CampaignId>,
    /// Which signal suggested it.
    pub signal: String,
    /// 0–1. Never presented as a probability, only as an ordering.
    pub score: f64,
    /// What the signal actually saw, so the operator can check the guess.
    pub evidence: serde_json::Value,
}

/// One scored guess about who an unmatched thread belongs to.
#[derive(Debug, Clone, PartialEq)]
pub struct MatchCandidate {
    /// The lead.
    pub lead_id: LeadId,
    /// The campaign it would belong to.
    pub campaign_id: Option<CampaignId>,
    /// Which signal suggested it.
    pub signal: String,
    /// 0–1.
    pub score: f64,
    /// What the signal saw.
    pub evidence: serde_json::Value,
}

/// Record the top guesses for an unmatched thread.
///
/// Replaces any previous set: a re-run of the ladder supersedes rather than
/// accumulates. At most five, which is the schema's `rank` bound.
pub async fn replace_match_candidates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    candidates: &[MatchCandidate],
) -> Result<(), DbError> {
    sqlx::query("delete from thread_match_candidate where workspace_id = $1 and thread_id = $2")
        .bind(workspace.as_uuid())
        .bind(thread.as_uuid())
        .execute(&mut *conn)
        .await?;
    for (index, candidate) in candidates.iter().take(5).enumerate() {
        let rank = i16::try_from(index.saturating_add(1)).unwrap_or(1);
        sqlx::query(
            "insert into thread_match_candidate \
                 (thread_id, rank, workspace_id, lead_id, campaign_id, signal, score, evidence) \
             values ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(thread.as_uuid())
        .bind(rank)
        .bind(workspace.as_uuid())
        .bind(candidate.lead_id.as_uuid())
        .bind(candidate.campaign_id.map(|id| id.as_uuid()))
        .bind(&candidate.signal)
        .bind(candidate.score.clamp(0.0, 1.0))
        .bind(&candidate.evidence)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The guesses for one unmatched thread, best first.
pub async fn match_candidates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<Vec<MatchCandidateRow>, DbError> {
    sqlx::query_as::<_, MatchCandidateRow>(
        "select thread_id, rank, lead_id, campaign_id, signal, score, evidence \
           from thread_match_candidate \
          where workspace_id = $1 and thread_id = $2 order by rank",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Drop the guesses once a thread is attached or dismissed.
pub async fn clear_match_candidates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<(), DbError> {
    sqlx::query("delete from thread_match_candidate where workspace_id = $1 and thread_id = $2")
        .bind(workspace.as_uuid())
        .bind(thread.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

// ── Notes ───────────────────────────────────────────────────────────────────

/// An internal note. Never leaves the instance.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ThreadNoteRow {
    /// Primary key.
    pub id: ThreadNoteId,
    /// The thread.
    pub thread_id: ThreadId,
    /// Who wrote it. `NULL` once that user is deleted; the note survives.
    pub author_user_id: Option<UserId>,
    /// The text.
    pub body: String,
    /// Users mentioned, who get a notification.
    pub mentions: Vec<Uuid>,
    /// When it was last edited.
    pub edited_at: Option<DateTime<Utc>>,
    /// When it was written.
    pub created_at: DateTime<Utc>,
}

/// Add a note and bump the thread's note counter.
pub async fn add_note(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    author: Option<UserId>,
    body: &str,
    mentions: &[UserId],
) -> Result<ThreadNoteId, DbError> {
    let id = ThreadNoteId::new();
    let mention_uuids: Vec<Uuid> = mentions.iter().map(UserId::as_uuid).collect();
    sqlx::query(
        "insert into thread_note (id, workspace_id, thread_id, author_user_id, body, mentions) \
         values ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(author.map(|user| user.as_uuid()))
    .bind(body)
    .bind(&mention_uuids)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "update thread set note_count = note_count + 1 where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(id)
}

/// A thread's notes, oldest first.
pub async fn list_notes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<Vec<ThreadNoteRow>, DbError> {
    sqlx::query_as::<_, ThreadNoteRow>(
        "select id, thread_id, author_user_id, body, mentions, edited_at, created_at \
           from thread_note \
          where workspace_id = $1 and thread_id = $2 and deleted_at is null \
          order by created_at",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Edit a note. Only its author may.
pub async fn edit_note(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ThreadNoteId,
    author: UserId,
    body: &str,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update thread_note set body = $4, edited_at = $5 \
          where workspace_id = $1 and id = $2 and author_user_id = $3 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(author.as_uuid())
    .bind(body)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Delete a note, and decrement the counter.
pub async fn delete_note(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ThreadNoteId,
    author: UserId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let deleted: Option<(Uuid,)> = sqlx::query_as(
        "update thread_note set deleted_at = $4 \
          where workspace_id = $1 and id = $2 and author_user_id = $3 and deleted_at is null \
      returning thread_id",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(author.as_uuid())
    .bind(at)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((thread_id,)) = deleted else {
        return Ok(false);
    };
    sqlx::query(
        "update thread set note_count = greatest(note_count - 1, 0) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(thread_id)
    .execute(conn)
    .await?;
    Ok(true)
}

// ── Classification ──────────────────────────────────────────────────────────

/// What the classifier decided. The `classification_outcome` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize, serde::Deserialize)]
#[sqlx(type_name = "classification_outcome", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum ClassificationOutcome {
    /// A label was applied.
    Labelled,
    /// The classifier declined. A first-class result, not a failure.
    Abstained,
    /// A human replaced the machine's answer. Permanent.
    Overridden,
}

/// One classification of one thread.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClassificationRow {
    /// Primary key.
    pub id: ClassificationId,
    /// The thread.
    pub thread_id: ThreadId,
    /// The inbound message it read.
    pub message_id: Option<MessageId>,
    /// Labelled, abstained or overridden.
    pub outcome: ClassificationOutcome,
    /// The label, `NULL` exactly when abstained.
    pub label_id: Option<LeadLabelId>,
    /// Self-reported model confidence. Never treated as calibrated.
    pub confidence: Option<f64>,
    /// `high`, `medium` or `low`.
    pub band: Option<String>,
    /// `deterministic`, `rule`, `model` or `human`.
    pub stage: String,
    /// The rule that decided, when one did.
    pub rule_id: Option<ClassificationRuleId>,
    /// The verbatim span the model claimed as evidence.
    pub evidence_span: Option<String>,
    /// Whether that span was actually found in the message.
    pub evidence_verified: bool,
    /// Why it declined.
    pub abstain_reason: Option<String>,
    /// Which model, when a model ran.
    pub model_id: Option<String>,
    /// When it was decided.
    pub created_at: DateTime<Utc>,
}

/// A classification to store.
#[derive(Debug, Clone)]
pub struct NewClassification {
    /// Minted before the insert.
    pub id: ClassificationId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The thread.
    pub thread_id: ThreadId,
    /// The inbound message and its partition key.
    pub message: Option<(MessageId, DateTime<Utc>)>,
    /// Outcome.
    pub outcome: ClassificationOutcome,
    /// Label, `None` exactly when abstaining.
    pub label_id: Option<LeadLabelId>,
    /// Model confidence.
    pub confidence: Option<f64>,
    /// Band.
    pub band: Option<String>,
    /// Which stage decided.
    pub stage: String,
    /// The rule, if a rule decided.
    pub rule_id: Option<ClassificationRuleId>,
    /// The claimed evidence span.
    pub evidence_span: Option<String>,
    /// Whether the span verified against the message body.
    pub evidence_verified: bool,
    /// One line of reasoning, for the Why panel.
    pub rationale: Option<String>,
    /// Why it abstained.
    pub abstain_reason: Option<String>,
    /// Provider name.
    pub model_provider: Option<String>,
    /// Model id.
    pub model_id: Option<String>,
    /// Prompt version.
    pub prompt_version: Option<String>,
    /// Hash of the workspace's classification settings.
    pub config_hash: Option<String>,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
    /// Wall time.
    pub latency_ms: Option<i32>,
}

/// Supersede the live classification and store a new one.
///
/// `classification_current_uidx` allows exactly one live row per thread, so the
/// supersede has to happen in the same transaction. Doing both in one function
/// is what stops a caller from forgetting.
pub async fn supersede_and_insert_classification(
    conn: &mut PgConnection,
    new: &NewClassification,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    // The unique index permits one live row. The self-reference can be
    // written only after its new target exists.
    let previous: Option<ClassificationId> = sqlx::query_scalar(
        "update classification set superseded_at = $3
          where workspace_id = $1 and thread_id = $2 and superseded_at is null returning id",
    )
    .bind(new.workspace_id.as_uuid())
    .bind(new.thread_id.as_uuid())
    .bind(at)
    .fetch_optional(&mut *conn)
    .await?;

    sqlx::query(
        "insert into classification \
             (id, workspace_id, thread_id, message_id, message_occurred_at, outcome, label_id, \
              confidence, band, stage, rule_id, evidence_span, evidence_verified, rationale, \
              abstain_reason, model_provider, model_id, prompt_version, config_hash, tokens_in, \
              tokens_out, cost_micros, latency_ms) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                 $18, $19, $20, $21, $22, $23)",
    )
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.thread_id.as_uuid())
    .bind(new.message.map(|(id, _)| id.as_uuid()))
    .bind(new.message.map(|(_, when)| when))
    .bind(new.outcome)
    .bind(new.label_id.map(|id| id.as_uuid()))
    .bind(new.confidence)
    .bind(new.band.as_deref())
    .bind(&new.stage)
    .bind(new.rule_id.map(|id| id.as_uuid()))
    .bind(new.evidence_span.as_deref())
    .bind(new.evidence_verified)
    .bind(new.rationale.as_deref())
    .bind(new.abstain_reason.as_deref())
    .bind(new.model_provider.as_deref())
    .bind(new.model_id.as_deref())
    .bind(new.prompt_version.as_deref())
    .bind(new.config_hash.as_deref())
    .bind(new.tokens_in)
    .bind(new.tokens_out)
    .bind(new.cost_micros)
    .bind(new.latency_ms)
    .execute(&mut *conn)
    .await?;
    if let Some(previous) = previous {
        sqlx::query(
            "update classification set superseded_by = $3 where workspace_id = $1 and id = $2",
        )
        .bind(new.workspace_id)
        .bind(previous)
        .bind(new.id)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// The live classification for a thread.
pub async fn current_classification(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<Option<ClassificationRow>, DbError> {
    sqlx::query_as::<_, ClassificationRow>(
        "select id, thread_id, message_id, outcome, label_id, confidence, band, stage, rule_id, \
                evidence_span, evidence_verified, abstain_reason, model_id, created_at \
           from classification \
          where workspace_id = $1 and thread_id = $2 and superseded_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Apply a label to the thread itself.
///
/// `set_by` is stored because it decides what may act on the label: an agent
/// may not send on a `medium`-band model label, and a pipeline stage moves only
/// on `human` or high-confidence input.
pub async fn set_label(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    label: Option<LeadLabelId>,
    set_by: &str,
    confidence: Option<f64>,
) -> Result<(), DbError> {
    sqlx::query(
        "update thread set label_id = $3, label_set_by = $4, label_confidence = $5 \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and ($4 = 'human' or label_set_by is distinct from 'human') \
            and ($4 <> 'ai' or label_set_by is distinct from 'rule')",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(label.map(|id| id.as_uuid()))
    .bind(set_by)
    .bind(confidence)
    .execute(&mut *conn)
    .await?;
    stamp_positive(conn, workspace, thread).await
}

/// Keep the positive reply of a campaign lead in step with the label of its thread.
///
/// The stamp takes the time of the reply, so a label that a person sets the next
/// day still counts on the day of the reply. A corrected label removes it.
async fn stamp_positive(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<(), DbError> {
    sqlx::query(
        "with wanted as ( \
             select cl.id, cl.first_positive_at as previous, \
                    case when l.polarity = 'positive' \
                         then coalesce(cl.first_positive_at, cl.first_replied_at, now()) end as stamp \
               from thread t \
               join campaign_lead cl on cl.workspace_id = t.workspace_id \
                    and cl.campaign_id = t.campaign_id and cl.lead_id = t.lead_id \
               left join lead_label l on l.workspace_id = t.workspace_id and l.id = t.label_id \
              where t.workspace_id = $1 and t.id = $2 \
         ), changed as ( \
             update campaign_lead cl set first_positive_at = wanted.stamp \
               from wanted \
              where cl.workspace_id = $1 and cl.id = wanted.id \
                and wanted.previous is distinct from wanted.stamp \
             returning coalesce(wanted.stamp, wanted.previous) as counted_at \
         ) \
         insert into rollup_dirty_day (workspace_id, day, marked_at, reason) \
         select distinct w.id, (c.counted_at at time zone w.timezone)::date, now(), 'late_event' \
           from changed c join workspace w on w.id = $1 \
         on conflict (workspace_id, day) do update \
            set processed_at = null, marked_at = excluded.marked_at, reason = excluded.reason",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a human's correction. Permanent, and never silently reverted.
#[allow(
    clippy::too_many_arguments,
    reason = "a correction records the thread, the row it overrode, both labels, \
              the outcome it replaced, the actor and the trigger phrase; every \
              one is independent and losing any of them loses the audit"
)]
pub async fn record_correction(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    classification: Option<ClassificationId>,
    from_label: Option<LeadLabelId>,
    to_label: LeadLabelId,
    from_outcome: Option<ClassificationOutcome>,
    by_user: Option<UserId>,
    trigger_phrase: Option<&str>,
    note: Option<&str>,
) -> Result<ClassificationCorrectionId, DbError> {
    let id = ClassificationCorrectionId::new();
    sqlx::query(
        "insert into classification_correction \
             (id, workspace_id, thread_id, classification_id, from_label_id, to_label_id, \
              from_outcome, corrected_by_user_id, trigger_phrase, note) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(classification.map(|value| value.as_uuid()))
    .bind(from_label.map(|value| value.as_uuid()))
    .bind(to_label.as_uuid())
    .bind(from_outcome)
    .bind(by_user.map(|value| value.as_uuid()))
    .bind(trigger_phrase)
    .bind(note)
    .execute(conn)
    .await?;
    Ok(id)
}

/// A trigger phrase corrected often enough to propose a rule.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RuleProposal {
    /// The phrase every one of those corrections shared.
    pub trigger_phrase: String,
    /// Where the corrections agreed the label should be.
    pub to_label_id: LeadLabelId,
    /// How many corrections. The proposal names this number; it is counted,
    /// never estimated.
    pub correction_count: i64,
}

/// Phrases corrected at least `threshold` times since `since`.
///
/// The proposal is offered to a human, who accepts or edits it. A rule the
/// operator did not accept never runs.
pub async fn rule_proposals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
    threshold: i64,
) -> Result<Vec<RuleProposal>, DbError> {
    sqlx::query_as::<_, RuleProposal>(
        "select lower(trigger_phrase) as trigger_phrase, to_label_id, \
                count(*) as correction_count \
           from classification_correction \
          where workspace_id = $1 and created_at >= $2 and trigger_phrase is not null \
            and proposed_rule_id is null \
          group by lower(trigger_phrase), to_label_id \
         having count(*) >= $3 \
          order by count(*) desc",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .bind(threshold)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One operator-owned deterministic rule. Outranks the model.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClassificationRuleRow {
    /// Primary key.
    pub id: ClassificationRuleId,
    /// What it is called.
    pub name: String,
    /// Whether it runs.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// `phrase`, `regex`, `header`, `sender_domain`, `sender_address`, `subject`.
    pub match_kind: String,
    /// The pattern.
    pub pattern: String,
    /// Whether case matters.
    pub case_sensitive: bool,
    /// Which part of the thread it reads.
    pub applies_to: String,
    /// The label it sets.
    pub label_id: Option<LeadLabelId>,
    /// What it does.
    pub action: String,
    /// Where it came from.
    pub source: String,
    /// How many corrections proposed it.
    pub proposed_from_count: i32,
    /// How many times it has fired.
    pub match_count: i32,
}

/// Every rule, in priority order.
pub async fn list_rules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    enabled_only: bool,
) -> Result<Vec<ClassificationRuleRow>, DbError> {
    sqlx::query_as::<_, ClassificationRuleRow>(
        "select id, name, enabled, priority, match_kind, pattern, case_sensitive, applies_to, \
                label_id, action, source, proposed_from_count, match_count \
           from classification_rule \
          where workspace_id = $1 and (not $2 or enabled) \
          order by priority, id",
    )
    .bind(workspace.as_uuid())
    .bind(enabled_only)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The fields a new rule needs.
#[derive(Debug, Clone)]
pub struct NewRule {
    /// Minted before the insert.
    pub id: ClassificationRuleId,
    /// What the operator called it.
    pub name: String,
    /// `phrase`, `regex`, `header`, `sender_domain`, `sender_address`, `subject`.
    pub match_kind: String,
    /// The pattern.
    pub pattern: String,
    /// `inbound`, `thread_subject` or `first_inbound`.
    pub applies_to: String,
    /// `set_label`, `abstain`, `suppress_from_needs_you`, `stop_sequence`,
    /// `never_agent`.
    pub action: String,
    /// The label, required when the action is `set_label`.
    pub label_id: Option<LeadLabelId>,
    /// `manual`, `proposed_from_corrections` or `shipped_default`.
    pub source: String,
    /// How many corrections proposed it, when it came from corrections.
    pub proposed_from_count: i32,
    /// Who accepted it. A rule nobody accepted never runs.
    pub created_by: Option<UserId>,
}

/// Create a rule.
pub async fn insert_rule(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    rule: &NewRule,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into classification_rule \
             (id, workspace_id, name, match_kind, pattern, applies_to, action, label_id, \
              source, proposed_from_count, created_by_user_id, accepted_by_user_id, accepted_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, now())",
    )
    .bind(rule.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(&rule.name)
    .bind(&rule.match_kind)
    .bind(&rule.pattern)
    .bind(&rule.applies_to)
    .bind(&rule.action)
    .bind(rule.label_id.map(|value| value.as_uuid()))
    .bind(&rule.source)
    .bind(rule.proposed_from_count)
    .bind(rule.created_by.map(|value| value.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// Enable or disable a rule.
pub async fn set_rule_enabled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ClassificationRuleId,
    enabled: bool,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update classification_rule set enabled = $3 where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(enabled)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Record that a rule fired.
pub async fn touch_rule(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ClassificationRuleId,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update classification_rule set match_count = match_count + 1, last_matched_at = $3 \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Agreement between the machine and the operator, per band.
///
/// The only honest way to state what a confidence band is worth: count the
/// times a human corrected a thread that band had labelled. Every number here
/// is measured on the operator's own data, and the UI must say so.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct BandAgreement {
    /// `high`, `medium` or `low`.
    pub band: String,
    /// Classifications in that band inside the window.
    pub classified: i64,
    /// How many a human corrected.
    pub corrected: i64,
}

/// Measure band agreement over a window.
pub async fn band_agreement(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<BandAgreement>, DbError> {
    sqlx::query_as::<_, BandAgreement>(
        "select c.band, count(*) as classified, count(cc.id) as corrected \
           from classification c \
           left join classification_correction cc on cc.classification_id = c.id \
          where c.workspace_id = $1 and c.created_at >= $2 and c.band is not null \
          group by c.band \
          order by c.band",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── Out of office ───────────────────────────────────────────────────────────

/// A detected auto-responder and what was done about it.
#[derive(Debug, Clone)]
pub struct NewOutOfOffice {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The thread the auto-reply arrived on.
    pub thread_id: ThreadId,
    /// The auto-reply itself.
    pub message: Option<(MessageId, DateTime<Utc>)>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// The campaign.
    pub campaign_id: Option<CampaignId>,
    /// The additive detection score.
    pub score: i32,
    /// `certain` at ≥ 100, `likely` in [60, 100).
    pub tier: String,
    /// Which signals fired, for the system card.
    pub signals: serde_json::Value,
    /// The parsed return date.
    pub return_on: Option<chrono::NaiveDate>,
    /// Where the date came from.
    pub return_parsed_from: Option<String>,
    /// Auto-replies from this thread in the last 24 hours.
    pub loop_count_24h: i32,
    /// What happened: rescheduled, deferred by default, or routed to a human.
    pub resolution: String,
    /// The send that was moved.
    pub rescheduled_send_id: Option<ScheduledSendId>,
    /// When the sequence resumes.
    pub resume_after: Option<DateTime<Utc>>,
}

/// Store an out-of-office decision.
pub async fn insert_out_of_office(
    conn: &mut PgConnection,
    record: &NewOutOfOffice,
) -> Result<OutOfOfficeId, DbError> {
    let id = OutOfOfficeId::new();
    sqlx::query(
        "insert into out_of_office \
             (id, workspace_id, thread_id, message_id, message_occurred_at, lead_id, mailbox_id, \
              campaign_id, score, tier, signals, return_on, return_parsed_from, no_return_date, \
              loop_count_24h, resolution, rescheduled_send_id, resume_after) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
    )
    .bind(id.as_uuid())
    .bind(record.workspace_id.as_uuid())
    .bind(record.thread_id.as_uuid())
    .bind(record.message.map(|(value, _)| value.as_uuid()))
    .bind(record.message.map(|(_, when)| when))
    .bind(record.lead_id.map(|value| value.as_uuid()))
    .bind(record.mailbox_id.map(|value| value.as_uuid()))
    .bind(record.campaign_id.map(|value| value.as_uuid()))
    .bind(record.score)
    .bind(&record.tier)
    .bind(&record.signals)
    .bind(record.return_on)
    .bind(record.return_parsed_from.as_deref())
    .bind(record.return_on.is_none())
    .bind(record.loop_count_24h)
    .bind(&record.resolution)
    .bind(record.rescheduled_send_id.map(|value| value.as_uuid()))
    .bind(record.resume_after)
    .execute(conn)
    .await?;
    Ok(id)
}

/// How many auto-replies this thread has produced in the last 24 hours.
///
/// Three is the loop threshold: past it, rescheduling stops, because two
/// autoresponders answering each other is a mail loop we would be driving.
pub async fn auto_reply_count_24h(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    now: DateTime<Utc>,
) -> Result<i32, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from out_of_office \
          where workspace_id = $1 and thread_id = $2 \
            and detected_at >= $3 - interval '24 hours'",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(now)
    .fetch_one(conn)
    .await?;
    Ok(i32::try_from(count).unwrap_or(i32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_strings_match_the_schema_check_constraints() {
        // Every one of these is a `check (… in (…))` in 0120/0121. A typo is a
        // constraint violation on a path that only runs in production.
        assert_eq!(ThreadFolder::Unmatched.as_str(), "unmatched");
        assert_eq!(ThreadStatus::Handled.as_str(), "handled");
        assert_eq!(MatchMethod::InReplyTo.as_str(), "in_reply_to");
        assert_eq!(
            MatchMethod::ProviderMessageId.as_str(),
            "provider_message_id"
        );
        assert_eq!(MatchConfidence::High.as_str(), "high");
    }

    #[test]
    fn every_inbox_view_round_trips_through_its_name() {
        for view in [
            InboxView::NeedsYou,
            InboxView::Mine,
            InboxView::Unassigned,
            InboxView::All,
            InboxView::Snoozed,
            InboxView::Unmatched,
            InboxView::Handled,
        ] {
            assert_eq!(InboxView::parse(view.as_str()), Some(view));
        }
        // An unknown view is rejected, not silently widened to `all`: showing
        // every thread when the caller asked for one rail is the kind of
        // failure that reads as data loss.
        assert_eq!(InboxView::parse("everything"), None);
    }

    #[test]
    fn needs_you_is_the_default_view() {
        assert_eq!(ThreadFilter::default().view, InboxView::NeedsYou);
    }

    #[test]
    fn the_list_predicate_names_the_workspace_before_anything_else() {
        // design-backend.md §6.5: the workspace predicate is written into the
        // SQL even though RLS would filter it anyway. Two mechanisms.
        assert!(LIST_PREDICATE.starts_with("t.workspace_id = $1"));
        assert!(LIST_PREDICATE.contains("t.deleted_at is null"));
    }

    #[test]
    fn the_unmatched_rail_excludes_threads_already_shown_in_needs_you() {
        // design-ux-flows §2.9.1: one home per thread. An unmatched thread
        // above the attach threshold is in `Needs you` and must be absent here.
        assert!(LIST_PREDICATE.contains("t.folder = 'unmatched' and not t.needs_you"));
    }

    #[test]
    fn no_filter_means_no_filter() {
        let filter = ThreadFilter::default();
        assert!(filter.label_array().is_none());
        assert!(filter.query.is_none());
    }
}
