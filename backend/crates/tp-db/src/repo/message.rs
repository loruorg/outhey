//! Queries and row structs for the `message` aggregate.
//!
//! # What this module is for
//!
//! Two jobs, and the second one is the interesting one.
//!
//! 1. Store inbound and outbound messages, their `Message-ID`s and their
//!    `References` chain, on a table partitioned by `occurred_at`.
//! 2. Answer the questions the **thread-reconstruction ladder** asks. Each rung
//!    of the ladder is one function here, and each returns the evidence it
//!    matched on so the thread row can record *why* it was attached. A wrong
//!    match must be a debuggable bug rather than a mystery
//!    (`0120_message_thread.sql`, `thread.match_method`).
//!
//! The ladder itself — which rung wins, and what happens when none do — is a
//! pure decision and lives in the service layer above.
//!
//! # Idempotency
//!
//! An IMAP sync is at-least-once by construction: a connection can drop after
//! the fetch and before the cursor is written. [`exists_by_provider_uid`] and
//! [`exists_by_mime_id`] are how ingestion stays idempotent without a lock.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, LeadId, MailboxId, MessageId, ScheduledSendId, SequenceVariantId, ThreadId,
    WorkspaceId,
};

use crate::error::DbError;

/// Inbound or outbound. The `message_direction` enum in the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, serde::Serialize, serde::Deserialize)]
#[sqlx(type_name = "message_direction", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum MessageDirection {
    /// A reply, an auto-reply, a bounce — anything that arrived.
    Inbound,
    /// Anything this instance put on the wire.
    Outbound,
}

/// Which `message_identifier.kind` a stored `Message-ID` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifierKind {
    /// We minted it on the way out.
    Minted,
    /// The provider replaced ours with its own on send. Without this rung a
    /// whole class of Exchange-hosted mailboxes silently loses threading.
    ProviderRewritten,
    /// Seen on an inbound message we stored.
    Observed,
    /// Seen inside an inbound `References` chain, for a message we do not have.
    Referenced,
}

impl IdentifierKind {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minted => "minted",
            Self::ProviderRewritten => "provider_rewritten",
            Self::Observed => "observed",
            Self::Referenced => "referenced",
        }
    }
}

/// A stored message.
///
/// Deliberately not every column: `search_tsv` is generated, and the raw MIME
/// lives in `message_raw` behind an explicit fetch, because a list query that
/// drags 200 KiB of raw per row is a list query that times out.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "these are independent facts about one message — attachments, auto-reply, \
              DSN, ARF, raw retention — not a state machine; collapsing them \
              into one enum would lose the combinations that actually occur, \
              such as a DSN that also carries an attachment"
)]
pub struct MessageRow {
    /// Primary key, with `occurred_at`.
    pub id: MessageId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Partition key: `sent_at` for outbound, `received_at` for inbound.
    pub occurred_at: DateTime<Utc>,
    /// The conversation, once reconstruction has attached one.
    pub thread_id: Option<ThreadId>,
    /// The mailbox that sent or received it.
    pub mailbox_id: Option<MailboxId>,
    /// Which way it went.
    pub direction: MessageDirection,
    /// `Message-ID`, verbatim, angle brackets included.
    pub mime_message_id: Option<String>,
    /// `In-Reply-To`, verbatim.
    pub in_reply_to: Option<String>,
    /// `References`, oldest first.
    pub reference_ids: Vec<String>,
    /// The provider's own id for this message, when it has one.
    pub provider_message_id: Option<String>,
    /// The provider's own conversation id, when it has one.
    pub provider_thread_id: Option<String>,
    /// IMAP UID inside `provider_folder`.
    pub provider_uid: Option<i64>,
    /// IMAP folder the UID belongs to.
    pub provider_folder: Option<String>,
    /// Subject, verbatim.
    pub subject: Option<String>,
    /// Subject with reply/forward prefixes stripped and whitespace folded.
    pub subject_normalised: Option<String>,
    /// Envelope sender, normalised to lowercase by the caller.
    pub from_email: String,
    /// Display name, when the header carried one.
    pub from_name: Option<String>,
    /// Explicit reply destination for the composer.
    pub reply_to_email: Option<String>,
    /// `To`.
    pub to_emails: Vec<String>,
    /// `Cc`.
    pub cc_emails: Vec<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// Sanitised HTML body.
    pub body_html: Option<String>,
    /// First 400 characters of the reply, quoted region removed.
    pub snippet: Option<String>,
    /// SHA-256 of the normalised quoted region — reconstruction rung 4.
    pub quoted_body_sha256: Option<Vec<u8>>,
    /// The selected headers reconstruction and auto-reply detection read.
    pub headers: serde_json::Value,
    /// Attachments present.
    pub has_attachments: bool,
    /// Scored as an auto-responder.
    pub is_auto_reply: bool,
    /// A delivery status notification.
    pub is_dsn: bool,
    /// An abuse report.
    pub is_arf: bool,
    /// The send this message came out of, for outbound.
    pub scheduled_send_id: Option<ScheduledSendId>,
    /// Campaign provenance. Survives campaign deletion as `NULL`.
    pub campaign_id: Option<CampaignId>,
    /// Sequence step, for outbound campaign mail.
    pub step_index: Option<i32>,
    /// A/Z variant, for outbound campaign mail.
    pub variant_id: Option<SequenceVariantId>,
    /// The lead. Becomes `NULL` on lead erasure; the message survives.
    pub lead_id: Option<LeadId>,
    /// When a human opened it in the inbox.
    pub read_at: Option<DateTime<Utc>>,
    /// Outbound send time.
    pub sent_at: Option<DateTime<Utc>>,
    /// Inbound receipt time.
    pub received_at: Option<DateTime<Utc>>,
    /// Whether `message_raw` still holds the bytes.
    pub raw_available: bool,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// The columns every message read selects.
macro_rules! message_columns {
    () => {
        "id, workspace_id, occurred_at, thread_id, mailbox_id, direction, mime_message_id, \
         in_reply_to, reference_ids, provider_message_id, provider_thread_id, provider_uid, \
         provider_folder, subject, subject_normalised, from_email, from_name, to_emails, \
         cc_emails, reply_to_email, body_text, body_html, snippet, quoted_body_sha256, headers, has_attachments, \
         is_auto_reply, is_dsn, is_arf, scheduled_send_id, campaign_id, step_index, variant_id, \
         lead_id, read_at, sent_at, received_at, raw_available, created_at"
    };
}

/// Everything needed to store one message.
///
/// A struct rather than forty positional arguments: two adjacent
/// `Option<String>` header fields swapped by accident would compile, and would
/// silently break threading for every message that took that path.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors the columns of `message`, whose flags are independent facts rather \
              than states of one machine"
)]
pub struct NewMessage {
    /// Minted by the caller before the insert, so the row and the job that
    /// references it are written in one transaction.
    pub id: MessageId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Partition key.
    pub occurred_at: DateTime<Utc>,
    /// Thread, when reconstruction has already run.
    pub thread_id: Option<ThreadId>,
    /// Mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// Direction.
    pub direction: MessageDirection,
    /// `Message-ID`.
    pub mime_message_id: Option<String>,
    /// `In-Reply-To`.
    pub in_reply_to: Option<String>,
    /// `References`, oldest first.
    pub reference_ids: Vec<String>,
    /// Provider message id.
    pub provider_message_id: Option<String>,
    /// Provider conversation id.
    pub provider_thread_id: Option<String>,
    /// IMAP UID.
    pub provider_uid: Option<i64>,
    /// IMAP folder.
    pub provider_folder: Option<String>,
    /// IMAP `UIDVALIDITY` at fetch time.
    pub uid_validity: Option<i64>,
    /// Subject.
    pub subject: Option<String>,
    /// Normalised subject.
    pub subject_normalised: Option<String>,
    /// Sender address.
    pub from_email: String,
    /// Sender display name.
    pub from_name: Option<String>,
    /// `To`.
    pub to_emails: Vec<String>,
    /// `Cc`.
    pub cc_emails: Vec<String>,
    /// `Reply-To`.
    pub reply_to_email: Option<String>,
    /// `Return-Path`, verbatim — `<>` is meaningful and is kept as written.
    pub return_path: Option<String>,
    /// Text body.
    pub body_text: Option<String>,
    /// Sanitised HTML body.
    pub body_html: Option<String>,
    /// Snippet, ≤ 400 characters.
    pub snippet: Option<String>,
    /// Quoted-region hash.
    pub quoted_body_sha256: Option<Vec<u8>>,
    /// Selected headers.
    pub headers: serde_json::Value,
    /// Size on the wire.
    pub size_bytes: Option<i32>,
    /// Attachments present.
    pub has_attachments: bool,
    /// Auto-responder.
    pub is_auto_reply: bool,
    /// DSN.
    pub is_dsn: bool,
    /// ARF.
    pub is_arf: bool,
    /// Originating send.
    pub scheduled_send_id: Option<ScheduledSendId>,
    /// Campaign provenance.
    pub campaign_id: Option<CampaignId>,
    /// Step provenance.
    pub step_index: Option<i32>,
    /// Variant provenance.
    pub variant_id: Option<SequenceVariantId>,
    /// Lead.
    pub lead_id: Option<LeadId>,
    /// Outbound send time.
    pub sent_at: Option<DateTime<Utc>>,
    /// Inbound receipt time.
    pub received_at: Option<DateTime<Utc>>,
    /// Whether raw bytes were stored.
    pub raw_available: bool,
}

impl NewMessage {
    /// An inbound message with the mandatory fields set and the rest empty.
    #[must_use]
    pub fn inbound(
        workspace_id: WorkspaceId,
        mailbox_id: MailboxId,
        from_email: impl Into<String>,
        received_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id: MessageId::new(),
            workspace_id,
            occurred_at: received_at,
            thread_id: None,
            mailbox_id: Some(mailbox_id),
            direction: MessageDirection::Inbound,
            mime_message_id: None,
            in_reply_to: None,
            reference_ids: Vec::new(),
            provider_message_id: None,
            provider_thread_id: None,
            provider_uid: None,
            provider_folder: None,
            uid_validity: None,
            subject: None,
            subject_normalised: None,
            from_email: from_email.into(),
            from_name: None,
            to_emails: Vec::new(),
            cc_emails: Vec::new(),
            reply_to_email: None,
            return_path: None,
            body_text: None,
            body_html: None,
            snippet: None,
            quoted_body_sha256: None,
            headers: serde_json::Value::Object(serde_json::Map::new()),
            size_bytes: None,
            has_attachments: false,
            is_auto_reply: false,
            is_dsn: false,
            is_arf: false,
            scheduled_send_id: None,
            campaign_id: None,
            step_index: None,
            variant_id: None,
            lead_id: None,
            sent_at: None,
            received_at: Some(received_at),
            raw_available: false,
        }
    }

    /// Every `Message-ID` this message points at, oldest ancestor first.
    ///
    /// `In-Reply-To` is appended last and deduplicated, because it is the
    /// strongest single hop and the ladder scores agreement by count.
    #[must_use]
    pub fn ancestor_ids(&self) -> Vec<String> {
        let mut ids = self.reference_ids.clone();
        if let Some(parent) = self.in_reply_to.as_ref()
            && !ids.iter().any(|id| id == parent)
        {
            ids.push(parent.clone());
        }
        ids
    }
}

/// Store one message.
///
/// The `message_direction_shape` check refuses an inbound row without
/// `received_at` and an outbound row without `sent_at`, so a caller that
/// forgets gets a [`DbError::Check`] rather than a row nothing can order.
pub async fn insert(conn: &mut PgConnection, message: &NewMessage) -> Result<(), DbError> {
    sqlx::query(
        "insert into message (\
             id, workspace_id, occurred_at, thread_id, mailbox_id, direction, mime_message_id, \
             in_reply_to, reference_ids, provider_message_id, provider_thread_id, provider_uid, \
             provider_folder, uid_validity, subject, subject_normalised, from_email, from_name, \
             to_emails, cc_emails, reply_to_email, return_path, body_text, body_html, snippet, \
             quoted_body_sha256, headers, size_bytes, has_attachments, is_auto_reply, is_dsn, \
             is_arf, scheduled_send_id, campaign_id, step_index, variant_id, lead_id, sent_at, \
             received_at, raw_available) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                 $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, \
                 $33, $34, $35, $36, $37, $38, $39, $40)",
    )
    .bind(message.id.as_uuid())
    .bind(message.workspace_id.as_uuid())
    .bind(message.occurred_at)
    .bind(message.thread_id.map(|id| id.as_uuid()))
    .bind(message.mailbox_id.map(|id| id.as_uuid()))
    .bind(message.direction)
    .bind(message.mime_message_id.as_deref())
    .bind(message.in_reply_to.as_deref())
    .bind(&message.reference_ids)
    .bind(message.provider_message_id.as_deref())
    .bind(message.provider_thread_id.as_deref())
    .bind(message.provider_uid)
    .bind(message.provider_folder.as_deref())
    .bind(message.uid_validity)
    .bind(message.subject.as_deref())
    .bind(message.subject_normalised.as_deref())
    .bind(&message.from_email)
    .bind(message.from_name.as_deref())
    .bind(&message.to_emails)
    .bind(&message.cc_emails)
    .bind(message.reply_to_email.as_deref())
    .bind(message.return_path.as_deref())
    .bind(message.body_text.as_deref())
    .bind(message.body_html.as_deref())
    .bind(message.snippet.as_deref())
    .bind(message.quoted_body_sha256.as_deref())
    .bind(&message.headers)
    .bind(message.size_bytes)
    .bind(message.has_attachments)
    .bind(message.is_auto_reply)
    .bind(message.is_dsn)
    .bind(message.is_arf)
    .bind(message.scheduled_send_id.map(|id| id.as_uuid()))
    .bind(message.campaign_id.map(|id| id.as_uuid()))
    .bind(message.step_index)
    .bind(message.variant_id.map(|id| id.as_uuid()))
    .bind(message.lead_id.map(|id| id.as_uuid()))
    .bind(message.sent_at)
    .bind(message.received_at)
    .bind(message.raw_available)
    .execute(conn)
    .await?;
    Ok(())
}

/// One message by id.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MessageId,
) -> Result<Option<MessageRow>, DbError> {
    sqlx::query_as::<_, MessageRow>(concat!(
        "select ",
        message_columns!(),
        " from message where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A thread's messages, oldest first — the thread pane.
///
/// Keyset on `occurred_at`: `after` is the last row of the previous page.
pub async fn list_for_thread(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    after: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<MessageRow>, DbError> {
    sqlx::query_as::<_, MessageRow>(concat!(
        "select ",
        message_columns!(),
        " from message \
          where workspace_id = $1 and thread_id = $2 \
            and ($3::timestamptz is null or occurred_at > $3) \
          order by occurred_at, id \
          limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(after)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The newest inbound message of a thread — what the classifier and the reply
/// agent act on.
pub async fn latest_inbound(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<Option<MessageRow>, DbError> {
    sqlx::query_as::<_, MessageRow>(concat!(
        "select ",
        message_columns!(),
        " from message \
          where workspace_id = $1 and thread_id = $2 and direction = 'inbound' \
          order by occurred_at desc \
          limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Attach a message to a thread after the fact.
///
/// Used when the unmatched queue is resolved by a human, and when a
/// late-arriving parent re-parents its orphans.
pub async fn attach_to_thread(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MessageId,
    occurred_at: DateTime<Utc>,
    thread: ThreadId,
    lead: Option<LeadId>,
    campaign: Option<CampaignId>,
) -> Result<(), DbError> {
    sqlx::query(
        "update message \
            set thread_id = $3, \
                lead_id = coalesce($4, lead_id), \
                campaign_id = coalesce($5, campaign_id) \
          where workspace_id = $1 and id = $2 and occurred_at = $6",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(thread.as_uuid())
    .bind(lead.map(|value| value.as_uuid()))
    .bind(campaign.map(|value| value.as_uuid()))
    .bind(occurred_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mark every unread inbound message in a thread as read, and report how many
/// changed. Idempotent: a second call reports zero.
pub async fn mark_thread_read(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update message set read_at = $3 \
          where workspace_id = $1 and thread_id = $2 \
            and direction = 'inbound' and read_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

// ── Idempotency probes ──────────────────────────────────────────────────────

/// Has this IMAP UID already been stored for this mailbox and folder?
///
/// `uid_validity` is part of the question: a mailbox whose `UIDVALIDITY`
/// changed has renumbered every UID, and treating an old UID as seen would
/// silently drop real mail.
pub async fn exists_by_provider_uid(
    conn: &mut PgConnection,
    mailbox: MailboxId,
    folder: &str,
    uid: i64,
    uid_validity: Option<i64>,
) -> Result<bool, DbError> {
    let found: Option<(bool,)> = sqlx::query_as(
        "select true from message \
          where mailbox_id = $1 and provider_folder = $2 and provider_uid = $3 \
            and ($4::bigint is null or uid_validity is null or uid_validity = $4) \
          limit 1",
    )
    .bind(mailbox.as_uuid())
    .bind(folder)
    .bind(uid)
    .bind(uid_validity)
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some())
}

/// Have we already stored a message with this `Message-ID`?
pub async fn exists_by_mime_id(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mime_message_id: &str,
) -> Result<bool, DbError> {
    let found: Option<(bool,)> = sqlx::query_as(
        "select true from message \
          where workspace_id = $1 and mime_message_id = $2 limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(mime_message_id)
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some())
}

// ── The reconstruction ladder ───────────────────────────────────────────────

/// A thread we found, and how many identifiers agreed on it.
///
/// One `In-Reply-To` hit is a match; three references converging on the same
/// thread is a match we can defend when somebody asks why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadMatch {
    /// The thread.
    pub thread_id: ThreadId,
    /// How many identifiers pointed at it.
    pub signals: i64,
}

/// **Rung 2** — any of these `Message-ID`s is one we know.
///
/// Covers `In-Reply-To` and the whole `References` chain in one query, and
/// looks in `message_identifier` rather than `message` so that a provider that
/// rewrote our `Message-ID` on send still resolves (kind `provider_rewritten`).
///
/// Returns the thread with the most agreeing identifiers.
pub async fn thread_by_mime_ids(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mime_ids: &[String],
) -> Result<Option<ThreadMatch>, DbError> {
    if mime_ids.is_empty() {
        return Ok(None);
    }
    let found: Option<(uuid::Uuid, i64)> = sqlx::query_as(
        "select thread_id, count(*) as signals \
           from message_identifier \
          where workspace_id = $1 and mime_message_id = any($2) and thread_id is not null \
          group by thread_id \
          order by signals desc, thread_id \
          limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(mime_ids)
    .fetch_optional(conn)
    .await?;
    Ok(found.map(|(thread_id, signals)| ThreadMatch {
        thread_id: ThreadId::from_uuid(thread_id),
        signals,
    }))
}

/// Campaign sends can have a wire ID before their first inbox thread exists.
/// The receiving mailbox and sender must agree with that send. A forwarded
/// reference alone cannot change another lead's enrollment.
pub async fn campaign_reply(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    sender: &str,
    references: &[String],
    parent: Option<&str>,
) -> Result<Option<(LeadId, CampaignId, bool)>, DbError> {
    let ids: Vec<&str> = references
        .iter()
        .rev()
        .take(100)
        .map(|value| value.trim().trim_matches(['<', '>']))
        .filter(|value| !value.is_empty())
        .collect();
    if ids.is_empty() {
        return Ok(None);
    }
    let parent = parent.map(|value| value.trim().trim_matches(['<', '>']));
    sqlx::query_as(
        "select s.lead_id, s.campaign_id, coalesce($5 = any(s.message_ids), false) as direct
         from scheduled_send s join lead l on l.workspace_id = s.workspace_id and l.id = s.lead_id
         where s.workspace_id = $1 and s.mailbox_id = $2 and l.email_normalized = $3
           and s.kind = 'campaign_step' and s.status = 'sent' and s.message_ids && $4::text[]
           and l.deleted_at is null
         order by direct desc, s.sent_at desc, s.id desc limit 1",
    )
    .bind(workspace)
    .bind(mailbox)
    .bind(sender)
    .bind(&ids)
    .bind(parent)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// **Rung 3** — the provider's own conversation id, within one mailbox.
///
/// Scoped to the mailbox because provider thread ids are only unique there.
pub async fn thread_by_provider_thread(
    conn: &mut PgConnection,
    mailbox: MailboxId,
    provider_thread_id: &str,
) -> Result<Option<ThreadId>, DbError> {
    let found: Option<(uuid::Uuid,)> = sqlx::query_as(
        "select id from thread \
          where mailbox_id = $1 and provider_thread_id = $2 and deleted_at is null limit 1",
    )
    .bind(mailbox.as_uuid())
    .bind(provider_thread_id)
    .fetch_optional(conn)
    .await?;
    Ok(found.map(|(id,)| ThreadId::from_uuid(id)))
}

/// **Rung 4** — the quoted region of the reply hashes to something we sent.
///
/// For the clients that drop `References` entirely. Only outbound messages are
/// candidates: matching an inbound quote would chain replies to each other.
pub async fn thread_by_quoted_hash(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    quoted_sha256: &[u8],
) -> Result<Option<ThreadId>, DbError> {
    let found: Option<(uuid::Uuid,)> = sqlx::query_as(
        "select thread_id from message \
          where workspace_id = $1 and quoted_body_sha256 = $2 \
            and direction = 'outbound' and thread_id is not null \
          order by occurred_at desc \
          limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(quoted_sha256)
    .fetch_optional(conn)
    .await?;
    Ok(found.map(|(id,)| ThreadId::from_uuid(id)))
}

/// What the weakest rung — "we sent this address something recently" — found.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AddressCandidate {
    /// The thread that outbound message belongs to.
    pub thread_id: Option<ThreadId>,
    /// The lead it was addressed to.
    pub lead_id: Option<LeadId>,
    /// The campaign it came from.
    pub campaign_id: Option<CampaignId>,
    /// The mailbox it went out of.
    pub mailbox_id: Option<MailboxId>,
    /// When we sent it. The service turns the age into a score, and refuses to
    /// auto-attach beyond its configured window.
    pub occurred_at: DateTime<Utc>,
    /// Normalised subject of that outbound message, for a second signal.
    pub subject_normalised: Option<String>,
}

/// **Rung 5** — the most recent outbound messages to this address.
///
/// The weakest rung by a distance, which is why it returns candidates rather
/// than a match: the service scores them and, below its threshold, writes them
/// into `thread_match_candidate` for a human instead of guessing.
pub async fn recent_outbound_to_address(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    email_normalised: &str,
    since: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<AddressCandidate>, DbError> {
    sqlx::query_as::<_, AddressCandidate>(
        "select thread_id, lead_id, campaign_id, mailbox_id, occurred_at, subject_normalised \
           from message \
          where workspace_id = $1 and direction = 'outbound' \
            and occurred_at >= $3 and $2 = any(to_emails) \
          order by occurred_at desc \
          limit $4",
    )
    .bind(workspace.as_uuid())
    .bind(email_normalised)
    .bind(since)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── Identifiers and the References ladder ───────────────────────────────────

/// Record one `Message-ID` we know about.
///
/// Return false when another worker already committed this inbound message.
/// Its enclosing transaction owns the inbox row, counters and reply jobs.
pub async fn record_identifier(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mime_message_id: &str,
    kind: IdentifierKind,
    message: Option<(MessageId, DateTime<Utc>)>,
    thread: Option<ThreadId>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "insert into message_identifier \
             (workspace_id, mime_message_id, kind, message_id, message_occurred_at, thread_id) \
         values ($1, $2, $3, $4, $5, $6) \
         on conflict (workspace_id, mime_message_id, kind) do update \
             set thread_id  = coalesce(excluded.thread_id, message_identifier.thread_id), \
                 message_id = coalesce(excluded.message_id, message_identifier.message_id), \
                 message_occurred_at = coalesce(excluded.message_occurred_at, \
                                                message_identifier.message_occurred_at)
              where excluded.kind <> 'observed'",
    )
    .bind(workspace.as_uuid())
    .bind(mime_message_id)
    .bind(kind.as_str())
    .bind(message.map(|(id, _)| id.as_uuid()))
    .bind(message.map(|(_, at)| at))
    .bind(thread.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Point every identifier that resolved to nothing at a thread.
///
/// Called when an unmatched thread is attached by a human: the ids we recorded
/// as `referenced` become resolvable, so the *next* reply in the chain matches
/// on rung 2 instead of falling to the unmatched queue again.
pub async fn resolve_identifiers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mime_ids: &[String],
    thread: ThreadId,
) -> Result<u64, DbError> {
    if mime_ids.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "update message_identifier set thread_id = $3 \
          where workspace_id = $1 and mime_message_id = any($2) and thread_id is null",
    )
    .bind(workspace.as_uuid())
    .bind(mime_ids)
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Store the `References` ladder, one row per hop.
///
/// Position 0 is the oldest ancestor. `is_in_reply_to` marks the hop that came
/// from `In-Reply-To` rather than from `References`, because they disagree
/// often enough to matter and the disagreement is evidence.
pub async fn record_references(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    child: MessageId,
    child_occurred_at: DateTime<Utc>,
    references: &[String],
    in_reply_to: Option<&str>,
) -> Result<(), DbError> {
    for (index, parent) in references.iter().enumerate() {
        let position = i32::try_from(index).unwrap_or(i32::MAX);
        let is_in_reply_to = in_reply_to.is_some_and(|value| value == parent.as_str());
        sqlx::query(
            "insert into message_reference \
                 (workspace_id, child_message_id, child_occurred_at, position, \
                  parent_mime_message_id, is_in_reply_to, resolved_message_id) \
             values ($1, $2, $3, $4, $5, $6, \
                     (select id from message \
                       where workspace_id = $1 and mime_message_id = $5 limit 1)) \
             on conflict (child_message_id, position) do nothing",
        )
        .bind(workspace.as_uuid())
        .bind(child.as_uuid())
        .bind(child_occurred_at)
        .bind(position)
        .bind(parent)
        .bind(is_in_reply_to)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Resolve the orphaned references that were waiting for this message.
///
/// A parent can arrive after its child — IMAP folders are not ordered by
/// conversation. Returns the messages that just found their parent, so the
/// caller can re-run reconstruction on them.
pub async fn resolve_reference_parents(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    parent_mime_message_id: &str,
    parent: MessageId,
) -> Result<Vec<(MessageId, DateTime<Utc>)>, DbError> {
    let rows: Vec<(uuid::Uuid, DateTime<Utc>)> = sqlx::query_as(
        "update message_reference set resolved_message_id = $3 \
          where workspace_id = $1 and parent_mime_message_id = $2 and resolved_message_id is null \
      returning child_message_id, child_occurred_at",
    )
    .bind(workspace.as_uuid())
    .bind(parent_mime_message_id)
    .bind(parent.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at)| (MessageId::from_uuid(id), at))
        .collect())
}

/// Store the raw MIME bytes alongside the message.
///
/// `capture_class` decides retention: `failure`, `dsn`, `arf` and `complaint`
/// are evidence and are kept; `sample` is a bounded share of ordinary mail.
pub async fn store_raw(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    message: MessageId,
    occurred_at: DateTime<Utc>,
    raw: &[u8],
    sha256: &[u8],
    capture_class: &str,
    retain_until: Option<DateTime<Utc>>,
) -> Result<(), DbError> {
    let byte_size = i32::try_from(raw.len()).unwrap_or(i32::MAX);
    sqlx::query(
        "insert into message_raw \
             (message_id, occurred_at, workspace_id, raw, byte_size, sha256, capture_class, \
              retain_until) \
         values ($1, $2, $3, $4, $5, $6, $7, $8) \
         on conflict (message_id, occurred_at) do nothing",
    )
    .bind(message.as_uuid())
    .bind(occurred_at)
    .bind(workspace.as_uuid())
    .bind(raw)
    .bind(byte_size)
    .bind(sha256)
    .bind(capture_class)
    .bind(retain_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// The stored MIME for one message, when retention has not purged it.
///
/// The second element is `purged_at`, which is how the API tells "no raw was
/// captured" (`404`) from "the bytes were dropped by retention" (`410`).
pub async fn find_raw(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    message: MessageId,
) -> Result<Option<(Option<Vec<u8>>, Option<DateTime<Utc>>)>, DbError> {
    let found: Option<(Option<Vec<u8>>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "select raw, purged_at from message_raw where workspace_id = $1 and message_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(message.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_kinds_match_the_check_constraint() {
        // 0120_message_thread.sql restricts message_identifier.kind to exactly
        // these four. A typo here is a check violation on every ingest.
        assert_eq!(IdentifierKind::Minted.as_str(), "minted");
        assert_eq!(
            IdentifierKind::ProviderRewritten.as_str(),
            "provider_rewritten"
        );
        assert_eq!(IdentifierKind::Observed.as_str(), "observed");
        assert_eq!(IdentifierKind::Referenced.as_str(), "referenced");
    }

    #[test]
    fn an_inbound_draft_sets_the_partition_key_from_the_receipt_time() {
        let at = DateTime::parse_from_rfc3339("2026-03-04T10:11:12Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        let message = NewMessage::inbound(
            WorkspaceId::new(),
            MailboxId::new(),
            "jo@target.example",
            at,
        );
        // message_direction_shape requires received_at on every inbound row,
        // and occurred_at is the partition key the thread pane orders on.
        assert_eq!(message.occurred_at, at);
        assert_eq!(message.received_at, Some(at));
        assert_eq!(message.sent_at, None);
        assert_eq!(message.direction, MessageDirection::Inbound);
    }

    #[test]
    fn ancestors_are_the_references_chain_with_in_reply_to_last_and_deduplicated() {
        let at = DateTime::parse_from_rfc3339("2026-03-04T10:11:12Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        let mut message = NewMessage::inbound(
            WorkspaceId::new(),
            MailboxId::new(),
            "jo@target.example",
            at,
        );
        message.reference_ids = vec!["<a@x>".to_owned(), "<b@x>".to_owned()];
        message.in_reply_to = Some("<b@x>".to_owned());
        assert_eq!(message.ancestor_ids(), vec!["<a@x>", "<b@x>"]);

        message.in_reply_to = Some("<c@x>".to_owned());
        assert_eq!(message.ancestor_ids(), vec!["<a@x>", "<b@x>", "<c@x>"]);
    }
}
