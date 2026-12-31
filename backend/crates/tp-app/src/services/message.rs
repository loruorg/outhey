//! Message retrieval, delivery evidence, and composing a one-off send.
//!
//! # The delivery evidence is the point
//!
//! Every hosted competitor answers "why did this not arrive?" with a word:
//! *bounced*. This product stores the whole chain and this module is what hands
//! it back:
//!
//! - the **verbatim SMTP transcript** of the attempt — every command, every
//!   response line, the negotiated TLS parameters and what the receiver
//!   advertised in its `EHLO`;
//! - the **primary reply code** and the **RFC 3463 enhanced status code**, with
//!   the registry's own gloss for that code where one is registered;
//! - **our** classification (`hard`, `soft`, `policy`, `reputation`, `content`,
//!   `unknown`) *and the arm of the classifier that produced it*, so an argument
//!   about a misclassification is a lookup rather than an opinion;
//! - how the DSN was **correlated** back to the send, and how confident that
//!   correlation is — because a bounce attributed to the wrong send is worse
//!   than an unattributed one.
//!
//! Self-hosting is what makes this possible: the bytes never leave the
//! operator's database, so there is no reason to withhold them.
//!
//! ## Credentials, and why redaction is verified on the way out
//!
//! `AUTH` arguments are redacted **at capture**, inside `tp_mail`'s recorder,
//! never at display — direct SQL access to your own instance is a feature of
//! this product, so a redaction that only existed in the renderer would be
//! theatre. [`MessageService::delivery`] nevertheless re-checks every stored
//! exchange before returning it. If anything in a transcript still looks like a
//! credential, the transcript is **withheld** and the response says so
//! (`transcript_state: "withheld_unredacted"`). A capture-side regression then
//! costs an operator one confusing panel instead of leaking a mailbox password
//! to everyone holding `inbox:read`.
//!
//! # Composing
//!
//! [`MessageService::compose`] writes the outbox pair — one `scheduled_send`
//! (the transmission plan, its claim fence and its attempt budget) and one
//! `scheduled_message` (the body, the recipients, the attachments) — inside a
//! single transaction. An immediate send is scheduled [`UNDO_WINDOW`] into the
//! future rather than "now", which is what makes the undo window real: cancel
//! within it and nothing was ever put on the wire.
//!
//! The worker resolves the body again after it claims the plan. A queued job
//! must never hold the text of a superseded draft.

use chrono::{DateTime, Duration, Utc};
use sqlx::PgConnection;
use tp_db::repo::analytics::{
    AttemptRow, BounceRow, MessageTimeline, TimelineEvent, TranscriptRow,
};
use tp_db::repo::message::{MessageDirection, MessageRow};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::ids::{
    CampaignId, FileId, LeadId, MailboxId, MessageId, ScheduledMessageId, ScheduledSendId,
    SequenceVariantId, ThreadId, UserId, WorkspaceId,
};
use tp_domain::smtp::status::EnhancedStatus;

use crate::AppCtx;

/// How long an immediate send waits before it becomes eligible.
///
/// The send is *planned* at `now + UNDO_WINDOW`, so `DELETE
/// /scheduled_messages/{id}` inside the window cancels a message that was never
/// transmitted. An "undo" that recalls something already on the wire is a lie;
/// this one is arithmetic.
pub const UNDO_WINDOW: Duration = Duration::seconds(10);

/// Largest `body_html` accepted, in bytes (design-api.md §4.15.1).
pub const MAX_BODY_BYTES: usize = 512 * 1024;

/// Largest `to` list (`scheduled_message_to_emails` check).
pub const MAX_TO: usize = 50;

/// Largest `cc` or `bcc` list.
pub const MAX_CC: usize = 20;

/// Largest attachment set.
pub const MAX_ATTACHMENTS: usize = 10;

/// How far ahead a `send_at` may be scheduled.
pub const MAX_SCHEDULE_DAYS: i64 = 60;

/// How far ahead a `send_at` must be.
pub const MIN_SCHEDULE_SECONDS: i64 = 60;

/// Everything this module can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MessageError {
    /// Persistence failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// No such message, thread or scheduled message in this workspace.
    #[error("not found")]
    NotFound,
    /// The thread has no originating mailbox, so there is no address to reply
    /// from. Replying from a different address than the one that mailed the
    /// prospect breaks the conversation for them and breaks alignment for their
    /// provider, so this is an error rather than a fallback.
    #[error("this thread has no originating mailbox, so there is no address to reply from")]
    NoOriginatingMailbox,
    /// The named mailbox is not in this workspace, or was removed.
    #[error("no such mailbox in this workspace")]
    UnknownMailbox,
    /// One of the named attachments is not a file in this workspace.
    #[error("attachment {0} is not a file in this workspace")]
    UnknownAttachment(FileId),
    /// The named lead is not in this workspace.
    #[error("no such lead in this workspace")]
    UnknownLead,
    /// A recipient is on the suppression list. Sending anyway is not an option
    /// this API offers.
    #[error("{email} is suppressed ({reason}); it may not be contacted")]
    Suppressed {
        /// The address that is suppressed.
        email: String,
        /// Why it is on the list.
        reason: String,
    },
    /// A field failed validation.
    #[error("{message}")]
    Invalid {
        /// JSON Pointer to the offending field, without the leading slash.
        field: String,
        /// What is wrong, in a sentence.
        message: String,
    },
    /// The scheduled message has already gone, or was already cancelled.
    #[error("that message is no longer pending; it is {status}")]
    NoLongerPending {
        /// The `scheduled_send.status` that makes it final.
        status: String,
    },
    /// The suppression gate itself failed.
    #[error(transparent)]
    Suppression(#[from] crate::services::suppression::SuppressionError),
}

impl MessageError {
    /// A field rejection.
    fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            field: field.into(),
            message: message.into(),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Views
// ═════════════════════════════════════════════════════════════════════════════

/// One attachment of a stored message.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct AttachmentRow {
    /// Primary key, with `occurred_at`.
    pub id: uuid::Uuid,
    /// The name a download is served under.
    pub filename: String,
    /// Its media type.
    pub content_type: String,
    /// Size on the wire.
    pub byte_size: i32,
    /// `Content-ID`, for an inline part.
    pub content_id: Option<String>,
    /// Referenced from the body rather than listed as an attachment.
    pub inline: bool,
    /// Virus-scan state: `not_scanned`, `clean`, `infected`, `error` or
    /// `skipped_too_large`. Rendered rather than hidden — "not scanned" is a
    /// fact a reader is entitled to.
    pub scan_result: Option<String>,
    /// Set once retention has dropped the bytes.
    pub purged_at: Option<DateTime<Utc>>,
}

/// A message with everything that is known about where it came from.
#[derive(Debug, Clone)]
pub struct MessageDetail {
    /// The stored row.
    pub message: MessageRow,
    /// Its attachments, inline parts included.
    pub attachments: Vec<AttachmentRow>,
    /// The raw MIME, when the caller asked for it and it is still retained.
    pub raw: Option<Vec<u8>>,
    /// Why `raw` is absent: `captured`, `not_requested`, `never_captured` or
    /// `purged`.
    pub raw_state: &'static str,
    /// When retention dropped the raw bytes, if it did.
    pub raw_purged_at: Option<DateTime<Utc>>,
}

/// What a raw-MIME fetch found.
#[derive(Debug, Clone)]
pub enum RawMime {
    /// The bytes, verbatim as they arrived or as they went out.
    Bytes(Vec<u8>),
    /// A capture existed and retention dropped it. `410`, not `404` — "the
    /// bytes were deleted on this date" is a different fact from "there were
    /// never any", and the two must not render the same way.
    Purged(DateTime<Utc>),
    /// No raw was ever captured for this message. Capture is asymmetric by
    /// design: failures, DSNs and abuse reports are kept, ordinary mail is
    /// sampled.
    NeverCaptured,
}

/// An RFC 3463 enhanced status code, decoded.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EnhancedStatusView {
    /// The code as written, `class.subject.detail`.
    pub code: String,
    /// `success`, `transient` or `permanent`.
    pub class: &'static str,
    /// A 4.x.x code: the receiver may accept it later.
    pub transient: bool,
    /// A 5.x.x code: it will not.
    pub permanent: bool,
    /// The registry's own gloss, when this code is one we carry. `null` for a
    /// code we have never seen, which is the honest answer — inventing a
    /// meaning for an unregistered code is worse than saying nothing.
    pub registry_meaning: Option<String>,
    /// Which registry the gloss came from.
    pub registry: &'static str,
}

impl EnhancedStatusView {
    /// Decode a stored code. `None` when the column is null or unparseable.
    #[must_use]
    pub fn parse(code: Option<&str>) -> Option<Self> {
        let raw = code?.trim();
        let status: EnhancedStatus = raw.parse().ok()?;
        Some(Self {
            code: status.to_string(),
            class: if status.is_permanent() {
                "permanent"
            } else if status.is_transient() {
                "transient"
            } else {
                "success"
            },
            transient: status.is_transient(),
            permanent: status.is_permanent(),
            registry_meaning: status.meaning().map(str::to_owned),
            registry: "RFC 3463, extended by RFC 5248 and RFC 7372",
        })
    }
}

/// Why a transcript is or is not in the response.
///
/// Four distinct facts that a single `null` would flatten into one, and the
/// flattening is what makes a diagnostics panel useless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptState {
    /// The conversation is here, verbatim.
    Captured,
    /// This attempt was never recorded. Capture is asymmetric: failures and
    /// deferrals are always kept, successes are sampled.
    NeverCaptured,
    /// It was recorded and the retention pass dropped it.
    Purged,
    /// It was recorded, it is still here, and it did **not** pass the
    /// credential re-check on the way out. Withheld deliberately. This is a bug
    /// in the capture path and it should be reported.
    WithheldUnredacted,
}

/// One transmission attempt with its evidence.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AttemptEvidence {
    /// The attempt itself: transport, DKIM, timings, outcome, SMTP facts.
    #[serde(flatten)]
    pub attempt: AttemptRow,
    /// `smtp_enhanced`, decoded against the registry.
    pub enhanced: Option<EnhancedStatusView>,
    /// Why the response says what it says about the transcript.
    pub transcript_state: TranscriptState,
    /// The conversation, when [`TranscriptState::Captured`].
    pub transcript: Option<TranscriptRow>,
    /// The transcript's final enhanced code, decoded.
    pub transcript_enhanced: Option<EnhancedStatusView>,
}

/// One classified failure with its DSN evidence and our reasoning.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BounceEvidence {
    /// The bounce row: class, codes, diagnostic text, correlation.
    #[serde(flatten)]
    pub bounce: BounceRow,
    /// `enhanced_code`, decoded against the registry.
    pub enhanced: Option<EnhancedStatusView>,
    /// **Why we classified it that way**, as a sentence built from the stored
    /// facts rather than from a lookup table in a UI somewhere.
    pub classification_reason: String,
    /// Whether the address was suppressed as a result, and why that follows.
    pub suppression_reason: String,
}

/// One dated step of a message's life.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TimelineStage {
    /// When it happened.
    pub at: DateTime<Utc>,
    /// `queued`, `attempted`, `accepted`, `rejected`, `deferred`, `delivered`,
    /// `bounced`, `replied`, `received`, …
    pub stage: String,
    /// The one-line account of that step.
    pub detail: String,
}

/// The head of the plan a message came out of.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlanFacts {
    /// The outbox row.
    pub scheduled_send_id: ScheduledSendId,
    /// Its current status.
    pub status: String,
    /// When it was planned for.
    pub scheduled_for: DateTime<Utc>,
    /// The campaign, when it is a campaign step.
    pub campaign_id: Option<CampaignId>,
    /// The step ordinal.
    pub step_index: Option<i32>,
    /// The mailbox it was planned from.
    pub mailbox_id: MailboxId,
    /// The lead.
    pub lead_id: Option<LeadId>,
}

/// Everything known about one message's delivery.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeliveryEvidence {
    /// The message this is about.
    pub message_id: MessageId,
    /// `inbound` or `outbound`.
    pub direction: &'static str,
    /// The single word for where it got to.
    pub state: &'static str,
    /// Why we say that, naming the row that decided it.
    pub state_reason: String,
    /// The plan it came out of, when it came out of one.
    pub plan: Option<PlanFacts>,
    /// Attempts, oldest first, each with its transcript.
    pub attempts: Vec<AttemptEvidence>,
    /// Engagement and delivery events, oldest first.
    pub events: Vec<TimelineEvent>,
    /// Bounces correlated to this message, oldest first.
    pub bounces: Vec<BounceEvidence>,
    /// When a human reply landed in the same thread after this message.
    pub replied_at: Option<DateTime<Utc>>,
    /// The stages, oldest first: queued → attempted → delivered / bounced /
    /// replied.
    pub timeline: Vec<TimelineStage>,
    /// Provenance for a campaign send.
    pub provenance: Provenance,
}

/// Where a message came from, for the panel that has to explain it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Provenance {
    /// The conversation.
    pub thread_id: Option<ThreadId>,
    /// The campaign. Survives campaign deletion as `null`.
    pub campaign_id: Option<CampaignId>,
    /// The sequence step.
    pub step_index: Option<i32>,
    /// The A/Z variant drawn at plan time.
    pub variant_id: Option<SequenceVariantId>,
    /// The lead. Becomes `null` on erasure; the message survives.
    pub lead_id: Option<LeadId>,
    /// The mailbox.
    pub mailbox_id: Option<MailboxId>,
    /// `Message-ID`, verbatim.
    pub mime_message_id: Option<String>,
    /// The provider's own id, when it rewrote ours on submission.
    pub provider_message_id: Option<String>,
    /// The provider's conversation id.
    pub provider_thread_id: Option<String>,
    /// IMAP folder the message was read from.
    pub provider_folder: Option<String>,
}

// ═════════════════════════════════════════════════════════════════════════════
// Composing
// ═════════════════════════════════════════════════════════════════════════════

/// What kind of transmission is being composed.
///
/// The variants map onto `scheduled_send.kind`, whose check constraint permits
/// exactly these for human-composed mail. `reply` and `forward` carry a thread
/// because `scheduled_send_reply_shape` requires one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeKind {
    /// A fresh message to an address, in no existing conversation.
    Manual,
    /// A reply into an existing thread.
    Reply(ThreadId),
    /// A forward of an existing thread to somebody else.
    Forward(ThreadId),
}

impl ComposeKind {
    /// The `scheduled_send.kind` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Reply(_) => "reply",
            Self::Forward(_) => "forward",
        }
    }

    /// The thread, when there is one.
    #[must_use]
    pub const fn thread(self) -> Option<ThreadId> {
        match self {
            Self::Manual => None,
            Self::Reply(id) | Self::Forward(id) => Some(id),
        }
    }
}

/// A message to compose.
#[derive(Debug, Clone)]
pub struct Compose {
    /// Manual, reply or forward.
    pub kind: ComposeKind,
    /// The mailbox to send from. For a reply this defaults to the thread's own
    /// mailbox and overriding it earns a warning.
    pub mailbox_id: Option<MailboxId>,
    /// Recipients. 1–50.
    pub to: Vec<String>,
    /// Carbon copies. ≤ 20.
    pub cc: Vec<String>,
    /// Blind copies. ≤ 20.
    pub bcc: Vec<String>,
    /// Subject. Absent on a reply continues the thread's subject.
    pub subject: Option<String>,
    /// The body. Sanitised before it is stored.
    pub body_html: String,
    /// Plain-text alternative. Derived from the HTML when absent.
    pub body_text: Option<String>,
    /// Files to attach. ≤ 10.
    pub attachment_file_ids: Vec<FileId>,
    /// The lead this is about.
    pub lead_id: Option<LeadId>,
    /// When to send. Absent = as soon as the undo window closes.
    pub send_at: Option<DateTime<Utc>>,
    /// The human who composed it.
    pub composed_by_user_id: Option<UserId>,
}

/// One pending outbound message.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct ScheduledMessageRow {
    /// Primary key.
    pub id: ScheduledMessageId,
    /// Current transmission state from the send plan.
    pub delivery_status: String,
    /// The outbox row that will transmit it.
    pub scheduled_send_id: ScheduledSendId,
    /// The conversation, for a reply or forward.
    pub thread_id: Option<ThreadId>,
    /// The mailbox it goes out of.
    pub mailbox_id: MailboxId,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The inbound message being answered.
    pub in_reply_to_message_id: Option<uuid::Uuid>,
    /// Recipients.
    pub to_emails: Vec<String>,
    /// Carbon copies.
    pub cc_emails: Vec<String>,
    /// Blind copies.
    pub bcc_emails: Vec<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Sanitised HTML body.
    pub body_html: String,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// Attached files.
    pub attachment_file_ids: Vec<uuid::Uuid>,
    /// `human`, `agent` or `automation`.
    pub source: String,
    /// When it becomes eligible.
    pub send_at: DateTime<Utc>,
    /// Until when it can still be recalled.
    pub undo_until: Option<DateTime<Utc>>,
    /// When it was cancelled.
    pub cancelled_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The columns every scheduled-message read selects.
macro_rules! scheduled_columns {
    () => {
        "id, scheduled_send_id, thread_id, mailbox_id, lead_id, in_reply_to_message_id, \
         to_emails, cc_emails, bcc_emails, subject, body_html, body_text, attachment_file_ids, \
         source, send_at, undo_until, cancelled_at, created_at, updated_at"
    };
}

/// What composing produced.
#[derive(Debug, Clone)]
pub struct Composed {
    /// The queued message.
    pub message: ScheduledMessageRow,
    /// Non-fatal notes the caller must show. A reply sent from a mailbox other
    /// than the thread's own starts a genuinely new conversation at the
    /// recipient, and silence about that is how thread continuity gets broken
    /// without anybody noticing.
    pub warnings: Vec<String>,
}

// ═════════════════════════════════════════════════════════════════════════════
// The service
// ═════════════════════════════════════════════════════════════════════════════

/// Reads and composes messages.
#[derive(Debug, Clone)]
pub struct MessageService {
    ctx: AppCtx,
}

impl MessageService {
    /// Build one.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock. Never `Utc::now()` — a test that cannot move time cannot test
    /// a scheduler.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── reads ───────────────────────────────────────────────────────────────

    /// One message, with its attachments and optionally its raw MIME.
    pub async fn get(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MessageId,
        include_raw: bool,
    ) -> Result<MessageDetail, MessageError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let message = tp_db::repo::message::find(&mut conn, workspace, id)
            .await?
            .ok_or(MessageError::NotFound)?;
        let attachments = attachments_for(&mut conn, workspace, id).await?;

        let (raw, raw_state, raw_purged_at) = if include_raw {
            match raw_for(&mut conn, workspace, id).await? {
                RawMime::Bytes(bytes) => (Some(bytes), "captured", None),
                RawMime::Purged(at) => (None, "purged", Some(at)),
                RawMime::NeverCaptured => (None, "never_captured", None),
            }
        } else {
            (None, "not_requested", None)
        };

        Ok(MessageDetail {
            message,
            attachments,
            raw,
            raw_state,
            raw_purged_at,
        })
    }

    /// The stored MIME for one message.
    ///
    /// The message must exist first: a raw fetch for a message that is not in
    /// this workspace is a `404` about the message, not a `404` about the bytes.
    pub async fn raw(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MessageId,
    ) -> Result<RawMime, MessageError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        if tp_db::repo::message::find(&mut conn, workspace, id)
            .await?
            .is_none()
        {
            return Err(MessageError::NotFound);
        }
        raw_for(&mut conn, workspace, id).await
    }

    /// **The delivery evidence.** Everything known about where one message got
    /// to and why.
    ///
    /// One read per evidence table rather than one join: joining
    /// `send_attempt`, `message_event` and `bounce` multiplies rows and the
    /// caller then has to un-multiply them.
    ///
    /// Transcripts are re-checked for credential leakage before they are put in
    /// the response; see the module docs for why a capture-side redaction is
    /// verified again on the way out.
    pub async fn delivery(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: MessageId,
    ) -> Result<DeliveryEvidence, MessageError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let message = tp_db::repo::message::find(&mut conn, workspace, id)
            .await?
            .ok_or(MessageError::NotFound)?;

        // The plan side, when this message came out of one. A message outlives
        // its `scheduled_send` (there is deliberately no foreign key), so a
        // missing plan is normal rather than an error.
        let timeline = match message.scheduled_send_id {
            Some(send) => {
                match tp_db::repo::analytics::message_timeline(&mut conn, workspace, send).await {
                    Ok(found) => Some(found),
                    Err(DbError::NotFound { .. }) => None,
                    Err(error) => return Err(error.into()),
                }
            }
            None => None,
        };

        // Bounces reach a message two ways: correlated to the send it failed
        // (the outbound case) or *being* the DSN itself (the inbound case).
        let mut bounce_rows = timeline
            .as_ref()
            .map(|found| found.bounces.clone())
            .unwrap_or_default();
        for row in bounces_for_message(&mut conn, workspace, id).await? {
            if !bounce_rows.iter().any(|seen| seen.id == row.id) {
                bounce_rows.push(row);
            }
        }
        bounce_rows.sort_by_key(|row| row.occurred_at);

        let mut attempts = Vec::new();
        for attempt in timeline
            .as_ref()
            .map(|f| f.attempts.clone())
            .unwrap_or_default()
        {
            attempts.push(self.evidence_for(&mut conn, workspace, attempt).await?);
        }

        let events = timeline
            .as_ref()
            .map(|found| found.events.clone())
            .unwrap_or_default();
        let replied_at = match message.thread_id {
            Some(thread) => reply_after(&mut conn, workspace, thread, message.occurred_at).await?,
            None => None,
        };

        let bounces: Vec<BounceEvidence> = bounce_rows.into_iter().map(bounce_evidence).collect();
        let plan = timeline.as_ref().map(plan_facts);
        let (state, state_reason) =
            derive_state(&message, plan.as_ref(), &attempts, &bounces, replied_at);
        let timeline_stages = build_timeline(
            &message,
            plan.as_ref(),
            &attempts,
            &bounces,
            replied_at,
            &events,
        );

        Ok(DeliveryEvidence {
            message_id: message.id,
            direction: direction_str(message.direction),
            state,
            state_reason,
            plan,
            attempts,
            events,
            bounces,
            replied_at,
            timeline: timeline_stages,
            provenance: Provenance {
                thread_id: message.thread_id,
                campaign_id: message.campaign_id,
                step_index: message.step_index,
                variant_id: message.variant_id,
                lead_id: message.lead_id,
                mailbox_id: message.mailbox_id,
                mime_message_id: message.mime_message_id.clone(),
                provider_message_id: message.provider_message_id.clone(),
                provider_thread_id: message.provider_thread_id.clone(),
                provider_folder: message.provider_folder.clone(),
            },
        })
    }

    /// Attach the transcript to one attempt, verifying its redaction first.
    async fn evidence_for(
        &self,
        conn: &mut PgConnection,
        workspace: WorkspaceId,
        attempt: AttemptRow,
    ) -> Result<AttemptEvidence, MessageError> {
        let enhanced = EnhancedStatusView::parse(attempt.smtp_enhanced.as_deref());
        let stored = if attempt.transcript_id.is_some() {
            tp_db::repo::analytics::transcript_for_attempt(conn, workspace, attempt.id).await?
        } else {
            None
        };

        let (state, transcript) = match stored {
            // `transcript_id` pointed somewhere and the row is gone: the
            // retention pass took it. Saying "never captured" here would be a
            // different, wrong fact.
            None if attempt.transcript_id.is_some() => (TranscriptState::Purged, None),
            None => (TranscriptState::NeverCaptured, None),
            Some(row) => {
                if looks_unredacted(&row.exchanges) {
                    tracing::error!(
                        attempt_id = %attempt.id,
                        transcript_id = %row.id,
                        "a stored SMTP transcript still contains what looks like a credential; \
                         withholding it from the API. This is a bug in the capture path — \
                         redaction happens in tp_mail's recorder, never at display."
                    );
                    metrics::counter!("outhey_transcript_unredacted_total").increment(1);
                    (TranscriptState::WithheldUnredacted, None)
                } else {
                    (TranscriptState::Captured, Some(row))
                }
            }
        };

        let transcript_enhanced = transcript
            .as_ref()
            .and_then(|row| EnhancedStatusView::parse(row.final_enhanced.as_deref()));

        Ok(AttemptEvidence {
            attempt,
            enhanced,
            transcript_state: state,
            transcript,
            transcript_enhanced,
        })
    }

    /// The pending outbox, newest first, keyset-paginated.
    ///
    /// `after` is `(send_at, id)` from the last row of the previous page.
    pub async fn list_scheduled(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        filter: &ScheduledFilter,
        after: Option<(DateTime<Utc>, uuid::Uuid)>,
        limit: i64,
    ) -> Result<Vec<ScheduledMessageRow>, MessageError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let rows = sqlx::query_as::<_, ScheduledMessageRow>(concat!(
            "select ",
            scheduled_columns!(),
            ", (select s.status::text from scheduled_send s where s.workspace_id=$1 and s.id=scheduled_message.scheduled_send_id) as delivery_status from scheduled_message \
              where workspace_id = $1 \
                and ($2::text is null or ($2 = 'cancelled' and cancelled_at is not null) \
                     or ($2 = 'outbox' and cancelled_at is null and exists ( \
                         select 1 from scheduled_send s where s.workspace_id = $1 \
                           and s.id=scheduled_message.scheduled_send_id and s.status not in ('sent','cancelled'))) \
                     or ($2 = 'pending' and cancelled_at is null and exists ( \
                         select 1 from scheduled_send s where s.workspace_id = $1 \
                           and s.id = scheduled_message.scheduled_send_id and s.status = 'planned'))) \
                and ($3::uuid is null or thread_id = $3) \
                and ($4::timestamptz is null or (send_at, id) < ($4, $5)) \
              order by send_at desc, id desc \
              limit $6"
        ))
        .bind(workspace.as_uuid())
        .bind(filter.status.as_deref())
        .bind(filter.thread_id.map(|id| id.as_uuid()))
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id))
        .bind(limit)
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?;
        Ok(rows)
    }

    /// One pending message.
    pub async fn get_scheduled(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ScheduledMessageId,
    ) -> Result<ScheduledMessageRow, MessageError> {
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        find_scheduled(&mut conn, workspace, id)
            .await?
            .ok_or(MessageError::NotFound)
    }

    // ── writes ──────────────────────────────────────────────────────────────

    /// **Queue one outbound message.**
    ///
    /// Writes the `scheduled_send` and the `scheduled_message` in one
    /// transaction, so a body without a plan — or a plan without a body — is not
    /// a state this table can be in.
    ///
    pub async fn compose(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: &Compose,
    ) -> Result<Composed, MessageError> {
        let now = self.now();
        validate(request, now)?;

        // The suppression gate, at enqueue. It runs again at send: an address
        // added to the list while a message sits in the outbox must not go out,
        // and a check that only happened here would let it.
        let addresses: Vec<String> = request
            .to
            .iter()
            .chain(request.cc.iter())
            .chain(request.bcc.iter())
            .cloned()
            .collect();
        self.refuse_suppressed(scope, workspace, &addresses).await?;

        let sanitised = tp_mail::mime::Sanitizer::safe().clean(&request.body_html);
        let body_text = request
            .body_text
            .clone()
            .unwrap_or_else(|| tp_mail::mime::to_text(&sanitised.html));

        let mut warnings = Vec::new();
        let mut tx = scope.begin(self.ctx.pool()).await?;

        // Resolve the thread and the mailbox the message goes out of.
        let target = self
            .resolve_target(&mut tx, workspace, request, &mut warnings)
            .await?;
        check_references(&mut tx, workspace, &target, request).await?;
        let Target {
            mailbox_id,
            lead_id,
            subject,
            in_reply_to,
        } = target;

        // An immediate send is planned `UNDO_WINDOW` out, not "now". That is
        // what makes the undo window a cancellation rather than a recall.
        let (send_at, undo_until) = request.send_at.map_or_else(
            || {
                let at = now + UNDO_WINDOW;
                (at, Some(at))
            },
            |at| (at, None),
        );

        let send_id = ScheduledSendId::new();
        let plan = tp_db::repo::scheduled_send::NewScheduledSend {
            id: send_id,
            kind: request.kind.as_str().to_owned(),
            campaign_id: None,
            lead_id,
            step_index: None,
            variant_id: None,
            thread_id: request.kind.thread(),
            mailbox_id,
            mailbox_alias_id: None,
            // A human answering a prospect goes ahead of campaign volume: the
            // person is waiting and the campaign is not.
            priority: 10,
            scheduled_for: send_at,
            max_attempts: 3,
        };
        // `plan` returns `None` only when the campaign-step dedupe index fires,
        // and that index is `where kind = 'campaign_step'`. Nothing here is one.
        if tp_db::repo::scheduled_send::plan(&mut tx, workspace, &plan)
            .await?
            .is_none()
        {
            return Err(MessageError::Invalid {
                field: "kind".to_owned(),
                message: "that transmission is already planned".to_owned(),
            });
        }

        let row = insert_scheduled_message(
            &mut tx,
            workspace,
            request,
            &Placement {
                send_id,
                mailbox_id,
                lead_id,
                subject: subject.as_deref(),
                in_reply_to,
                body_html: &sanitised.html,
                body_text: &body_text,
                send_at,
                undo_until,
                source: compose_source(scope),
            },
        )
        .await?;

        queue_delivery(&mut tx, workspace, &row).await?;
        tx.commit().await.map_err(DbError::from)?;

        if sanitised.blocked_remote_images > 0 || sanitised.blocked_attributes > 0 {
            warnings.push(format!(
                "the body was sanitised before storage: {} attribute(s) and {} remote image(s) \
                 were removed",
                sanitised.blocked_attributes, sanitised.blocked_remote_images
            ));
        }

        Ok(Composed {
            message: row,
            warnings,
        })
    }

    /// Refuse the whole message when any recipient is suppressed.
    ///
    /// All-or-nothing on purpose. Dropping the suppressed recipient and sending
    /// to the rest would be a silent edit of what the operator wrote.
    pub(crate) async fn refuse_suppressed(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        addresses: &[String],
    ) -> Result<(), MessageError> {
        use crate::services::suppression::{Subject, SuppressionService};

        let subjects: Vec<Subject> = addresses
            .iter()
            .enumerate()
            .map(|(index, email)| Subject {
                key: index.to_string(),
                email: Some(email.clone()),
                company_domain: None,
            })
            .collect();
        let hits = SuppressionService::new(self.ctx.clone())
            .guard(scope, workspace, &subjects, None)
            .await?;
        if let Some(hit) = hits.first() {
            let email = hit
                .key
                .parse::<usize>()
                .ok()
                .and_then(|index| addresses.get(index))
                .cloned()
                .unwrap_or_else(|| "a recipient".to_owned());
            return Err(MessageError::Suppressed {
                email,
                reason: hit.reason.clone(),
            });
        }
        Ok(())
    }

    /// Work out the thread, mailbox, lead, subject and parent for this compose.
    async fn resolve_target(
        &self,
        conn: &mut PgConnection,
        workspace: WorkspaceId,
        request: &Compose,
        warnings: &mut Vec<String>,
    ) -> Result<Target, MessageError> {
        let Some(thread_id) = request.kind.thread() else {
            let mailbox = request.mailbox_id.ok_or_else(|| {
                MessageError::invalid("mailbox_id", "a manual message must name a mailbox")
            })?;
            return Ok(Target {
                mailbox_id: mailbox,
                lead_id: request.lead_id,
                subject: request.subject.clone(),
                in_reply_to: None,
            });
        };

        let thread = tp_db::repo::thread::find(conn, workspace, thread_id)
            .await?
            .ok_or(MessageError::NotFound)?;
        let thread_mailbox = thread
            .mailbox_id
            .ok_or(MessageError::NoOriginatingMailbox)?;
        let mailbox = request.mailbox_id.unwrap_or(thread_mailbox);
        if mailbox != thread_mailbox {
            // Stated, not silently accommodated. The outgoing message will
            // carry a new `Message-ID` and no `In-Reply-To`, because forging
            // continuity from an address that never appeared in the
            // conversation is what breaks it at the recipient *and* at their
            // provider's alignment check.
            warnings.push(
                "this reply is being sent from a mailbox other than the one that owns the \
                 thread, so it starts a new conversation at the recipient rather than \
                 continuing this one"
                    .to_owned(),
            );
        }

        let parent = tp_db::repo::message::latest_inbound(conn, workspace, thread_id).await?;
        let subject = request.subject.clone().or_else(|| match request.kind {
            ComposeKind::Forward(_) => thread
                .subject_normalised
                .as_ref()
                .map(|value| format!("Fwd: {value}")),
            _ => thread.subject.clone(),
        });
        let lead = request.lead_id.or(thread.lead_id);
        Ok(Target {
            mailbox_id: mailbox,
            lead_id: lead,
            subject,
            in_reply_to: parent.map(|row| row.id),
        })
    }

    /// Move a pending message, or edit its body.
    ///
    /// `409` once the send has left `planned`: rewriting the body of a message
    /// a worker has already claimed would change what is being transmitted
    /// underneath it.
    pub async fn reschedule(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ScheduledMessageId,
        send_at: Option<DateTime<Utc>>,
        body_html: Option<&str>,
    ) -> Result<ScheduledMessageRow, MessageError> {
        let now = self.now();
        if let Some(at) = send_at {
            validate_send_at(at, now)?;
        }
        if let Some(body) = body_html
            && body.len() > MAX_BODY_BYTES
        {
            return Err(MessageError::invalid(
                "body_html",
                format!("the body must be at most {MAX_BODY_BYTES} bytes"),
            ));
        }

        let mut tx = scope.begin(self.ctx.pool()).await?;
        let row = find_scheduled(&mut tx, workspace, id)
            .await?
            .ok_or(MessageError::NotFound)?;
        assert_pending(&mut tx, workspace, &row).await?;

        let sanitised = body_html.map(|body| tp_mail::mime::Sanitizer::safe().clean(body));
        let body_text = sanitised
            .as_ref()
            .map(|clean| tp_mail::mime::to_text(&clean.html));

        let updated = sqlx::query_as::<_, ScheduledMessageRow>(concat!(
            "update scheduled_message \
                set send_at   = coalesce($3, send_at), \
                    body_html = coalesce($4, body_html), \
                    body_text = coalesce($5, body_text), \
                    undo_until = case when $3 is null then undo_until else null end \
              where workspace_id = $1 and id = $2 and cancelled_at is null \
              returning ",
            scheduled_columns!(),
            ", 'planned'::text as delivery_status"
        ))
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(send_at)
        .bind(sanitised.as_ref().map(|clean| clean.html.as_str()))
        .bind(body_text.as_deref())
        .fetch_optional(&mut *tx)
        .await
        .map_err(DbError::from)?
        .ok_or(MessageError::NotFound)?;

        if let Some(at) = send_at {
            sqlx::query(
                "update scheduled_send set scheduled_for = $3 \
                  where workspace_id = $1 and id = $2 and status = 'planned'",
            )
            .bind(workspace.as_uuid())
            .bind(row.scheduled_send_id.as_uuid())
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(DbError::from)?;
            queue_delivery(&mut tx, workspace, &updated).await?;
        }

        tx.commit().await.map_err(DbError::from)?;
        Ok(updated)
    }

    /// Cancel a pending message.
    ///
    /// Cancels the `scheduled_send` in the same transaction. A cancelled body
    /// whose plan still runs would send an empty message; a cancelled plan
    /// whose body is still pending would show an operator an outbox row that
    /// never goes.
    pub async fn cancel_scheduled(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        id: ScheduledMessageId,
        by: Option<UserId>,
    ) -> Result<(), MessageError> {
        let now = self.now();
        let mut tx = scope.begin(self.ctx.pool()).await?;
        let row = find_scheduled(&mut tx, workspace, id)
            .await?
            .ok_or(MessageError::NotFound)?;
        if row.cancelled_at.is_some() {
            return Err(MessageError::NoLongerPending {
                status: "cancelled".to_owned(),
            });
        }
        assert_pending(&mut tx, workspace, &row).await?;

        sqlx::query(
            "update scheduled_message set cancelled_at = $3, cancelled_by_user_id = $4 \
              where workspace_id = $1 and id = $2 and cancelled_at is null",
        )
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(now)
        .bind(by.map(|value| value.as_uuid()))
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;

        sqlx::query(
            "update scheduled_send \
                set status = 'cancelled', cancelled_at = $3, cancelled_by_user_id = $4 \
              where workspace_id = $1 and id = $2 and status = 'planned'",
        )
        .bind(workspace.as_uuid())
        .bind(row.scheduled_send_id.as_uuid())
        .bind(now)
        .bind(by.map(|value| value.as_uuid()))
        .execute(&mut *tx)
        .await
        .map_err(DbError::from)?;

        tx.commit().await.map_err(DbError::from)?;
        Ok(())
    }
}

/// Everything the insert needs that is not already on the [`Compose`].
#[derive(Debug, Clone, Copy)]
struct Placement<'a> {
    /// The outbox row this body belongs to.
    send_id: ScheduledSendId,
    /// The mailbox it goes out of.
    mailbox_id: MailboxId,
    /// The lead.
    lead_id: Option<LeadId>,
    /// The resolved subject.
    subject: Option<&'a str>,
    /// The inbound message being answered.
    in_reply_to: Option<MessageId>,
    /// The sanitised body.
    body_html: &'a str,
    /// The plain-text alternative.
    body_text: &'a str,
    /// When it becomes eligible.
    send_at: DateTime<Utc>,
    /// Until when it can still be recalled.
    undo_until: Option<DateTime<Utc>>,
    /// What kind of caller composed it, from [`compose_source`].
    source: &'static str,
}

/// What kind of caller composed this message, read off the scope rather than
/// assumed.
///
/// `scheduled_message.source` is `check (source in ('human','agent',
/// 'automation'))` (`migrations/0120_message_thread.sql:455`) and this insert
/// used to bind the literal `'human'` — every queued message, however it got
/// here, described itself as typed by a person.
///
/// That was invisible while `composed_by_user_id` named somebody, because the
/// two lies agreed. `v1/messages.rs::acting_person` then correctly stopped
/// naming an API key's minter as the author, and the fabrication moved rather
/// than disappeared: an API-key send now stores a **null author that still
/// calls itself human-composed**, and `source` is the half this API actually
/// returns to clients, as `ScheduledMessageView.source`.
///
/// The rule is `services/mailbox.rs::transition_actor_kind`'s: a null person
/// column now means two different things — no person, or a person who must not
/// be named — so nothing may be inferred from it. [`WorkspaceScope`] carries
/// the actor the tenancy middleware built from the authenticated principal, so
/// the two are separated by construction.
///
/// `'automation'` rather than `'agent'` for a key: `'agent'` is this schema's
/// word for an AI agent, and `composed_by_agent_id` is the column that names
/// which one. A key is a program that is not one of those.
///
/// Unlike the `actor_kind` columns fixed alongside this — which all admit
/// `api_key` and now write it — this column deliberately does **not**
/// distinguish a caller's key from the instance's own scheduler. Both are
/// `'automation'`, and that is the whole of what this column asks: it is a
/// question about what *composed the text*, not about which credential was
/// presented. The credential is answered by the audit log, and no unapplied
/// migration is needed to say a true thing here.
const fn compose_source(scope: &WorkspaceScope) -> &'static str {
    match scope.actor() {
        Actor::User(_) => "human",
        // A key, the scheduler, a retention sweep: a program wrote this, and
        // the CHECK has exactly one word for that.
        Actor::ApiKey(_) | Actor::System | Actor::Anonymous => "automation",
    }
}

// Replacing the queued wake-up also handles an edit that moves a message earlier.
// A worker already holding the old job still has to claim the updated plan.
async fn queue_delivery(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    row: &ScheduledMessageRow,
) -> Result<(), MessageError> {
    use crate::jobs::send_email::KIND;
    use tp_db::queue::enqueue::{Enqueue, enqueue};
    let dedupe = format!("{KIND}:{}", row.scheduled_send_id);
    let job = Enqueue::new(KIND, row.send_at)
        .for_workspace(workspace)
        .locked_on(format!("mailbox:{}", row.mailbox_id))
        .deduped_on(dedupe.clone())
        .with_payload(serde_json::json!({ "scheduled_message_id": row.id }));
    enqueue(&mut *conn, &job).await?;
    sqlx::query("update job set run_at = $3 where workspace_id = $1 and dedupe_key = $2 and status = 'queued'")
        .bind(workspace.as_uuid()).bind(dedupe).bind(row.send_at)
        .execute(conn).await.map_err(DbError::from)?;
    Ok(())
}

/// Write the body half of the outbox pair.
async fn insert_scheduled_message(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    request: &Compose,
    placement: &Placement<'_>,
) -> Result<ScheduledMessageRow, MessageError> {
    let attachment_uuids: Vec<uuid::Uuid> = request
        .attachment_file_ids
        .iter()
        .map(FileId::as_uuid)
        .collect();
    let row = sqlx::query_as::<_, ScheduledMessageRow>(concat!(
        "insert into scheduled_message \
             (id, workspace_id, scheduled_send_id, thread_id, mailbox_id, lead_id, \
              in_reply_to_message_id, to_emails, cc_emails, bcc_emails, subject, body_html, \
              body_text, attachment_file_ids, composed_by_user_id, source, send_at, \
              undo_until) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) \
         returning ",
        scheduled_columns!(),
        ", 'planned'::text as delivery_status"
    ))
    .bind(ScheduledMessageId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(placement.send_id.as_uuid())
    .bind(request.kind.thread().map(|value| value.as_uuid()))
    .bind(placement.mailbox_id.as_uuid())
    .bind(placement.lead_id.map(|value| value.as_uuid()))
    .bind(placement.in_reply_to.map(|value| value.as_uuid()))
    .bind(&request.to)
    .bind(&request.cc)
    .bind(&request.bcc)
    .bind(placement.subject)
    .bind(placement.body_html)
    .bind(placement.body_text)
    .bind(&attachment_uuids)
    .bind(request.composed_by_user_id.map(|value| value.as_uuid()))
    .bind(placement.source)
    .bind(placement.send_at)
    .bind(placement.undo_until)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)?;
    Ok(row)
}

/// What [`MessageService::resolve_target`] worked out from the thread.
#[derive(Debug, Clone)]
struct Target {
    /// The mailbox the message goes out of.
    mailbox_id: MailboxId,
    /// The lead it is about.
    lead_id: Option<LeadId>,
    /// The subject to send under.
    subject: Option<String>,
    /// The inbound message being answered.
    in_reply_to: Option<MessageId>,
}

/// Refuse before writing anything if the mailbox, lead or attachments named do
/// not exist in this workspace.
///
/// Checked inside the caller's transaction rather than before it: a mailbox
/// removed between the check and the insert would otherwise leave an outbox row
/// pointed at nothing, and the foreign key would surface as a 500.
async fn check_references(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    target: &Target,
    request: &Compose,
) -> Result<(), MessageError> {
    if tp_db::repo::mailbox::find(conn, workspace, target.mailbox_id)
        .await?
        .is_none()
    {
        return Err(MessageError::UnknownMailbox);
    }
    if let Some(lead) = target.lead_id
        && tp_db::repo::lead::find(conn, workspace, lead)
            .await?
            .is_none()
    {
        return Err(MessageError::UnknownLead);
    }
    for file in &request.attachment_file_ids {
        if !tp_db::repo::file::find(conn, workspace, *file)
            .await?
            .is_some_and(|row| {
                row.kind == "attachment" && matches!(row.scan_state.as_str(), "clean" | "skipped")
            })
        {
            return Err(MessageError::UnknownAttachment(*file));
        }
    }
    Ok(())
}

/// The filters `GET /scheduled_messages` accepts.
#[derive(Debug, Clone, Default)]
pub struct ScheduledFilter {
    /// `pending` or `cancelled`.
    pub status: Option<String>,
    /// Only this conversation.
    pub thread_id: Option<ThreadId>,
}

// ═════════════════════════════════════════════════════════════════════════════
// Helpers
// ═════════════════════════════════════════════════════════════════════════════

/// `inbound` or `outbound` as a static string.
const fn direction_str(direction: MessageDirection) -> &'static str {
    match direction {
        MessageDirection::Inbound => "inbound",
        MessageDirection::Outbound => "outbound",
    }
}

/// One message's attachments, inline parts included.
async fn attachments_for(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MessageId,
) -> Result<Vec<AttachmentRow>, MessageError> {
    let rows = sqlx::query_as::<_, AttachmentRow>(
        "select id, filename, content_type, byte_size, content_id, inline, scan_result, purged_at \
           from message_attachment \
          where workspace_id = $1 and message_id = $2 \
          order by inline, filename, id",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)?;
    Ok(rows)
}

/// The raw MIME, distinguishing "never captured" from "purged".
async fn raw_for(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MessageId,
) -> Result<RawMime, MessageError> {
    match tp_db::repo::message::find_raw(conn, workspace, id).await? {
        None => Ok(RawMime::NeverCaptured),
        Some((Some(bytes), _)) => Ok(RawMime::Bytes(bytes)),
        // A `message_raw` row with no bytes and no purge stamp should be
        // impossible; reporting it as "never captured" is the answer that
        // cannot mislead.
        Some((None, purged)) => Ok(purged.map_or(RawMime::NeverCaptured, RawMime::Purged)),
    }
}

/// Bounces whose DSN *is* this message.
async fn bounces_for_message(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: MessageId,
) -> Result<Vec<BounceRow>, MessageError> {
    let rows = sqlx::query_as::<_, BounceRow>(
        "select id, class::text as class, unconfirmed, dsn_action, block_scope, smtp_code, \
                enhanced_code, diagnostic_text, remote_mta, classified_by, correlation_method, \
                correlation_confidence, suppressed, occurred_at \
           from bounce where workspace_id = $1 and message_id = $2 order by occurred_at",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)?;
    Ok(rows)
}

/// When the first inbound message landed in this thread after `after`.
async fn reply_after(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    after: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, MessageError> {
    let found: Option<(DateTime<Utc>,)> = sqlx::query_as(
        "select occurred_at from message \
          where workspace_id = $1 and thread_id = $2 and direction = 'inbound' \
            and occurred_at > $3 and is_auto_reply = false and is_dsn = false \
          order by occurred_at limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(thread.as_uuid())
    .bind(after)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?;
    Ok(found.map(|(at,)| at))
}

/// One pending message by id.
async fn find_scheduled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ScheduledMessageId,
) -> Result<Option<ScheduledMessageRow>, MessageError> {
    let row = sqlx::query_as::<_, ScheduledMessageRow>(concat!(
        "select ",
        scheduled_columns!(),
        ", (select s.status::text from scheduled_send s where s.workspace_id=$1 and s.id=scheduled_message.scheduled_send_id) as delivery_status from scheduled_message where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?;
    Ok(row)
}

/// Refuse unless the underlying send is still `planned`.
async fn assert_pending(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    row: &ScheduledMessageRow,
) -> Result<(), MessageError> {
    let status: Option<(String,)> = sqlx::query_as(
        "select status::text from scheduled_send where workspace_id = $1 and id = $2 for update",
    )
    .bind(workspace.as_uuid())
    .bind(row.scheduled_send_id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)?;
    match status {
        None => Err(MessageError::NotFound),
        Some((state,)) if state == "planned" => Ok(()),
        Some((state,)) => Err(MessageError::NoLongerPending { status: state }),
    }
}

/// The head of the plan, for the response.
fn plan_facts(timeline: &MessageTimeline) -> PlanFacts {
    PlanFacts {
        scheduled_send_id: timeline.scheduled_send_id,
        status: timeline.status.clone(),
        scheduled_for: timeline.scheduled_for,
        campaign_id: timeline.campaign_id,
        step_index: timeline.step_index,
        mailbox_id: timeline.mailbox_id,
        lead_id: timeline.lead_id,
    }
}

/// Decorate one bounce with the registry meaning and our reasoning.
fn bounce_evidence(bounce: BounceRow) -> BounceEvidence {
    let enhanced = EnhancedStatusView::parse(bounce.enhanced_code.as_deref());
    let arm = match bounce.classified_by.as_str() {
        "enhanced_code" => "the RFC 3463 enhanced status code in the DSN decided it",
        "sender_block_pattern" => {
            "the receiver's text matched a sender-side block pattern, so the recipient address \
             is not at fault"
        }
        "rate_limit_pattern" => "the receiver's text matched a rate-limit pattern",
        "auth_pattern" => "the receiver's text matched an authentication failure pattern",
        "unknown_user_pattern" => "the receiver's text matched an unknown-user pattern",
        "basic_code" => {
            "no enhanced code and no matching pattern; the primary reply code alone decided it"
        }
        "manual" => "a human classified it",
        _ => "an unrecognised classifier arm produced it",
    };
    let confidence = if bounce.unconfirmed {
        " The classifier fell through to the primary code with no confirming signal, so this row \
         is flagged for review rather than silently trusted."
    } else {
        ""
    };
    let scope = match bounce.block_scope.as_deref() {
        Some("sender") => {
            " The block applies to the sender, not the recipient — the address was not suppressed."
        }
        Some("ip") => " The block applies to the sending IP, not the recipient.",
        Some("domain") => " The block applies to the sending domain, not the recipient.",
        Some("content") => " The block was about the message content.",
        _ => "",
    };
    let classification_reason = format!(
        "classified `{}` because {arm}.{confidence}{scope} Correlated to the send by `{}` with \
         {} confidence.",
        bounce.class, bounce.correlation_method, bounce.correlation_confidence
    );
    let suppression_reason = if bounce.suppressed {
        "the recipient was added to the suppression list as a result".to_owned()
    } else if bounce.dsn_action.as_deref() == Some("delayed") {
        "not suppressed: a delayed DSN is not a bounce".to_owned()
    } else {
        format!(
            "not suppressed: a `{}` bounce does not suppress on its own",
            bounce.class
        )
    };

    BounceEvidence {
        bounce,
        enhanced,
        classification_reason,
        suppression_reason,
    }
}

/// The single word for where a message got to, and why we say it.
fn derive_state(
    message: &MessageRow,
    plan: Option<&PlanFacts>,
    attempts: &[AttemptEvidence],
    bounces: &[BounceEvidence],
    replied_at: Option<DateTime<Utc>>,
) -> (&'static str, String) {
    if message.direction == MessageDirection::Inbound {
        if message.is_dsn {
            return (
                "bounce_notification",
                "this message is itself a delivery status notification".to_owned(),
            );
        }
        if message.is_auto_reply {
            return (
                "auto_reply",
                "scored as an auto-responder by the four-tier detector".to_owned(),
            );
        }
        return (
            "received",
            "an inbound message; delivery evidence applies to what we send, not what we receive"
                .to_owned(),
        );
    }

    if let Some(hard) = bounces.iter().find(|row| {
        row.bounce.class == "hard" && row.bounce.dsn_action.as_deref() != Some("delayed")
    }) {
        return (
            "bounced",
            format!(
                "a hard bounce was correlated to this send. {}",
                hard.classification_reason
            ),
        );
    }
    if replied_at.is_some() {
        return (
            "replied",
            "a human reply landed in this thread after this message went out".to_owned(),
        );
    }
    if let Some(accepted) = attempts
        .iter()
        .find(|row| row.attempt.outcome.as_deref() == Some("accepted"))
    {
        return (
            "accepted",
            format!(
                "attempt {} was accepted by the receiving MTA. Acceptance is not delivery: it \
                 means the receiver took responsibility, and a later DSN can still fail it.",
                accepted.attempt.attempt_no
            ),
        );
    }
    if let Some(rejected) = attempts
        .iter()
        .rev()
        .find(|row| row.attempt.outcome.as_deref() == Some("rejected"))
    {
        let certainty = if rejected.attempt.definitely_not_delivered {
            "Nothing was delivered: the conversation failed before DATA completed."
        } else {
            "It is not certain nothing was delivered; the failure was after the final dot."
        };
        return (
            "rejected",
            format!(
                "attempt {} was rejected at the `{}` stage. {certainty}",
                rejected.attempt.attempt_no,
                rejected
                    .attempt
                    .failure_stage
                    .as_deref()
                    .unwrap_or("unknown")
            ),
        );
    }
    if attempts
        .iter()
        .any(|row| row.attempt.outcome.as_deref() == Some("indeterminate"))
    {
        return (
            "indeterminate",
            "an attempt neither succeeded nor certainly failed. It is deliberately not retried \
             automatically: a retry could put a second copy in front of the prospect."
                .to_owned(),
        );
    }
    match plan.map(|facts| facts.status.as_str()) {
        Some("planned") => (
            "queued",
            "planned and waiting for its send window".to_owned(),
        ),
        Some("deferred") => ("deferred", "a sending limit is holding it".to_owned()),
        Some("claimed" | "sending") => ("sending", "a worker holds the claim".to_owned()),
        Some("cancelled") => ("cancelled", "the plan was cancelled".to_owned()),
        Some("skipped") => ("skipped", "the plan was skipped before it ran".to_owned()),
        Some(other) => ("unknown", format!("the plan is `{other}`")),
        None => (
            "unknown",
            "this message has no surviving outbox row, so there is no transmission evidence for \
             it. The message itself is kept — evidence outlives the plan, not the other way round."
                .to_owned(),
        ),
    }
}

/// The dated stages, oldest first.
fn build_timeline(
    message: &MessageRow,
    plan: Option<&PlanFacts>,
    attempts: &[AttemptEvidence],
    bounces: &[BounceEvidence],
    replied_at: Option<DateTime<Utc>>,
    events: &[TimelineEvent],
) -> Vec<TimelineStage> {
    let mut stages: Vec<TimelineStage> = Vec::new();

    if let Some(facts) = plan {
        stages.push(TimelineStage {
            at: facts.scheduled_for,
            stage: "queued".to_owned(),
            detail: format!("planned from mailbox {}", facts.mailbox_id.as_uuid()),
        });
    }
    for row in attempts {
        stages.push(TimelineStage {
            at: row.attempt.started_at,
            stage: "attempted".to_owned(),
            detail: format!(
                "attempt {} over `{}`{}",
                row.attempt.attempt_no,
                row.attempt.transport,
                if row.attempt.dkim_signed {
                    ", DKIM signed"
                } else {
                    ", not DKIM signed"
                }
            ),
        });
        if let Some(finished) = row.attempt.finished_at {
            let code = row
                .attempt
                .smtp_code
                .map_or_else(|| "no code".to_owned(), |value| value.to_string());
            let enhanced = row
                .enhanced
                .as_ref()
                .map_or_else(String::new, |view| format!(" {}", view.code));
            let meaning = row
                .enhanced
                .as_ref()
                .and_then(|view| view.registry_meaning.as_deref())
                .map_or_else(String::new, |gloss| format!(" — {gloss}"));
            stages.push(TimelineStage {
                at: finished,
                stage: row
                    .attempt
                    .outcome
                    .clone()
                    .unwrap_or_else(|| "unresolved".to_owned()),
                detail: format!("{code}{enhanced}{meaning}"),
            });
        }
    }
    for event in events {
        stages.push(TimelineStage {
            at: event.occurred_at,
            stage: event.kind.clone(),
            detail: event.classified_as.clone().map_or_else(
                || "recorded".to_owned(),
                |class| {
                    let reason = event
                        .bot_reason
                        .as_deref()
                        .map_or_else(String::new, |value| format!(" ({value})"));
                    format!("classified `{class}`{reason}")
                },
            ),
        });
    }
    for row in bounces {
        stages.push(TimelineStage {
            at: row.bounce.occurred_at,
            stage: if row.bounce.dsn_action.as_deref() == Some("delayed") {
                "delayed".to_owned()
            } else {
                "bounced".to_owned()
            },
            detail: row.classification_reason.clone(),
        });
    }
    if let Some(at) = replied_at {
        stages.push(TimelineStage {
            at,
            stage: "replied".to_owned(),
            detail: "a human reply landed in this thread".to_owned(),
        });
    }
    if stages.is_empty() {
        stages.push(TimelineStage {
            at: message.occurred_at,
            stage: direction_str(message.direction).to_owned(),
            detail: "stored; no transmission evidence is retained for this message".to_owned(),
        });
    }
    stages.sort_by_key(|stage| stage.at);
    stages
}

/// Does anything in this transcript still look like a credential?
///
/// Mirrors `tp_mail::smtp::transcript::SmtpTranscript::looks_unredacted`, over
/// the stored `jsonb` rather than the in-memory struct: the shape of the column
/// is an implementation detail of the capture path, so the scan is recursive
/// over every string in it rather than tied to a field name that could be
/// renamed out from under this check.
#[must_use]
pub fn looks_unredacted(exchanges: &serde_json::Value) -> bool {
    match exchanges {
        serde_json::Value::String(line) => is_unredacted_auth(line),
        serde_json::Value::Array(items) => items.iter().any(looks_unredacted),
        serde_json::Value::Object(map) => map.values().any(looks_unredacted),
        _ => false,
    }
}

/// One line that carries an `AUTH` argument nobody redacted.
fn is_unredacted_auth(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.starts_with("AUTH ")
        && !line.contains(tp_mail::smtp::transcript::REDACTED_MARKER)
        // `AUTH LOGIN` with no argument carries nothing.
        && line.split_whitespace().count() > 2
}

/// Check a compose request.
fn validate(request: &Compose, now: DateTime<Utc>) -> Result<(), MessageError> {
    if request.to.is_empty() {
        return Err(MessageError::invalid("to", "name at least one recipient"));
    }
    if request.to.len() > MAX_TO {
        return Err(MessageError::invalid(
            "to",
            format!("at most {MAX_TO} recipients"),
        ));
    }
    if request.cc.len() > MAX_CC {
        return Err(MessageError::invalid(
            "cc",
            format!("at most {MAX_CC} addresses"),
        ));
    }
    if request.bcc.len() > MAX_CC {
        return Err(MessageError::invalid(
            "bcc",
            format!("at most {MAX_CC} addresses"),
        ));
    }
    for (field, list) in [
        ("to", &request.to),
        ("cc", &request.cc),
        ("bcc", &request.bcc),
    ] {
        for address in list {
            if !looks_like_address(address) {
                return Err(MessageError::invalid(
                    field,
                    format!("`{address}` is not an email address"),
                ));
            }
        }
    }
    if request.body_html.trim().is_empty() {
        return Err(MessageError::invalid("body_html", "the body is empty"));
    }
    if request.body_html.len() > MAX_BODY_BYTES {
        return Err(MessageError::invalid(
            "body_html",
            format!("the body must be at most {MAX_BODY_BYTES} bytes"),
        ));
    }
    if request.attachment_file_ids.len() > MAX_ATTACHMENTS {
        return Err(MessageError::invalid(
            "attachments",
            format!("at most {MAX_ATTACHMENTS} attachments"),
        ));
    }
    if let Some(subject) = request.subject.as_deref() {
        if subject.chars().count() > 255 {
            return Err(MessageError::invalid(
                "subject",
                "the subject must be at most 255 characters",
            ));
        }
        if subject.contains('\r') || subject.contains('\n') {
            return Err(MessageError::invalid(
                "subject",
                "a subject may not contain a line break",
            ));
        }
    }
    if let Some(at) = request.send_at {
        validate_send_at(at, now)?;
    }
    Ok(())
}

/// `send_at` must be far enough out to be cancellable and near enough to be a
/// plan rather than a wish.
fn validate_send_at(at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), MessageError> {
    if at < now + Duration::seconds(MIN_SCHEDULE_SECONDS) {
        return Err(MessageError::invalid(
            "send_at",
            format!("must be at least {MIN_SCHEDULE_SECONDS} seconds from now"),
        ));
    }
    if at > now + Duration::days(MAX_SCHEDULE_DAYS) {
        return Err(MessageError::invalid(
            "send_at",
            format!("must be at most {MAX_SCHEDULE_DAYS} days from now"),
        ));
    }
    Ok(())
}

/// The shallowest possible address check.
///
/// Deliberately not an RFC 5321 parser: the authoritative check is the
/// receiver's, and a stricter local rule rejects addresses that work. This
/// catches the typo and the header injection, and nothing else.
fn looks_like_address(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() < 3 || trimmed.len() > 320 {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == ' ' || c.is_control())
    {
        return false;
    }
    let mut parts = trimmed.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a test that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    fn instant(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .map(|value| value.with_timezone(&Utc))
            .unwrap()
    }

    fn compose() -> Compose {
        Compose {
            kind: ComposeKind::Manual,
            mailbox_id: Some(MailboxId::new()),
            to: vec!["jo@target.example".to_owned()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: Some("Hello".to_owned()),
            body_html: "<p>Hi</p>".to_owned(),
            body_text: None,
            attachment_file_ids: Vec::new(),
            lead_id: None,
            send_at: None,
            composed_by_user_id: None,
        }
    }

    // ── what composed it ────────────────────────────────────────────────────

    #[test]
    fn an_api_key_send_does_not_call_itself_human_composed() {
        // The visible half of the attribution fix. `composed_by_user_id` is
        // now correctly null for a key — and the row still bound the literal
        // `'human'` into `source`, which is what the API returns as
        // `ScheduledMessageView.source`. A null author that describes itself as
        // typed by a person is the same claim, made where a client can read it.
        let workspace = WorkspaceId::new();
        let key =
            WorkspaceScope::authorized(workspace, Actor::ApiKey(tp_domain::ids::ApiKeyId::new()));
        assert_eq!(compose_source(&key), "automation");

        let person = WorkspaceScope::authorized(workspace, Actor::User(UserId::new()));
        assert_eq!(compose_source(&person), "human");

        assert_eq!(compose_source(&WorkspaceScope::system()), "automation");
    }

    #[test]
    fn the_source_comes_from_the_scope_and_not_from_whether_an_author_is_named() {
        // `Compose::composed_by_user_id` is `None` for both an API-key send and
        // a session send whose author the caller declined to name; the scope
        // tells them apart and the null does not.
        let key = WorkspaceScope::authorized(
            WorkspaceId::new(),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
        );
        let request = compose();
        assert!(request.composed_by_user_id.is_none());
        assert_ne!(
            compose_source(&key),
            compose_source(&WorkspaceScope::authorized(
                WorkspaceId::new(),
                Actor::User(UserId::new())
            )),
            "a person's send and a credential's send must not record the same source"
        );
    }

    #[test]
    fn every_source_written_is_one_the_column_check_admits() {
        // migrations/0120_message_thread.sql:455 —
        // check (source in ('human','agent','automation')). A value outside it
        // does not mis-record, it fails the insert and the send never queues.
        const PERMITTED: [&str; 3] = ["human", "agent", "automation"];
        for actor in [
            Actor::User(UserId::new()),
            Actor::ApiKey(tp_domain::ids::ApiKeyId::new()),
            Actor::System,
            Actor::Anonymous,
        ] {
            let scope = WorkspaceScope::authorized(WorkspaceId::new(), actor);
            let source = compose_source(&scope);
            assert!(
                PERMITTED.contains(&source),
                "`{source}` is not a value scheduled_message.source admits"
            );
        }
    }

    #[test]
    fn an_unredacted_auth_line_anywhere_in_the_json_is_caught() {
        // The shape the capture path writes today.
        let leaked = serde_json::json!([
            {"command": "EHLO mail.example", "code": 250},
            {"command": "AUTH PLAIN AGFteQBodW50ZXIy", "code": 235},
        ]);
        assert!(looks_unredacted(&leaked));

        // The same conversation, redacted at capture as it must be.
        let clean = serde_json::json!([
            {"command": "EHLO mail.example", "code": 250},
            {"command": "AUTH PLAIN <redacted 16 bytes>", "code": 235},
        ]);
        assert!(!looks_unredacted(&clean));

        // A nested shape the column might grow later is still scanned: the
        // check must not depend on a field name.
        let nested = serde_json::json!({
            "exchanges": [{"lines": ["AUTH XOAUTH2 dXNlcj1hQGIuY29t"]}]
        });
        assert!(looks_unredacted(&nested));
    }

    #[test]
    fn auth_login_with_no_argument_is_not_a_leak() {
        // `AUTH LOGIN` alone carries no credential; flagging it would withhold
        // every transcript of a two-step LOGIN exchange.
        let value = serde_json::json!([{"command": "AUTH LOGIN", "code": 334}]);
        assert!(!looks_unredacted(&value));
    }

    #[test]
    fn an_enhanced_code_carries_its_registry_meaning() {
        let view = EnhancedStatusView::parse(Some("5.1.1")).unwrap();
        assert_eq!(view.code, "5.1.1");
        assert!(view.permanent);
        assert!(!view.transient);
        assert_eq!(
            view.registry_meaning.as_deref(),
            Some("bad destination mailbox address")
        );

        let soft = EnhancedStatusView::parse(Some("4.2.2")).unwrap();
        assert!(soft.transient);
        assert_eq!(soft.registry_meaning.as_deref(), Some("mailbox full"));
    }

    #[test]
    fn an_unregistered_code_says_nothing_rather_than_inventing_a_meaning() {
        let view = EnhancedStatusView::parse(Some("5.9.99")).unwrap();
        assert_eq!(view.code, "5.9.99");
        assert!(view.permanent);
        assert!(view.registry_meaning.is_none());
        assert!(EnhancedStatusView::parse(Some("not a code")).is_none());
        assert!(EnhancedStatusView::parse(None).is_none());
    }

    #[test]
    fn send_at_must_be_cancellable_and_within_sixty_days() {
        let now = instant("2026-03-04T10:00:00Z");
        assert!(validate_send_at(now + Duration::seconds(10), now).is_err());
        assert!(validate_send_at(now + Duration::minutes(5), now).is_ok());
        assert!(validate_send_at(now + Duration::days(61), now).is_err());
    }

    #[test]
    fn recipient_lists_are_bounded_and_headers_cannot_be_injected() {
        let now = instant("2026-03-04T10:00:00Z");
        assert!(validate(&compose(), now).is_ok());

        let mut injected = compose();
        injected.to = vec!["jo@target.example\r\nBcc: everyone@target.example".to_owned()];
        assert!(validate(&injected, now).is_err());

        let mut subject = compose();
        subject.subject = Some("Hi\r\nBcc: everyone@target.example".to_owned());
        assert!(validate(&subject, now).is_err());

        let mut wide = compose();
        wide.cc = (0..=MAX_CC)
            .map(|index| format!("cc{index}@target.example"))
            .collect();
        assert!(validate(&wide, now).is_err());

        let mut empty = compose();
        empty.to = Vec::new();
        assert!(validate(&empty, now).is_err());
    }

    #[test]
    fn a_reply_names_its_thread_and_a_manual_message_does_not() {
        let thread = ThreadId::new();
        assert_eq!(ComposeKind::Reply(thread).as_str(), "reply");
        assert_eq!(ComposeKind::Reply(thread).thread(), Some(thread));
        assert_eq!(ComposeKind::Forward(thread).as_str(), "forward");
        assert_eq!(ComposeKind::Manual.as_str(), "manual");
        assert_eq!(ComposeKind::Manual.thread(), None);
    }

    #[test]
    fn the_undo_window_is_a_delay_and_not_a_recall() {
        // An immediate send is planned into the future by exactly the undo
        // window, which is what makes cancelling inside it a cancellation of
        // something that was never transmitted.
        assert_eq!(UNDO_WINDOW, Duration::seconds(10));
        assert!(UNDO_WINDOW > Duration::zero());
    }

    #[test]
    fn a_sender_side_block_is_reported_as_not_the_recipients_fault() {
        let row = BounceRow {
            id: uuid::Uuid::now_v7(),
            class: "reputation".to_owned(),
            unconfirmed: false,
            dsn_action: Some("failed".to_owned()),
            block_scope: Some("sender".to_owned()),
            smtp_code: Some(550),
            enhanced_code: Some("5.7.1".to_owned()),
            diagnostic_text: Some("blocked".to_owned()),
            remote_mta: Some("mx.target.example".to_owned()),
            classified_by: "sender_block_pattern".to_owned(),
            correlation_method: "verp".to_owned(),
            correlation_confidence: "high".to_owned(),
            suppressed: false,
            occurred_at: instant("2026-03-04T10:00:00Z"),
        };
        let evidence = bounce_evidence(row);
        assert!(evidence.classification_reason.contains("sender-side block"));
        assert!(
            evidence.classification_reason.contains("not suppressed")
                || evidence.suppression_reason.contains("not suppressed")
        );
        assert_eq!(
            evidence
                .enhanced
                .as_ref()
                .and_then(|view| view.registry_meaning.as_deref()),
            Some("delivery not authorized, message refused")
        );
    }

    #[test]
    fn an_address_check_rejects_the_typo_and_accepts_the_unusual() {
        assert!(looks_like_address("jo@target.example"));
        assert!(looks_like_address("jo+tag.name@mail.target.co.uk"));
        assert!(!looks_like_address("jo@target"));
        assert!(!looks_like_address("jo"));
        assert!(!looks_like_address("jo@a@b.com"));
        assert!(!looks_like_address("jo@target.example\nBcc: x@y.com"));
    }
}
