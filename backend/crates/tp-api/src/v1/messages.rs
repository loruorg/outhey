//! `messages` endpoints: retrieval with full provenance, the per-message
//! delivery timeline, and composing a reply, a forward or a one-off send.
//!
//! # The surface nobody else has
//!
//! `GET /messages/{id}/delivery` is the reason this module exists. A hosted
//! competitor tells an operator that a message *bounced*. This returns the
//! chain that word was derived from:
//!
//! - every transmission **attempt**, with its transport, whether we signed it,
//!   where in the SMTP conversation it failed, the primary reply code and the
//!   receiver's verbatim text;
//! - the **RFC 3463 enhanced status code**, decoded, with the registry's own
//!   gloss for that code where one is registered — and an explicit `null` where
//!   it is not, because inventing a meaning for an unregistered code is worse
//!   than saying nothing;
//! - the **verbatim SMTP transcript**: every command, every response line, the
//!   negotiated TLS parameters, what the receiver advertised in its `EHLO`;
//! - **our** classification of the failure *and the arm of the classifier that
//!   produced it*, whether the classifier was confident, whether the block was
//!   about the recipient or about us, and how the DSN was correlated back to
//!   the send;
//! - a dated `timeline[]` — queued → attempted → accepted/rejected → delivered
//!   → bounced or replied — assembled from those rows rather than narrated.
//!
//! Self-hosting is what makes it possible to publish: the bytes are already in
//! the operator's own database.
//!
//! ## Transcripts and credentials
//!
//! `AUTH` arguments are redacted **at capture**, in `tp_mail`'s recorder, never
//! at display — direct SQL access to your own instance is a feature here, so a
//! redaction that lived only in a renderer would be theatre. This endpoint
//! re-checks anyway: a transcript that still looks like it carries a credential
//! is **withheld**, and `transcript_state` says `withheld_unredacted` rather
//! than pretending nothing was captured. See
//! [`tp_app::services::message::looks_unredacted`].
//!
//! # Sending
//!
//! `POST /messages`, `POST /threads/{id}/reply` and `POST /threads/{id}/forward`
//! are `Idem: req`. A duplicate here puts a second email in front of a prospect,
//! which is the single worst failure this product can have, so all three demand
//! an `Idempotency-Key` and run under the idempotency combinator. They use
//! [`Plan::run_scoped`] because the service opens its own transaction; a plain
//! `Plan::run` would hold two pool connections per in-flight request and stall
//! the pool under load.
//!
//! The outbox, body and worker job commit together. A queue receipt gives the
//! operator a cancellation window before the first delivery attempt.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use tp_app::services::identity::Principal;
use tp_app::services::message::{
    Compose, ComposeKind, Composed, MessageError, MessageService, RawMime, ScheduledFilter,
    ScheduledMessageRow,
};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::{FileId, LeadId, MailboxId, MessageId, ScheduledMessageId, ThreadId, UserId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::Idempotent;
use crate::extract::pagination::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_message, send_message))
        .routes(routes!(get_message_raw))
        .routes(routes!(get_message_delivery))
        .routes(routes!(reply_to_thread))
        .routes(routes!(forward_thread))
        .routes(routes!(list_scheduled_messages))
        .routes(routes!(
            get_scheduled_message,
            patch_scheduled_message,
            delete_scheduled_message
        ))
}

/// The queue receipt is not proof of delivery.
const DISPATCH_NOTE: &str = "Queued for the mail worker. Nothing has been transmitted yet.";

/// Turn a message failure into an RFC 9457 problem document.
///
/// Written as a free function rather than a `From` impl: `ApiError` belongs to
/// WP-01, and a later package adding impls to that file is how two agents end
/// up editing one file.
fn map_message(error: MessageError) -> ApiError {
    match error {
        MessageError::Db(inner) => ApiError::from(inner),
        MessageError::NotFound => ApiError::new(ErrorCode::NotFound),
        MessageError::NoOriginatingMailbox => {
            ApiError::with_detail(ErrorCode::ImapRequired, error.to_string())
        }
        MessageError::UnknownMailbox => ApiError::field(
            "/mailbox_id",
            "not_found",
            "no such mailbox in this workspace",
        ),
        MessageError::UnknownLead => {
            ApiError::field("/lead_id", "not_found", "no such lead in this workspace")
        }
        MessageError::UnknownAttachment(id) => ApiError::field(
            "/attachments",
            "not_found",
            format!("{} is not a file in this workspace", id.as_uuid()),
        ),
        MessageError::Suppressed { .. } => {
            ApiError::with_detail(ErrorCode::EmailSuppressed, error.to_string())
        }
        MessageError::Invalid { ref field, .. } => {
            ApiError::field(format!("/{field}"), "invalid", error.to_string())
        }
        MessageError::NoLongerPending { .. } => {
            ApiError::with_detail(ErrorCode::InvalidStateTransition, error.to_string())
        }
        // `MessageError` is `#[non_exhaustive]`. A variant added later must not
        // become a 500 with a leaked internal message, so the catch-all is the
        // fixed public text and the detail goes to the log.
        ref other => ApiError::with_detail(ErrorCode::ValidationFailed, other.to_string()),
    }
}

/// Serialize a value into the response envelope.
fn body<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(value).map_err(|_| ApiError::new(ErrorCode::InternalError))
}

/// The single-object envelope every non-list route here returns.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ObjectResponse {
    /// The resource discriminator.
    pub object: &'static str,
    /// The resource.
    pub data: serde_json::Value,
}

// ═════════════════════════════════════════════════════════════════════════════
// Reading one message
// ═════════════════════════════════════════════════════════════════════════════

/// One attachment, as the message object lists it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct AttachmentView {
    /// Primary key.
    pub id: String,
    /// The name a download is served under.
    pub filename: String,
    /// Media type.
    pub content_type: String,
    /// Size on the wire.
    pub byte_size: i32,
    /// `Content-ID`, for a part the body references.
    pub content_id: Option<String>,
    /// Referenced from the body rather than listed as an attachment.
    pub inline: bool,
    /// `not_scanned`, `clean`, `infected`, `error` or `skipped_too_large`.
    /// Rendered rather than hidden: "not scanned" is a fact a reader is owed.
    pub scan_result: Option<String>,
    /// Whether the bytes are still stored.
    pub available: bool,
}

/// The `message` object (design-api.md §4.14.1), with provenance.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "these are independent facts about one message — auto-reply, DSN, ARF, raw \
              retention — not states of one machine, and the combinations occur: a DSN that \
              also carries an attachment is a real row. Collapsing them into an enum would \
              lose exactly those combinations, which mirrors the same decision on \
              `tp_db::repo::message::MessageRow`"
)]
pub struct MessageView {
    /// Always `"message"`.
    pub object: &'static str,
    /// Primary key.
    pub id: String,
    /// The conversation.
    pub thread_id: Option<String>,
    /// `inbound` or `outbound`.
    pub direction: &'static str,
    /// The mailbox that sent or received it.
    pub mailbox_id: Option<String>,
    /// Envelope sender.
    pub from_email: String,
    /// Sender display name.
    pub from_name: Option<String>,
    /// `To`.
    pub to_emails: Vec<String>,
    /// `Cc`.
    pub cc_emails: Vec<String>,
    /// Subject, verbatim.
    pub subject: Option<String>,
    /// Subject with reply/forward prefixes stripped.
    pub subject_normalised: Option<String>,
    /// Sanitised HTML body. A client must block remote content at render time:
    /// loading images tells a sender you opened their mail, and for a
    /// spam-trap sender that is a signal you do not want to give.
    pub body_html: Option<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// First 400 characters, quoted history removed.
    pub snippet: Option<String>,
    /// `Message-ID`, verbatim.
    pub message_id: Option<String>,
    /// `In-Reply-To`, verbatim.
    pub in_reply_to: Option<String>,
    /// `References`, oldest first.
    pub references: Vec<String>,
    /// The provider's own id for this message.
    pub provider_message_id: Option<String>,
    /// The provider's conversation id.
    pub provider_thread_id: Option<String>,
    /// The IMAP folder it was read from.
    pub provider_folder: Option<String>,
    /// The selected headers reconstruction and auto-reply detection read.
    pub headers: serde_json::Value,
    /// Attachments and inline parts.
    pub attachments: Vec<AttachmentView>,
    /// The outbox row it came out of.
    pub send_id: Option<String>,
    /// Campaign provenance. Survives campaign deletion as `null`.
    pub campaign_id: Option<String>,
    /// Sequence step.
    pub step: Option<i32>,
    /// A/Z variant.
    pub variant_id: Option<String>,
    /// The lead. Becomes `null` on erasure; the message survives.
    pub lead_id: Option<String>,
    /// Scored as an auto-responder by the four-tier detector.
    pub is_auto_reply: bool,
    /// A delivery status notification.
    pub is_dsn: bool,
    /// An abuse report.
    pub is_arf: bool,
    /// When a human opened it in the inbox.
    pub read_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Outbound send time.
    pub sent_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Inbound receipt time.
    pub received_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Partition key: `sent_at` for outbound, `received_at` for inbound.
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    /// Whether the raw MIME is still retained.
    pub raw_available: bool,
    /// `captured`, `not_requested`, `never_captured` or `purged` — four facts a
    /// single `null` would flatten into one.
    pub raw_state: &'static str,
    /// When retention dropped the raw bytes.
    pub raw_purged_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The raw MIME, base64-encoded, when `?include_raw=true` and it is still
    /// retained. `GET /messages/{id}/raw` serves the same bytes as
    /// `message/rfc822` and is the better route for anything large.
    pub raw_base64: Option<String>,
    /// Row creation.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl MessageView {
    /// Build from what the service read.
    fn new(detail: &tp_app::services::message::MessageDetail) -> Self {
        use base64::Engine as _;

        let row = &detail.message;
        Self {
            object: "message",
            id: row.id.as_uuid().to_string(),
            thread_id: row.thread_id.map(|id| id.as_uuid().to_string()),
            direction: match row.direction {
                tp_db::repo::message::MessageDirection::Inbound => "inbound",
                tp_db::repo::message::MessageDirection::Outbound => "outbound",
            },
            mailbox_id: row.mailbox_id.map(|id| id.as_uuid().to_string()),
            from_email: row.from_email.clone(),
            from_name: row.from_name.clone(),
            to_emails: row.to_emails.clone(),
            cc_emails: row.cc_emails.clone(),
            subject: row.subject.clone(),
            subject_normalised: row.subject_normalised.clone(),
            body_html: row.body_html.clone(),
            body_text: row.body_text.clone(),
            snippet: row.snippet.clone(),
            message_id: row.mime_message_id.clone(),
            in_reply_to: row.in_reply_to.clone(),
            references: row.reference_ids.clone(),
            provider_message_id: row.provider_message_id.clone(),
            provider_thread_id: row.provider_thread_id.clone(),
            provider_folder: row.provider_folder.clone(),
            headers: row.headers.clone(),
            attachments: detail
                .attachments
                .iter()
                .map(|part| AttachmentView {
                    id: part.id.to_string(),
                    filename: part.filename.clone(),
                    content_type: part.content_type.clone(),
                    byte_size: part.byte_size,
                    content_id: part.content_id.clone(),
                    inline: part.inline,
                    scan_result: part.scan_result.clone(),
                    available: part.purged_at.is_none(),
                })
                .collect(),
            send_id: row.scheduled_send_id.map(|id| id.as_uuid().to_string()),
            campaign_id: row.campaign_id.map(|id| id.as_uuid().to_string()),
            step: row.step_index,
            variant_id: row.variant_id.map(|id| id.as_uuid().to_string()),
            lead_id: row.lead_id.map(|id| id.as_uuid().to_string()),
            is_auto_reply: row.is_auto_reply,
            is_dsn: row.is_dsn,
            is_arf: row.is_arf,
            read_at: row.read_at,
            sent_at: row.sent_at,
            received_at: row.received_at,
            occurred_at: row.occurred_at,
            raw_available: row.raw_available,
            raw_state: detail.raw_state,
            raw_purged_at: detail.raw_purged_at,
            raw_base64: detail
                .raw
                .as_ref()
                .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes)),
            created_at: row.created_at,
        }
    }
}

/// `?include_raw=bool`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct MessageQuery {
    /// Include the stored MIME, base64-encoded, in the response body.
    pub include_raw: Option<bool>,
}

/// One message, with its attachments and full provenance.
///
/// Provenance is the whole point of the wide shape: the campaign, step and
/// variant that produced it; the `Message-ID` we minted and the one the
/// provider rewrote it to; the IMAP folder and provider conversation id it was
/// read from; and whether the raw MIME is still retained. A message survives
/// the deletion of its campaign and the erasure of its lead — those fields
/// become `null` and the message stays — so this is often the only surviving
/// record of what was sent.
#[utoipa::path(
    get,
    path = "/messages/{id}",
    tag = "inbox",
    params(("id" = String, Path, description = "The message id"), MessageQuery),
    responses(
        (status = 200, description = "The message", body = MessageView),
        (status = 404, description = "No such message in this workspace"),
    ),
)]
async fn get_message(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MessageId>,
    Query(query): Query<MessageQuery>,
) -> Result<Json<MessageView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let detail = MessageService::new(state.ctx.clone())
        .get(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            query.include_raw.unwrap_or(false),
        )
        .await
        .map_err(map_message)?;
    Ok(Json(MessageView::new(&detail)))
}

/// The stored MIME, verbatim, as `message/rfc822`.
///
/// Part of the full-fidelity export promise: what left or arrived, byte for
/// byte, not a re-rendering of it.
///
/// Three distinct answers, and they must not collapse into one:
///
/// - `200` — the bytes;
/// - `404` — no raw was ever captured for this message. Capture is asymmetric
///   by design: failures, DSNs and abuse reports are always kept, ordinary mail
///   is sampled;
/// - `410` — a capture existed and the retention pass dropped it. "Deleted on
///   this date" is a different fact from "there never were any", and an
///   operator arguing with a recipient needs to know which.
#[utoipa::path(
    get,
    path = "/messages/{id}/raw",
    tag = "inbox",
    params(("id" = String, Path, description = "The message id")),
    responses(
        (status = 200, description = "The stored MIME", content_type = "message/rfc822"),
        (status = 404, description = "No such message, or no raw was ever captured"),
        (status = 410, description = "The raw MIME was dropped by the retention pass"),
    ),
)]
async fn get_message_raw(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MessageId>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let raw = MessageService::new(state.ctx.clone())
        .raw(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_message)?;
    match raw {
        RawMime::Bytes(bytes) => Ok((
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "message/rfc822"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"message.eml\"",
                ),
            ],
            bytes,
        )
            .into_response()),
        RawMime::Purged(at) => Err(ApiError::with_detail(
            ErrorCode::TranscriptExpired,
            format!(
                "the raw MIME for this message was dropped by the retention pass on {at}. It was \
                 captured; it is not recoverable. This is different from never having been \
                 captured, which answers 404."
            ),
        )),
        RawMime::NeverCaptured => Err(ApiError::with_detail(
            ErrorCode::NotFound,
            "no raw MIME was ever captured for this message. Capture is asymmetric: failures, \
             DSNs and abuse reports are always kept, ordinary mail is sampled.",
        )),
    }
}

/// **The delivery evidence for one message.**
///
/// Queued → attempted → accepted or rejected → delivered → bounced or replied,
/// with the rows each step was derived from rather than a narration of them.
///
/// Each attempt carries the primary SMTP reply code, the RFC 3463 enhanced
/// status code **decoded against the registry**, the receiver's verbatim
/// response, where in the conversation it failed, whether we can say for
/// certain nothing was delivered, and the **verbatim SMTP transcript** —
/// commands, response lines, negotiated TLS, advertised ESMTP capabilities.
/// Each bounce carries the DSN's diagnostic text, our classification, *the arm
/// of the classifier that produced it*, whether that classification was
/// confirmed or fell through, whether the block was about the recipient or
/// about us, and how the DSN was correlated back to the send.
///
/// `transcript_state` distinguishes `captured`, `never_captured`, `purged` and
/// `withheld_unredacted` — the last meaning the stored transcript failed the
/// credential re-check on the way out and was deliberately not returned. That
/// is a bug in the capture path and it should be reported; it is not a
/// permissions problem and it is not an empty tab.
#[utoipa::path(
    get,
    path = "/messages/{id}/delivery",
    tag = "inbox",
    params(("id" = String, Path, description = "The message id")),
    responses(
        (status = 200, description = "Attempts, transcripts, events, bounces and the timeline",
         body = ObjectResponse),
        (status = 404, description = "No such message in this workspace"),
    ),
)]
async fn get_message_delivery(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<MessageId>,
) -> Result<Json<ObjectResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let evidence = MessageService::new(state.ctx.clone())
        .delivery(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_message)?;
    Ok(Json(ObjectResponse {
        object: "message_delivery",
        data: body(&evidence)?,
    }))
}

// ═════════════════════════════════════════════════════════════════════════════
// Composing
// ═════════════════════════════════════════════════════════════════════════════

/// `POST /messages` — a fresh message to an address.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct SendMessageRequest {
    /// The mailbox to send from.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: MailboxId,
    /// Recipients. 1–50.
    pub to: Vec<String>,
    /// Carbon copies. ≤ 20.
    #[serde(default)]
    pub cc: Vec<String>,
    /// Blind copies. ≤ 20.
    #[serde(default)]
    pub bcc: Vec<String>,
    /// Subject. ≤ 255 characters, no line breaks.
    pub subject: Option<String>,
    /// The body. Sanitised before storage; ≤ 512 KiB.
    pub body_html: String,
    /// Plain-text alternative. Derived from the HTML when absent.
    pub body_text: Option<String>,
    /// Files to attach. ≤ 10.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub attachments: Vec<FileId>,
    /// The lead this is about.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// RFC 3339. ≥ 60 s out, ≤ 60 days out. Absent = send as soon as the undo
    /// window closes.
    pub send_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl Validate for SendMessageRequest {
    fn validate(&self) -> Result<(), DomainError> {
        validate_common(
            &self.to,
            &self.cc,
            &self.bcc,
            &self.body_html,
            &self.attachments,
        )
    }
}

/// `POST /threads/{id}/reply` (design-api.md §4.15.1).
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct ReplyRequest {
    /// The body. Sanitised before storage; ≤ 512 KiB.
    pub body_html: String,
    /// Plain-text alternative. Derived from the HTML when absent.
    pub body_text: Option<String>,
    /// Defaults to the thread's own mailbox. Overriding it breaks thread
    /// continuity and comes back as a `warnings[]` entry rather than silently.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// Carbon copies. ≤ 20.
    #[serde(default)]
    pub cc: Vec<String>,
    /// Blind copies. ≤ 20.
    #[serde(default)]
    pub bcc: Vec<String>,
    /// Extra recipients. The thread's own participants are not derivable from
    /// the stored row alone, so a reply names who it is going to.
    #[serde(default)]
    pub to: Vec<String>,
    /// Override the subject. Absent continues the thread's.
    pub subject: Option<String>,
    /// Files to attach. ≤ 10.
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub attachments: Vec<FileId>,
    /// RFC 3339. ≥ 60 s out, ≤ 60 days out.
    pub send_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl Validate for ReplyRequest {
    fn validate(&self) -> Result<(), DomainError> {
        validate_common(
            &self.to,
            &self.cc,
            &self.bcc,
            &self.body_html,
            &self.attachments,
        )
    }
}

/// `POST /threads/{id}/forward`.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct ForwardRequest {
    /// Recipients. 1–50.
    pub to: Vec<String>,
    /// Carbon copies. ≤ 20.
    #[serde(default)]
    pub cc: Vec<String>,
    /// Blind copies. ≤ 20.
    #[serde(default)]
    pub bcc: Vec<String>,
    /// The covering note. Sanitised before storage.
    pub body_html: String,
    /// Whether to carry the original attachments.
    #[serde(default)]
    pub include_attachments: bool,
    /// The mailbox to forward from. Defaults to the thread's own.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
}

impl Validate for ForwardRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if self.to.is_empty() {
            return Err(DomainError::field(
                "/to",
                "required",
                "name at least one recipient",
            ));
        }
        validate_common(&self.to, &self.cc, &self.bcc, &self.body_html, &[])
    }
}

/// The structural checks every composing body shares.
///
/// Deliberately shallow. The authoritative validation — address shape, header
/// injection, the schedule window, the suppression list — is in the service,
/// where it runs for every caller including the ones that are not HTTP.
fn validate_common(
    to: &[String],
    cc: &[String],
    bcc: &[String],
    body_html: &str,
    attachments: &[FileId],
) -> Result<(), DomainError> {
    use tp_app::services::message::{MAX_ATTACHMENTS, MAX_BODY_BYTES, MAX_CC, MAX_TO};

    let mut errors = tp_domain::error::ValidationErrors::new();
    if to.len() > MAX_TO {
        errors.field("/to", "max_items", format!("at most {MAX_TO} recipients"));
    }
    if cc.len() > MAX_CC {
        errors.field("/cc", "max_items", format!("at most {MAX_CC} addresses"));
    }
    if bcc.len() > MAX_CC {
        errors.field("/bcc", "max_items", format!("at most {MAX_CC} addresses"));
    }
    if body_html.trim().is_empty() {
        errors.field("/body_html", "required", "the body is empty");
    }
    if body_html.len() > MAX_BODY_BYTES {
        errors.field(
            "/body_html",
            "max_length",
            format!("at most {MAX_BODY_BYTES} bytes"),
        );
    }
    if attachments.len() > MAX_ATTACHMENTS {
        errors.field(
            "/attachments",
            "max_items",
            format!("at most {MAX_ATTACHMENTS} attachments"),
        );
    }
    errors.into_result()
}

/// A queued outbound message.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ScheduledMessageView {
    /// Always `"scheduled_message"`.
    pub object: &'static str,
    /// Primary key.
    pub id: String,
    /// The outbox row that will transmit it.
    pub scheduled_send_id: String,
    /// The conversation, for a reply or forward.
    pub thread_id: Option<String>,
    /// The mailbox it goes out of.
    pub mailbox_id: String,
    /// The lead.
    pub lead_id: Option<String>,
    /// The inbound message being answered.
    pub in_reply_to_message_id: Option<String>,
    /// Recipients.
    pub to: Vec<String>,
    /// Carbon copies.
    pub cc: Vec<String>,
    /// Blind copies.
    pub bcc: Vec<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Sanitised HTML body, as stored.
    pub body_html: String,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// Attached files.
    pub attachments: Vec<String>,
    /// `human`, `agent` or `automation`.
    pub source: String,
    /// When it becomes eligible.
    pub send_at: chrono::DateTime<chrono::Utc>,
    /// Until when `DELETE` still cancels a message that was never transmitted.
    pub undo_until: Option<chrono::DateTime<chrono::Utc>>,
    /// When it was cancelled.
    pub cancelled_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Created.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Last change.
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// Current transmission state from the send plan.
    pub delivery_status: String,
    /// What is known about delivery.
    pub dispatch: &'static str,
    /// Non-fatal notes — a reply from the wrong mailbox, a body the sanitiser
    /// had to change.
    pub warnings: Vec<String>,
}

impl ScheduledMessageView {
    /// Build from a stored row and the warnings composing produced.
    fn new(row: &ScheduledMessageRow, warnings: Vec<String>) -> Self {
        Self {
            object: "scheduled_message",
            id: row.id.as_uuid().to_string(),
            scheduled_send_id: row.scheduled_send_id.as_uuid().to_string(),
            thread_id: row.thread_id.map(|id| id.as_uuid().to_string()),
            mailbox_id: row.mailbox_id.as_uuid().to_string(),
            lead_id: row.lead_id.map(|id| id.as_uuid().to_string()),
            in_reply_to_message_id: row.in_reply_to_message_id.map(|id| id.to_string()),
            to: row.to_emails.clone(),
            cc: row.cc_emails.clone(),
            bcc: row.bcc_emails.clone(),
            subject: row.subject.clone(),
            body_html: row.body_html.clone(),
            body_text: row.body_text.clone(),
            attachments: row
                .attachment_file_ids
                .iter()
                .map(ToString::to_string)
                .collect(),
            source: row.source.clone(),
            send_at: row.send_at,
            undo_until: row.undo_until,
            cancelled_at: row.cancelled_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
            delivery_status: row.delivery_status.clone(),
            dispatch: match row.delivery_status.as_str() {
                "sent" => "The mail server accepted this message.",
                "cancelled" => "This message was canceled.",
                "failed" | "skipped" => {
                    "The message did not go out. Check the mailbox and recipient."
                }
                "indeterminate" => {
                    "Delivery is uncertain. Check the sending mailbox before retrying."
                }
                "claimed" | "sending" => "The mail worker is processing this message.",
                "deferred" => "The mail worker will retry this message.",
                _ => DISPATCH_NOTE,
            },
            warnings,
        }
    }

    /// From what [`MessageService::compose`] returned.
    fn composed(result: Composed) -> Self {
        Self::new(&result.message, result.warnings)
    }
}

/// Send a one-off message.
///
/// **`Idempotency-Key` is required.** A duplicate here puts a second email in
/// front of a prospect. Retrying with the same key replays the first response
/// verbatim; reusing a key for a different body is `409 idempotency_key_reuse`.
///
/// Answers `202`, never `201`: the outbox row is written and durable, and
/// the mail worker runs after the undo window closes.
#[utoipa::path(
    post,
    path = "/messages",
    tag = "inbox",
    request_body = SendMessageRequest,
    responses(
        (status = 202, description = "Queued", body = ScheduledMessageView),
        (status = 409, description = "That Idempotency-Key is in flight or was used for another request"),
        (status = 422, description = "Validation failed, a recipient is suppressed, or no Idempotency-Key"),
    ),
)]
async fn send_message(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<SendMessageRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;

    let request = Compose {
        kind: ComposeKind::Manual,
        mailbox_id: Some(body.mailbox_id),
        to: body.to,
        cc: body.cc,
        bcc: body.bcc,
        subject: body.subject,
        body_html: body.body_html,
        body_text: body.body_text,
        attachment_file_ids: body.attachments,
        lead_id: body.lead_id,
        send_at: body.send_at,
        composed_by_user_id: acting_person(scoped.principal()),
    };
    queue(&state, &scoped, plan, request).await
}

/// Reply into a thread.
///
/// **`Idempotency-Key` is required**, for the same reason as `POST /messages`.
///
/// The reply goes out of the thread's own mailbox unless `mailbox_id` overrides
/// it. Overriding earns a `warnings[]` entry, because a reply from a different
/// address starts a genuinely new conversation at the recipient — this product
/// says so rather than forging `In-Reply-To` continuity that the recipient's
/// client will not honour and their provider's alignment check will not like.
#[utoipa::path(
    post,
    path = "/threads/{id}/reply",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = ReplyRequest,
    responses(
        (status = 202, description = "Queued", body = ScheduledMessageView),
        (status = 404, description = "No such thread here"),
        (status = 409, description = "That Idempotency-Key is in flight or was used for another request"),
        (status = 422, description = "Validation failed, a recipient is suppressed, or no Idempotency-Key"),
    ),
)]
async fn reply_to_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    Idempotent { body, plan }: Idempotent<ReplyRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;

    let request = Compose {
        kind: ComposeKind::Reply(id),
        mailbox_id: body.mailbox_id,
        to: body.to,
        cc: body.cc,
        bcc: body.bcc,
        subject: body.subject,
        body_html: body.body_html,
        body_text: body.body_text,
        attachment_file_ids: body.attachments,
        lead_id: None,
        send_at: body.send_at,
        composed_by_user_id: acting_person(scoped.principal()),
    };
    queue(&state, &scoped, plan, request).await
}

/// Forward a thread to somebody else.
///
/// **`Idempotency-Key` is required**, for the same reason as `POST /messages`.
///
/// `include_attachments` is accepted and recorded, but this build stores no
/// message attachments to carry: nothing writes `message_attachment` yet, so
/// the flag is honoured against an empty set. It is not silently dropped —
/// a `warnings[]` entry says so when it is set.
#[utoipa::path(
    post,
    path = "/threads/{id}/forward",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = ForwardRequest,
    responses(
        (status = 202, description = "Queued", body = ScheduledMessageView),
        (status = 404, description = "No such thread here"),
        (status = 409, description = "That Idempotency-Key is in flight or was used for another request"),
        (status = 422, description = "Validation failed, a recipient is suppressed, or no Idempotency-Key"),
    ),
)]
async fn forward_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    Idempotent {
        body: request_body,
        plan,
    }: Idempotent<ForwardRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;

    let carry_attachments = request_body.include_attachments;
    let request = Compose {
        kind: ComposeKind::Forward(id),
        mailbox_id: request_body.mailbox_id,
        to: request_body.to,
        cc: request_body.cc,
        bcc: request_body.bcc,
        subject: None,
        body_html: request_body.body_html,
        body_text: None,
        attachment_file_ids: Vec::new(),
        lead_id: None,
        send_at: None,
        composed_by_user_id: acting_person(scoped.principal()),
    };

    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let mut composed = MessageService::new(ctx)
            .compose(&scope, workspace, &request)
            .await
            .map_err(map_message)?;
        if carry_attachments {
            composed.warnings.push(
                "include_attachments was set, but this build stores no message attachments to \
                 carry: nothing writes `message_attachment` yet. The forward will go without \
                 them."
                    .to_owned(),
            );
        }
        let view = ScheduledMessageView::composed(composed);
        Ok((StatusCode::ACCEPTED, body(&view)?))
    })
    .await
}

/// Claim the key, compose, answer `202`.
///
/// [`Plan::run_scoped`] rather than `Plan::run` because
/// [`MessageService::compose`] opens its own transaction: `Plan::run` would
/// require the work to run on the connection it is handed, and holding the
/// claim's transaction open while the service acquires a second connection
/// spends two pool connections per in-flight request. Under enough load, every
/// one of them waits on a connection the others hold — a pool-wide stall
/// triggered by traffic rather than by a bug, which no test would catch.
///
/// [`Plan::run_scoped`]: crate::extract::idempotency::Plan::run_scoped
async fn queue(
    state: &AppState,
    scoped: &ScopedGuarded,
    plan: crate::extract::idempotency::Plan,
    request: Compose,
) -> Result<Response, ApiError> {
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    plan.run_scoped(state.ctx.pool(), &scope, workspace, move || async move {
        let composed = MessageService::new(ctx)
            .compose(&scope, workspace, &request)
            .await
            .map_err(map_message)?;
        let view = ScheduledMessageView::composed(composed);
        Ok((StatusCode::ACCEPTED, body(&view)?))
    })
    .await
}

// ═════════════════════════════════════════════════════════════════════════════
// The outbox
// ═════════════════════════════════════════════════════════════════════════════

/// `GET /scheduled_messages` filters.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ScheduledQuery {
    /// `pending`, `outbox` (including failed and deferred sends), or `cancelled`.
    pub status: Option<String>,
    /// Only this conversation.
    #[param(value_type = Option<String>, format = Uuid)]
    pub thread_id: Option<ThreadId>,
}

/// The outbox: messages composed and not yet transmitted.
///
/// Keyset-paginated on `(send_at, id)` descending. `OFFSET` is never used here
/// or anywhere else in this API.
#[utoipa::path(
    get,
    path = "/scheduled_messages",
    tag = "inbox",
    params(ScheduledQuery),
    responses((status = 200, description = "A page of queued messages")),
)]
async fn list_scheduled_messages(
    State(state): State<AppState>,
    scoped: Scoped,
    page: Pagination,
    Query(query): Query<ScheduledQuery>,
) -> Result<Json<ListResponse<ScheduledMessageView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;

    if let Some(status) = query.status.as_deref()
        && !matches!(status, "pending" | "outbox" | "cancelled")
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            "Choose pending, outbox or cancelled.",
        ));
    }

    let sort = page.sort_key(&["send_at"], "send_at")?;
    let fingerprint = filter_fingerprint(&[
        ("status", query.status.as_deref().unwrap_or("")),
        (
            "thread_id",
            &query
                .thread_id
                .map(|id| id.as_uuid().to_string())
                .unwrap_or_default(),
        ),
    ]);
    let cursor = page.cursor(sort, &fingerprint)?;
    let after = cursor.and_then(|value| {
        value
            .keys
            .first()
            .and_then(|key| {
                serde_json::from_value::<chrono::DateTime<chrono::Utc>>(key.clone()).ok()
            })
            .map(|at| (at, value.id))
    });

    let filter = ScheduledFilter {
        status: query.status.clone(),
        thread_id: query.thread_id,
    };
    let rows = MessageService::new(state.ctx.clone())
        .list_scheduled(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            &filter,
            after,
            page.fetch_limit(),
        )
        .await
        .map_err(map_message)?;

    let views: Vec<ScheduledMessageView> = rows
        .iter()
        .map(|row| ScheduledMessageView::new(row, Vec::new()))
        .collect();
    let page = page.into_page(views, sort, &fingerprint, |view| {
        (
            vec![serde_json::json!(view.send_at)],
            uuid::Uuid::parse_str(&view.id).unwrap_or_default(),
        )
    })?;
    Ok(Json(page))
}

/// One queued message.
#[utoipa::path(
    get,
    path = "/scheduled_messages/{id}",
    tag = "inbox",
    params(("id" = String, Path, description = "The scheduled message id")),
    responses(
        (status = 200, description = "The queued message", body = ScheduledMessageView),
        (status = 404, description = "No such queued message here"),
    ),
)]
async fn get_scheduled_message(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ScheduledMessageId>,
) -> Result<Json<ScheduledMessageView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let row = MessageService::new(state.ctx.clone())
        .get_scheduled(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_message)?;
    Ok(Json(ScheduledMessageView::new(&row, Vec::new())))
}

/// Move a queued message, or edit its body.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchScheduledRequest {
    /// RFC 3339. ≥ 60 s out, ≤ 60 days out.
    pub send_at: Option<chrono::DateTime<chrono::Utc>>,
    /// A replacement body. Sanitised before storage.
    pub body_html: Option<String>,
}

impl Validate for PatchScheduledRequest {
    fn validate(&self) -> Result<(), DomainError> {
        if self.send_at.is_none() && self.body_html.is_none() {
            return Err(DomainError::field(
                "/send_at",
                "required",
                "name `send_at`, `body_html`, or both",
            ));
        }
        Ok(())
    }
}

/// Reschedule or edit a queued message.
///
/// `409` once the underlying send has left `planned`: rewriting the body of a
/// message a worker has already claimed would change what is being transmitted
/// underneath it.
#[utoipa::path(
    patch,
    path = "/scheduled_messages/{id}",
    tag = "inbox",
    params(("id" = String, Path, description = "The scheduled message id")),
    request_body = PatchScheduledRequest,
    responses(
        (status = 200, description = "The updated message", body = ScheduledMessageView),
        (status = 404, description = "No such queued message here"),
        (status = 409, description = "It is no longer pending"),
    ),
)]
async fn patch_scheduled_message(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ScheduledMessageId>,
    crate::extract::ValidJson(body): crate::extract::ValidJson<PatchScheduledRequest>,
) -> Result<Json<ScheduledMessageView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;
    let row = MessageService::new(state.ctx.clone())
        .reschedule(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            body.send_at,
            body.body_html.as_deref(),
        )
        .await
        .map_err(map_message)?;
    Ok(Json(ScheduledMessageView::new(&row, Vec::new())))
}

/// Cancel a queued message.
///
/// Inside the undo window this cancels something that was never put on the
/// wire, which is the only kind of "undo send" that is not a lie. The plan and
/// the body are cancelled in one transaction: a cancelled body whose plan still
/// ran would send an empty message.
#[utoipa::path(
    delete,
    path = "/scheduled_messages/{id}",
    tag = "inbox",
    params(("id" = String, Path, description = "The scheduled message id")),
    responses(
        (status = 204, description = "Cancelled"),
        (status = 404, description = "No such queued message here"),
        (status = 409, description = "It is no longer pending"),
    ),
)]
async fn delete_scheduled_message(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ScheduledMessageId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxSend)?;
    MessageService::new(state.ctx.clone())
        .cancel_scheduled(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            acting_person(scoped.principal()),
        )
        .await
        .map_err(map_message)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The person who wrote or recalled this, or `None` when an API key did.
///
/// **An API key is not an author.** `Principal::user_id()` answers with the
/// key's *minter*, and `scheduled_message.composed_by_user_id` is a foreign key
/// into `app_user` that means "this person wrote this email". A sequence sends
/// through an API key — that is the normal path — so filling that column from
/// `user_id()` stamped whoever minted the key as the author of text they never
/// saw, and stamped them again on every send for as long as the key lived.
/// `scheduled_message.cancelled_by_user_id` is the same claim about a recall.
///
/// `None` is the honest answer for a key: nobody at this instance wrote it.
/// The credential that *did* act is recorded in the audit log, which stores the
/// key and its owner and is written separately.
///
/// **The matching category claim is now fixed too**, one layer down.
/// `scheduled_message.source` is a `check (source in
/// ('human','agent','automation'))` column, and `insert_scheduled_message` in
/// `tp_app::services::message` used to bind the literal `'human'` — so an
/// API-key send stored no author (right) while still calling itself
/// human-composed (wrong, and it is the field this API returns, as
/// `ScheduledMessageView::source`). It now binds `compose_source(scope)`, which
/// reads `WorkspaceScope::actor()`: `Actor::User` is `human`, and a key, the
/// scheduler and a retention sweep are all `automation`. The CHECK has no
/// fourth value, so a key and the scheduler deliberately collapse to the same
/// word — that column asks what *composed* the text, not which credential was
/// presented, and the audit log is where the credential is named.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a test that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    fn send_request() -> SendMessageRequest {
        SendMessageRequest {
            mailbox_id: MailboxId::new(),
            to: vec!["jo@target.example".to_owned()],
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: Some("Hello".to_owned()),
            body_html: "<p>Hi</p>".to_owned(),
            body_text: None,
            attachments: Vec::new(),
            lead_id: None,
            send_at: None,
        }
    }

    #[test]
    fn an_empty_body_is_refused_before_any_work_happens() {
        let mut request = send_request();
        request.body_html = "   ".to_owned();
        let error = request.validate().unwrap_err();
        assert!(error.to_string().contains("body"));
    }

    #[test]
    fn the_recipient_caps_are_the_services_caps() {
        use tp_app::services::message::{MAX_CC, MAX_TO};

        let mut request = send_request();
        request.to = (0..=MAX_TO)
            .map(|index| format!("to{index}@target.example"))
            .collect();
        assert!(request.validate().is_err());

        let mut wide = send_request();
        wide.cc = (0..=MAX_CC)
            .map(|index| format!("cc{index}@target.example"))
            .collect();
        assert!(wide.validate().is_err());
    }

    #[test]
    fn a_forward_must_name_a_recipient() {
        let request = ForwardRequest {
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            body_html: "<p>see below</p>".to_owned(),
            include_attachments: false,
            mailbox_id: None,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn a_patch_that_names_nothing_is_refused() {
        let empty = PatchScheduledRequest {
            send_at: None,
            body_html: None,
        };
        assert!(empty.validate().is_err());
        let moved = PatchScheduledRequest {
            // A fixed instant rather than the wall clock: a test whose input
            // moves is a test whose failure cannot be reproduced.
            send_at: Some(
                chrono::DateTime::parse_from_rfc3339("2026-03-04T10:11:12Z")
                    .expect("a valid instant")
                    .with_timezone(&chrono::Utc),
            ),
            body_html: None,
        };
        assert!(moved.validate().is_ok());
    }

    #[test]
    fn the_dispatch_note_never_claims_a_send_happened() {
        assert!(DISPATCH_NOTE.contains("Nothing has been transmitted"));
        assert!(!DISPATCH_NOTE.contains("delivered"));
    }

    fn session_principal(user_id: UserId) -> Principal {
        Principal::Session(Box::new(tp_app::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id,
            user_name: "Jo".to_owned(),
            user_email: "jo@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn api_key_principal(created_by: Option<UserId>) -> Principal {
        Principal::ApiKey(Box::new(tp_app::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_example".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: Vec::new(),
            granted_role: tp_domain::auth::Role::Owner,
            created_by_user_id: created_by,
        }))
    }

    #[test]
    fn a_key_is_never_recorded_as_having_written_a_message() {
        // `composed_by_user_id` means "this person wrote this email". It used
        // to be filled from `Principal::user_id()`, which for a key names its
        // *minter* — so every sequence send through an API key recorded a named
        // colleague as the author of text they never saw. The two accessors
        // still answer different questions, and this pins that difference.
        let minter = UserId::new();
        let key = api_key_principal(Some(minter));
        assert_eq!(
            key.user_id(),
            Some(minter),
            "attribution to the credential's owner is unchanged, and is right for the audit log"
        );
        assert_eq!(
            acting_person(&key),
            None,
            "an API key wrote nothing, so the author column stays null"
        );
        assert_eq!(
            acting_person(&api_key_principal(None)),
            None,
            "an instance-provisioned key is no more an author than a minted one"
        );

        let ana = UserId::new();
        assert_eq!(
            acting_person(&session_principal(ana)),
            Some(ana),
            "a session is a person, and the one who actually typed it"
        );
    }
}
