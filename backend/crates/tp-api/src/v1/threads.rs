//! The unified inbox: threads, triage, notes, bulk actions.
//!
//! # Where the rest of this package's routes live
//!
//! `v1/mod.rs` is WP-01's registration file and never gains a line from a later
//! package (SPEC.md §5.0 rule 2), and it declares neither `inbox` nor `deals`.
//! Both are attached from here with `#[path]` and merged into this module's
//! router, so their URL spaces (`/inbox/*`, `/crm/*`) are mounted without any
//! shared file being touched. `grep` still finds a route from its path, because
//! paths are written in full.
//!
//! # The two rules this surface exists to enforce
//!
//! - **Nothing inbound is ever dropped.** An unmatched thread is a first-class
//!   object with its own rail, its own scored candidates and a one-call
//!   resolution that also fixes the rest of the conversation.
//! - **Two operators cannot answer the same reply.** `POST /threads/{id}/assign`
//!   is a compare-and-swap and returns `409` to the loser, rather than letting
//!   both of them believe they own the thread.

#[path = "deals.rs"]
pub mod deals;
#[path = "inbox.rs"]
pub mod inbox;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::inbox::{BulkAction, InboxError, InboxService};
use tp_db::repo::thread::{
    InboxView, MatchCandidateRow, ThreadCursor, ThreadFilter, ThreadFolder, ThreadNoteRow,
    ThreadRow,
};
use tp_domain::auth::Permission;
use tp_domain::ids::{
    CampaignId, LeadId, LeadLabelId, MailboxId, MessageId, ThreadId, ThreadNoteId, UserId,
    WorkspaceId,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_threads))
        .routes(routes!(get_thread))
        .routes(routes!(list_thread_messages))
        .routes(routes!(read_thread))
        .routes(routes!(handle_thread))
        .routes(routes!(assign_thread))
        .routes(routes!(snooze_thread))
        .routes(routes!(classify_thread))
        .routes(routes!(attach_lead))
        .routes(routes!(list_notes, create_note))
        .routes(routes!(bulk_threads))
        .merge(inbox::routes())
        .merge(deals::routes())
}

/// Turn an inbox failure into a problem document.
///
/// Written here rather than as a `From` impl, because `ApiError` belongs to
/// WP-01 and a later package adding impls to that file is exactly how two
/// agents end up editing one file.
pub(crate) fn map_inbox(error: InboxError) -> ApiError {
    match error {
        InboxError::Db(db) => ApiError::from(db),
        InboxError::NotFound => ApiError::new(ErrorCode::NotFound),
        InboxError::AssignmentConflict => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "somebody else took this thread first",
        ),
        // No `NoOriginatingMailbox` arm. `/threads` has no reply operation:
        // composing a reply is `POST /messages`, which raises
        // `MessageError::NoOriginatingMailbox` and is mapped to the same
        // `imap_required` by `v1/messages.rs:112`. The variant this arm used
        // to cover could only be produced by `InboxService::reply_from`, a
        // second answer to "which mailbox does a reply come from" that
        // nothing called and whose doc contradicted the live one.
        InboxError::BulkTooLarge { cap } => ApiError::with_detail(
            ErrorCode::LimitOutOfRange,
            format!("a bulk action may touch at most {cap} threads"),
        ),
        InboxError::RegexUnsupported => ApiError::with_detail(
            ErrorCode::FeatureDisabled,
            "this build links no regular-expression engine; use a phrase, subject, header \
             or sender rule instead",
        ),
    }
}

/// The `thread` object (design-api.md §4.14.1).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ThreadView {
    /// Always `"thread"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ThreadId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// `primary`, `others` or `unmatched`.
    pub folder: String,
    /// `open`, `handled` or `archived`.
    pub status: String,
    /// Subject of the conversation.
    pub subject: Option<String>,
    /// Denormalised participants.
    pub participants: serde_json::Value,
    /// The lead, when the thread is matched.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// The campaign it came out of.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// The mailbox a reply must go out of.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// The current label.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub label_id: Option<LeadLabelId>,
    /// Who set it: `ai`, `rule`, `human` or `deterministic`. Rendered, because
    /// a label a machine guessed and a label a person chose are not the same
    /// fact and must not look the same.
    pub label_set_by: Option<String>,
    /// The model's self-reported confidence, when a model set it.
    pub label_confidence: Option<f64>,
    /// Which rung of the matching ladder attached this thread.
    pub match_method: Option<String>,
    /// How much to trust that.
    pub match_confidence: Option<String>,
    /// Who owns the thread.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub assignee_user_id: Option<UserId>,
    /// Messages in it.
    pub message_count: i32,
    /// Unread inbound messages.
    pub unread_count: i32,
    /// Internal notes.
    pub note_count: i32,
    /// Attachments anywhere in the thread.
    pub has_attachments: bool,
    /// The latest inbound message scored as an auto-responder.
    pub is_auto_reply: bool,
    /// In the queue that empties.
    pub needs_you: bool,
    /// Sleeping until.
    pub snoozed_until: Option<DateTime<Utc>>,
    /// Archived at.
    pub archived_at: Option<DateTime<Utc>>,
    /// First message.
    pub first_message_at: Option<DateTime<Utc>>,
    /// Newest message.
    pub last_message_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

impl ThreadView {
    pub(crate) fn new(row: &ThreadRow) -> Self {
        Self {
            object: "thread",
            id: row.id,
            workspace_id: row.workspace_id,
            folder: row.folder.as_str().to_owned(),
            status: row.status.as_str().to_owned(),
            subject: row.subject.clone(),
            participants: row.participants.clone(),
            lead_id: row.lead_id,
            campaign_id: row.campaign_id,
            mailbox_id: row.mailbox_id,
            label_id: row.label_id,
            label_set_by: row.label_set_by.clone(),
            label_confidence: row.label_confidence,
            match_method: row.match_method.clone(),
            match_confidence: row.match_confidence.clone(),
            assignee_user_id: row.assignee_user_id,
            message_count: row.message_count,
            unread_count: row.unread_count,
            note_count: row.note_count,
            has_attachments: row.has_attachments,
            is_auto_reply: row.is_auto_reply,
            needs_you: row.needs_you,
            snoozed_until: row.snoozed_until,
            archived_at: row.archived_at,
            first_message_at: row.first_message_at,
            last_message_at: row.last_message_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// A page of threads.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ThreadListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows.
    pub data: Vec<ThreadView>,
    /// The `last_message_at` to send back as `cursor_at`.
    pub next_cursor_at: Option<DateTime<Utc>>,
    /// The id to send back as `cursor_id`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub next_cursor_id: Option<ThreadId>,
}

/// Filters for `GET /threads` (design-api.md §4.14.2).
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ThreadQuery {
    /// Which saved query: `needs_you` (the default), `mine`, `unassigned`,
    /// `all`, `snoozed`, `unmatched`, `handled`.
    pub view: Option<String>,
    /// `primary`, `others`, `unmatched`.
    pub folder: Option<String>,
    /// Only read, or only unread.
    pub read: Option<bool>,
    /// Only archived, or only not.
    pub archived: Option<bool>,
    /// One label.
    #[param(value_type = Option<String>, format = Uuid)]
    pub label_id: Option<LeadLabelId>,
    /// One campaign.
    #[param(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// One mailbox.
    #[param(value_type = Option<String>, format = Uuid)]
    pub mailbox_id: Option<MailboxId>,
    /// One lead.
    #[param(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// One assignee.
    #[param(value_type = Option<String>, format = Uuid)]
    pub assignee_user_id: Option<UserId>,
    /// Attachments present.
    pub has_attachments: Option<bool>,
    /// Full-text over message bodies, not just subject and sender.
    pub q: Option<String>,
    /// Page size, 1–200.
    pub limit: Option<i64>,
    /// The `last_message_at` of the last row of the previous page.
    pub cursor_at: Option<DateTime<Utc>>,
    /// The id of that row.
    #[param(value_type = Option<String>, format = Uuid)]
    pub cursor_id: Option<ThreadId>,
}

impl ThreadQuery {
    /// Build the repository filter, rejecting unknown enum values rather than
    /// silently widening the query. A `stauts=active` that is ignored is a
    /// data-loss bug wearing a typo.
    fn to_filter(&self, viewer: Option<UserId>) -> Result<ThreadFilter, ApiError> {
        let view = match self.view.as_deref() {
            Some(name) => InboxView::parse(name).ok_or_else(|| {
                ApiError::with_detail(ErrorCode::InvalidEnumValue, "unknown inbox view")
            })?,
            None => InboxView::NeedsYou,
        };
        let folder = match self.folder.as_deref() {
            Some("primary") => Some(ThreadFolder::Primary),
            Some("others") => Some(ThreadFolder::Others),
            Some("unmatched") => Some(ThreadFolder::Unmatched),
            Some(_) => {
                return Err(ApiError::with_detail(
                    ErrorCode::InvalidEnumValue,
                    "unknown folder",
                ));
            }
            None => None,
        };
        Ok(ThreadFilter {
            view,
            viewer,
            folder,
            read: self.read,
            archived: self.archived,
            label_ids: self.label_id.into_iter().collect(),
            campaign_id: self.campaign_id,
            mailbox_id: self.mailbox_id,
            lead_id: self.lead_id,
            assignee_user_id: self.assignee_user_id,
            has_attachments: self.has_attachments,
            is_auto_reply: None,
            received_after: None,
            received_before: None,
            query: self.q.clone(),
        })
    }
}

/// The inbox, one page at a time.
#[utoipa::path(
    get,
    path = "/threads",
    tag = "inbox",
    params(ThreadQuery),
    responses(
        (status = 200, description = "Threads", body = ThreadListResponse),
        (status = 400, description = "Unknown view or folder"),
    ),
)]
async fn list_threads(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<ThreadQuery>,
) -> Result<Json<ThreadListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let actor = scoped.tenant.scope.actor();
    let filter = query.to_filter(actor.user_id())?;
    let cursor = query.cursor_id.map(|id| ThreadCursor {
        last_message_at: query.cursor_at,
        id,
    });
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = InboxService::new(state.ctx.clone())
        .list(scoped.tenant.workspace_id, actor, &filter, cursor, limit)
        .await
        .map_err(map_inbox)?;
    // A short page is the last one.
    let full = i64::try_from(rows.len()).is_ok_and(|count| count == limit);
    let last = rows.last().filter(|_| full);
    Ok(Json(ThreadListResponse {
        object: "list",
        next_cursor_at: last.and_then(|row| row.last_message_at),
        next_cursor_id: last.map(|row| row.id),
        data: rows.iter().map(ThreadView::new).collect(),
    }))
}

/// One thread.
#[utoipa::path(
    get,
    path = "/threads/{id}",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses(
        (status = 200, description = "The thread", body = ThreadView),
        (status = 404, description = "No such thread here"),
    ),
)]
async fn get_thread(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ThreadId>,
) -> Result<Json<ThreadView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let row = InboxService::new(state.ctx.clone())
        .get(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_inbox)?;
    Ok(Json(ThreadView::new(&row)))
}

/// The `message` object, as the thread pane renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MessageView {
    /// Always `"message"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: MessageId,
    /// The thread.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub thread_id: Option<ThreadId>,
    /// `inbound` or `outbound`.
    pub direction: String,
    /// Sender address.
    pub from_email: String,
    /// Sender display name.
    pub from_name: Option<String>,
    /// Recipients.
    pub to_emails: Vec<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Sanitised HTML body. Remote content is blocked at render time by the
    /// client — loading images tells a sender you opened their mail, and for a
    /// spam-trap sender that is a signal you do not want to give.
    pub body_html: Option<String>,
    /// Plain-text body.
    pub body_text: Option<String>,
    /// First 400 characters of the reply, quoted history removed.
    pub snippet: Option<String>,
    /// Attachments present.
    pub has_attachments: bool,
    /// Scored as an auto-responder.
    pub is_auto_reply: bool,
    /// When it happened.
    pub occurred_at: DateTime<Utc>,
    /// When a human opened it.
    pub read_at: Option<DateTime<Utc>>,
    /// Whether the raw MIME is still retained.
    pub raw_available: bool,
    #[schema(value_type = Option<String>, format = Uuid)]
    pub scheduled_send_id: Option<tp_domain::ids::ScheduledSendId>,
    pub reply_to_email: Option<String>,
}

/// A page of messages.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MessageListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The rows, oldest first.
    pub data: Vec<MessageView>,
}

/// Every message in a thread, oldest first.
#[utoipa::path(
    get,
    path = "/threads/{id}/messages",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses(
        (status = 200, description = "Messages", body = MessageListResponse),
        (status = 404, description = "No such thread here"),
    ),
)]
async fn list_thread_messages(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ThreadId>,
) -> Result<Json<MessageListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = tp_db::repo::message::list_for_thread(&mut conn, workspace, id, None, 200).await?;
    Ok(Json(MessageListResponse {
        object: "list",
        data: rows
            .iter()
            .map(|row| MessageView {
                object: "message",
                id: row.id,
                thread_id: row.thread_id,
                direction: match row.direction {
                    tp_db::repo::message::MessageDirection::Inbound => "inbound".to_owned(),
                    tp_db::repo::message::MessageDirection::Outbound => "outbound".to_owned(),
                },
                from_email: row.from_email.clone(),
                from_name: row.from_name.clone(),
                to_emails: row.to_emails.clone(),
                subject: row.subject.clone(),
                body_html: row.body_html.clone(),
                body_text: row.body_text.clone(),
                snippet: row.snippet.clone(),
                has_attachments: row.has_attachments,
                is_auto_reply: row.is_auto_reply,
                occurred_at: row.occurred_at,
                read_at: row.read_at,
                raw_available: row.raw_available,
                scheduled_send_id: row.scheduled_send_id,
                reply_to_email: row.reply_to_email.clone(),
            })
            .collect(),
    }))
}

/// Mark a thread read.
///
/// Reading is not handling: this clears the unread badge and deliberately does
/// **not** take the thread out of `Needs you`. A queue that empties when you
/// glance at it is a queue that lies.
#[utoipa::path(
    post,
    path = "/threads/{id}/read",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses((status = 204, description = "Marked read")),
)]
async fn read_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    InboxService::new(state.ctx.clone())
        .mark_read(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_inbox)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Mark a thread handled — the action that empties the queue.
#[utoipa::path(
    post,
    path = "/threads/{id}/handle",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses((status = 204, description = "Handled")),
)]
async fn handle_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    InboxService::new(state.ctx.clone())
        .bulk(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            &[id],
            BulkAction::Handle,
        )
        .await
        .map_err(map_inbox)?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /threads/{id}/assign`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AssignRequest {
    /// Who to give it to. `null` unassigns.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub user_id: Option<UserId>,
    /// Who the caller believed held it, taken from the row they were looking
    /// at. Omitted means "it was unassigned".
    #[schema(value_type = Option<String>, format = Uuid)]
    pub expected_user_id: Option<UserId>,
}

/// Take a thread, or hand it to somebody.
///
/// A compare-and-swap against `expected_user_id`. Two operators working the
/// same queue must not both end up writing a reply to the same prospect, so the
/// loser gets `409` and refetches rather than both believing they own it.
#[utoipa::path(
    post,
    path = "/threads/{id}/assign",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = AssignRequest,
    responses(
        (status = 204, description = "Assigned"),
        (status = 409, description = "Somebody else took it first"),
    ),
)]
async fn assign_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    ReqJson(body): ReqJson<AssignRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    InboxService::new(state.ctx.clone())
        .assign(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            body.expected_user_id,
            body.user_id,
        )
        .await
        .map_err(map_inbox)?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /threads/{id}/snooze`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct SnoozeRequest {
    /// When to wake it. `null` wakes it now.
    pub until: Option<DateTime<Utc>>,
    /// Why, shown on the card when it comes back.
    pub note: Option<String>,
}

/// Sleep a thread until an instant.
#[utoipa::path(
    post,
    path = "/threads/{id}/snooze",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = SnoozeRequest,
    responses((status = 204, description = "Snoozed")),
)]
async fn snooze_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    ReqJson(body): ReqJson<SnoozeRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    let action = body.until.map_or(BulkAction::Unsnooze, BulkAction::Snooze);
    InboxService::new(state.ctx.clone())
        .bulk(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            &[id],
            action,
        )
        .await
        .map_err(map_inbox)?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /threads/{id}/classify` — a human's correction.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ClassifyRequest {
    /// The label the operator says it is.
    #[schema(value_type = String, format = Uuid)]
    pub label_id: LeadLabelId,
    /// The phrase that made it obvious. Five corrections in thirty days sharing
    /// one phrase propose a rule, with its proof.
    pub trigger_phrase: Option<String>,
    /// A note for colleagues.
    pub note: Option<String>,
}

/// Correct the classifier. Permanent, and never silently reverted.
#[utoipa::path(
    post,
    path = "/threads/{id}/classify",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = ClassifyRequest,
    responses(
        (status = 204, description = "Corrected"),
        (status = 404, description = "No such thread here"),
    ),
)]
async fn classify_thread(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    ReqJson(body): ReqJson<ClassifyRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    InboxService::new(state.ctx.clone())
        .correct(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            body.label_id,
            body.trigger_phrase.as_deref(),
            body.note.as_deref(),
        )
        .await
        .map_err(map_inbox)?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /threads/{id}/attach_lead`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct AttachLeadRequest {
    /// The lead this conversation is with.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// The campaign it belongs to, when the operator knows.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
}

/// Resolve an unmatched thread.
///
/// Also re-points every identifier this conversation has produced, so the next
/// reply in the chain matches on the strongest rung instead of landing in the
/// unmatched pile again. Fixing one thread fixes the conversation.
#[utoipa::path(
    post,
    path = "/threads/{id}/attach_lead",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = AttachLeadRequest,
    responses(
        (status = 204, description = "Attached"),
        (status = 404, description = "No such thread here"),
    ),
)]
async fn attach_lead(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    ReqJson(body): ReqJson<AttachLeadRequest>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    InboxService::new(state.ctx.clone())
        .attach_lead(
            scoped.tenant.workspace_id,
            scoped.tenant.scope.actor(),
            id,
            body.lead_id,
            body.campaign_id,
        )
        .await
        .map_err(map_inbox)?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok(StatusCode::NO_CONTENT)
}

/// An internal note.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct NoteView {
    /// Always `"note"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: ThreadNoteId,
    /// The thread.
    #[schema(value_type = String, format = Uuid)]
    pub thread_id: ThreadId,
    /// Who wrote it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub author_user_id: Option<UserId>,
    /// The text.
    pub body: String,
    /// When.
    pub created_at: DateTime<Utc>,
    /// When it was last edited.
    pub edited_at: Option<DateTime<Utc>>,
}

impl NoteView {
    fn new(row: &ThreadNoteRow) -> Self {
        Self {
            object: "note",
            id: row.id,
            thread_id: row.thread_id,
            author_user_id: row.author_user_id,
            body: row.body.clone(),
            created_at: row.created_at,
            edited_at: row.edited_at,
        }
    }
}

/// A list of notes.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct NoteListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The notes, oldest first.
    pub data: Vec<NoteView>,
}

/// A thread's notes.
#[utoipa::path(
    get,
    path = "/threads/{id}/notes",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    responses((status = 200, description = "Notes", body = NoteListResponse)),
)]
async fn list_notes(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<ThreadId>,
) -> Result<Json<NoteListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxRead)?;
    let rows = InboxService::new(state.ctx.clone())
        .notes(scoped.tenant.workspace_id, scoped.tenant.scope.actor(), id)
        .await
        .map_err(map_inbox)?;
    Ok(Json(NoteListResponse {
        object: "list",
        data: rows.iter().map(NoteView::new).collect(),
    }))
}

/// `POST /threads/{id}/notes`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateNoteRequest {
    /// The text. Never sent to anybody outside the instance.
    pub body: String,
    /// Colleagues to notify.
    #[schema(value_type = Vec<String>, format = Uuid)]
    #[serde(default)]
    pub mentions: Vec<UserId>,
}

/// Add an internal note.
#[utoipa::path(
    post,
    path = "/threads/{id}/notes",
    tag = "inbox",
    params(("id" = String, Path, description = "The thread id")),
    request_body = CreateNoteRequest,
    responses(
        (status = 201, description = "Created", body = NoteView),
        (status = 422, description = "Empty or oversized note"),
    ),
)]
async fn create_note(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<ThreadId>,
    ReqJson(body): ReqJson<CreateNoteRequest>,
) -> Result<(StatusCode, Json<NoteView>), ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    let trimmed = body.body.trim();
    if trimmed.is_empty() || trimmed.len() > 20_000 {
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "a note must be between 1 and 20000 characters",
        ));
    }
    let service = InboxService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();
    let note_id = service
        .add_note(workspace, actor, id, trimmed, &body.mentions)
        .await
        .map_err(map_inbox)?;
    let notes = service
        .notes(workspace, actor, id)
        .await
        .map_err(map_inbox)?;
    let view = notes
        .iter()
        .find(|note| note.id == note_id)
        .map(NoteView::new)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    state.ctx.bus().publish(tp_app::EventNotice::new(
        scoped.tenant.workspace_id.as_uuid(),
        "thread.changed",
        id.as_uuid(),
    ));
    Ok((StatusCode::CREATED, Json(view)))
}

/// `POST /threads/bulk`.
///
/// Either an explicit list of ids or a view to resolve. The second form is what
/// makes "select all 4,312 matching" a click rather than an afternoon: it is
/// resolved server-side into ids, capped, and the response says how many were
/// actually touched.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BulkRequest {
    /// Explicit ids.
    #[schema(value_type = Vec<String>, format = Uuid)]
    #[serde(default)]
    pub thread_ids: Vec<ThreadId>,
    /// Or a view name to resolve into ids, when `thread_ids` is empty.
    pub view: Option<String>,
    /// `read`, `unread`, `archive`, `unarchive`, `handle`, `mute`, `assign`,
    /// `snooze`, `unsnooze`, `delete`.
    pub action: String,
    /// For `assign`.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub user_id: Option<UserId>,
    /// For `snooze`.
    pub until: Option<DateTime<Utc>>,
}

/// What a bulk action did.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BulkResponse {
    /// Always `"bulk_result"`.
    pub object: &'static str,
    /// How many threads changed. Counted from the statement, never assumed
    /// from the size of the request.
    pub affected: u64,
}

/// Run one action over many threads.
#[utoipa::path(
    post,
    path = "/threads/bulk",
    tag = "inbox",
    request_body = BulkRequest,
    responses(
        (status = 200, description = "Applied", body = BulkResponse),
        (status = 400, description = "Too many threads for one action"),
        (status = 422, description = "Unknown action"),
    ),
)]
async fn bulk_threads(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<BulkRequest>,
) -> Result<Json<BulkResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::InboxWrite)?;
    let action = BulkAction::parse(&body.action, body.user_id, body.until).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::UnknownBulkAction,
            "unknown bulk action, or `snooze` without an `until`",
        )
    })?;
    let service = InboxService::new(state.ctx.clone());
    let workspace = scoped.tenant.workspace_id;
    let actor = scoped.tenant.scope.actor();

    let ids = if body.thread_ids.is_empty() {
        let query = ThreadQuery {
            view: body.view.clone(),
            ..ThreadQuery::default()
        };
        let filter = query.to_filter(actor.user_id())?;
        service
            .ids_matching(workspace, actor, &filter)
            .await
            .map_err(map_inbox)?
    } else {
        body.thread_ids.clone()
    };

    let affected = service
        .bulk(workspace, actor, &ids, action)
        .await
        .map_err(map_inbox)?;
    if let Some(first) = ids.first() {
        state.ctx.bus().publish(tp_app::EventNotice::new(
            workspace.as_uuid(),
            "thread.changed",
            first.as_uuid(),
        ));
    }
    Ok(Json(BulkResponse {
        object: "bulk_result",
        affected,
    }))
}

/// One guess about who an unmatched thread belongs to.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MatchCandidateView {
    /// 1 is the best guess.
    pub rank: i16,
    /// The lead.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub lead_id: Option<LeadId>,
    /// The campaign it would belong to.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub campaign_id: Option<CampaignId>,
    /// Which signal suggested it.
    pub signal: String,
    /// An ordering, never presented as a probability.
    pub score: f64,
    /// What the signal actually saw, so the operator can check the guess
    /// instead of trusting it.
    pub evidence: serde_json::Value,
}

impl MatchCandidateView {
    pub(crate) fn new(row: &MatchCandidateRow) -> Self {
        Self {
            rank: row.rank,
            lead_id: row.lead_id,
            campaign_id: row.campaign_id,
            signal: row.signal.clone(),
            score: row.score,
            evidence: row.evidence.clone(),
        }
    }
}
