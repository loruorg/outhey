//! Inbound mail becomes threads, classifications and — sometimes — drafts.
//!
//! # Three jobs, one file tree
//!
//! `jobs/mod.rs` is WP-01's registration file and no later package edits it
//! (SPEC.md §5.0 rule 2). It declares `reply_ingest` and nothing else this
//! package needs, so the other two handlers are attached from here with
//! `#[path]`: their full paths are `tp_app::jobs::reply_ingest::classify` and
//! `tp_app::jobs::reply_ingest::agent_draft`. Same technique WP-03 used for
//! `handler` and `worker`.
//!
//! # Why these are three jobs and not one
//!
//! Because they fail for different reasons and must not take each other down.
//! Ingestion fails when a provider is unreachable; classification fails when a
//! model provider is unreachable or absent; drafting fails when a model is
//! slow. Fusing them would mean a model outage stopping mail from being
//! stored, which is the one outcome that loses data the operator cannot get
//! back.
//!
//! It is also why the thread is readable the instant it is stored, with its
//! classification still pending, rather than appearing only once a model has
//! had an opinion.
//!
//! # The fourth module, which is not a job
//!
//! [`bounce_dsn`] is a **gate**, not a handler. Most bounces are asynchronous:
//! the receiving server accepts the message at SMTP time and rejects it later,
//! sending a delivery status notification back to the envelope sender — which
//! is a mailbox this job polls. So a bounce arrives down the reply pipe, and
//! without the gate it is stored as a reply, counted as a reply, and handed to
//! the reply classifier, where a model can label a dead address *Interested*.
//!
//! [`bounce_dsn::intercept`] therefore runs before [`InboxService::ingest`]:
//! when it claims a message, nothing here stores a thread or enqueues a
//! classification. It is a gate rather than a separate job because a message
//! diverted after storage has already inflated the reply rate, and because the
//! producer cannot know which of the malformed bounce shapes it is holding —
//! that judgement is [`tp_domain::bounce::dsn`]'s and it needs the body.

#[path = "agent_draft.rs"]
pub mod agent_draft;
#[path = "bounce_dsn.rs"]
pub mod bounce_dsn;
#[path = "inbox_classify.rs"]
pub mod classify;

use std::sync::Arc;

use async_trait::async_trait;
use tp_db::queue::Enqueue;
use tp_db::repo::{automation, lead, message::MessageRow, suppression, thread::ThreadRow};
use tp_domain::ids::{ThreadId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::services::inbox::{InboundMessage, InboxService, Ingested};

/// The `job.kind` this handler claims.
pub const KIND: &str = "inbox.ingest";

/// The payload: one message, already parsed by the IMAP sync.
///
/// A parsed message rather than raw bytes, because parsing belongs to `tp-mail`
/// and doing it twice — once to decide whether to fetch the body, once here —
/// would be work for nothing. The sync caps body length before it becomes a
/// payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IngestPayload {
    /// The tenant. Also carried on the queue row; repeated here so the handler
    /// never has to trust a `None` on the envelope.
    pub workspace_id: WorkspaceId,
    /// The message.
    pub message: InboundMessage,
    /// The verbatim `message/delivery-status` part, when `tp-mail` found one.
    ///
    /// [`InboundMessage`] carries `is_dsn`, which says a report was present but
    /// not what it said, and a bounce cannot be classified from a boolean. The
    /// producer hands over `ParsedMessage::delivery_status` so the gate has the
    /// codes the remote MTA actually sent.
    ///
    /// `#[serde(default)]` on this and the two fields below: a producer written
    /// before they existed still deserialises, so adding them never
    /// dead-letters work already on the queue.
    #[serde(default)]
    pub delivery_status: Option<String>,
    /// The quoted headers of the original message, from the report's
    /// `message/rfc822` or `text/rfc822-headers` part. This is the `Message-ID`
    /// correlation rung.
    #[serde(default)]
    pub original_headers: Option<String>,
    /// The top-level `Content-Type`, which is how the malformed variants — a
    /// `multipart/report` with no machine-readable part — are recognised.
    #[serde(default)]
    pub content_type: Option<String>,
    /// The verbatim `message/feedback-report` part, when `tp-mail` found one.
    ///
    /// The same argument as `delivery_status`, for the other report shape.
    /// [`InboundMessage`] carries `is_arf`, which says an abuse report was
    /// present but not who complained about what, and
    /// [`complaint_ingest`](crate::jobs::complaint_ingest) cannot correlate or
    /// suppress from a boolean. The producer hands over
    /// `ParsedMessage::feedback_report` so the ARF gate has the report the
    /// mailbox provider actually sent.
    ///
    /// `None` when the message is not an ARF, when the producer predates this
    /// field, or when the part was over
    /// [`complaint_ingest::MAX_REPORT_BYTES`](crate::jobs::complaint_ingest::MAX_REPORT_BYTES)
    /// — a queue row is not a mail store, and a header block that large is not
    /// a feedback report.
    #[serde(default)]
    pub feedback_report: Option<String>,
}

/// Store one inbound message, reconstruct its thread, and queue its
/// classification.
#[derive(Debug, Clone)]
pub struct IngestHandler;

#[async_trait]
impl JobHandler for IngestHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: IngestPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;
        if job.workspace_id != Some(payload.workspace_id) {
            return Err(JobError::permanent(
                "workspace_mismatch",
                "The message belongs to another workspace.",
            ));
        }

        // Before the DSN gate, and before anything is stored. An abuse report
        // is a recipient telling their provider we are spam, and sustained
        // complaints are what get a sending domain blocked — a more decisive
        // signal than any bounce, so it is offered the message first. It is
        // also the surer judgement of the two: `is_arf` means `tp-mail` found a
        // real `message/feedback-report` part, where the DSN gate's second path
        // is a heuristic over prose.
        if let Some(outcome) = crate::jobs::complaint_ingest::intercept(ctx, &payload).await? {
            return Ok(outcome);
        }

        // Before anything is stored. A delivery status notification is not a
        // reply: it must not open a thread, must not count toward the reply
        // rate, and must never reach the classifier — an operator seeing
        // "Interested" on a bounce is the outcome this gate prevents.
        if let Some(outcome) = bounce_dsn::intercept(ctx, &payload).await? {
            return Ok(outcome);
        }

        let service = InboxService::new(ctx.clone());

        match service
            .ingest(payload.workspace_id, &payload.message)
            .await
            .map_err(map_inbox)?
        {
            // At-least-once delivery means this is the normal outcome of a
            // retry, not a problem. It is reported as a no-op so that "did
            // nothing on every run" stays visible in the metrics.
            Ingested::Duplicate => Ok(Outcome::NoOp("already ingested")),
            Ingested::Stored { thread_id, .. } => {
                enqueue_classification(ctx, payload.workspace_id, thread_id).await?;
                Ok(Outcome::Done)
            }
        }
    }

    /// Storing a message is idempotent — the UID and the `Message-ID` are both
    /// checked — so a lost lease is safe to re-run.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }
}

/// Match the sender again before sharing text with a provider. A thread may
/// include a forward, or the lead may have opted out since the job was queued.
async fn eligible_reply(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    thread: &ThreadRow,
    row: &MessageRow,
) -> Result<bool, tp_db::DbError> {
    if row.is_auto_reply || row.is_dsn || row.is_arf || thread.lead_id.is_none() {
        return Ok(false);
    }
    let Ok(sender) = lead::normalize_email(&row.from_email) else {
        return Ok(false);
    };
    let Some(link) = automation::context(conn, workspace, thread.id, &sender.normalized).await?
    else {
        return Ok(false);
    };
    let candidate = suppression::Candidate {
        key: link.lead_id.to_string(),
        email_sha256: Some(sender.sha256),
        email_domain: Some(sender.domain),
        company_domain: link.company_domain,
    };
    Ok(
        suppression::check(conn, workspace, &[candidate], link.campaign_id)
            .await?
            .is_empty(),
    )
}

/// Queue the classification of a thread, deduplicated per thread.
///
/// `dedupe_key` means a burst of five replies on one thread classifies once,
/// against the newest message, instead of five times against five snapshots.
pub async fn enqueue_classification(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    thread: ThreadId,
) -> Result<(), JobError> {
    let job = Enqueue::new(classify::KIND, ctx.now())
        .for_workspace(workspace)
        .deduped_on(format!("{}:{thread}", classify::KIND))
        .with_payload(serde_json::json!({
            "workspace_id": workspace,
            "thread_id": thread,
        }));
    tp_db::queue::enqueue(ctx.pool(), &job)
        .await
        .map_err(|error| JobError::retryable("enqueue_failed", error.to_string()))?;
    Ok(())
}

/// Turn an inbox failure into a queue outcome.
///
/// Only the persistence failures are worth retrying. A malformed message will
/// be malformed on every attempt, and retrying it burns the budget that a real
/// transient failure needs.
pub(crate) fn map_inbox(error: crate::services::inbox::InboxError) -> JobError {
    use crate::services::inbox::InboxError;
    match error {
        InboxError::Db(db) if db.is_unavailable() => {
            JobError::retryable("database_unavailable", db.to_string())
        }
        InboxError::Db(db) => JobError::retryable("database_error", db.to_string()),
        other => JobError::permanent("inbox_error", other.to_string()),
    }
}

/// Register every handler this package owns.
///
/// One call at startup; nothing central learns about these kinds. The model
/// arguments are `Option` because an instance with no provider configured is a
/// fully working instance — the classifier abstains and the agent never
/// drafts, both of which are defined behaviour rather than an error.
pub fn register(
    registry: &mut crate::jobs::JobRegistry,
    classifier: Option<Arc<dyn crate::services::inbox::ReplyClassifier>>,
    model: Option<Arc<dyn crate::services::agent::ReplyAgentModel>>,
) -> Result<(), crate::jobs::registry::DuplicateKind> {
    registry.register(Arc::new(IngestHandler))?;
    registry.register(Arc::new(classify::ClassifyHandler::new(classifier)))?;
    registry.register(Arc::new(agent_draft::DraftHandler::new(model)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kinds_are_distinct_and_dotted() {
        // The queue keys retry policy and metrics on the kind string, and two
        // handlers claiming one kind is refused by the registry — loudly, but
        // only at startup.
        let kinds = [KIND, classify::KIND, agent_draft::KIND];
        let mut sorted = kinds.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), kinds.len());
        assert!(kinds.iter().all(|kind| kind.contains('.')));
    }

    #[test]
    fn a_malformed_payload_is_permanent_not_retryable() {
        let error = serde_json::from_value::<IngestPayload>(serde_json::json!({ "nope": 1 }))
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))
            .expect_err("that payload is not an IngestPayload");
        assert!(!error.is_retryable());
        assert_eq!(error.code(), "bad_payload");
    }
}
