//! Classify one thread, and let the pipeline and the agent react.
//!
//! Attached from [`super`] with `#[path]`; see that module's note on why these
//! are three jobs.
//!
//! # What this job will not do
//!
//! It will not assert a terminal state. A classification can label a thread
//! `Interested` or `Not interested`; it cannot decide a meeting happened or a
//! deal was won, and the database refuses the write if it tries
//! (`classification_tier_guard`). The only automatic consequence of a
//! classification is a deal in the pipeline's **entry** stage, and only when
//! the answer came from a human or from the high confidence band.

use std::sync::Arc;

use async_trait::async_trait;
use tp_db::queue::Enqueue;
use tp_db::repo::message;
use tp_db::repo::thread::{self, ClassificationOutcome};
use tp_db::{Actor, WorkspaceScope};
use tp_domain::ids::{MessageId, ThreadId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::services::crm::{ClassificationInput, CrmService, PipelineEffect};
use crate::services::inbox::{
    AutoReplyTier, InboundMessage, InboxService, ReplyClassifier, ReplyLabel, Stage0, stage0,
};

/// The `job.kind` this handler claims.
pub const KIND: &str = "inbox.classify";

/// The payload: which thread to look at.
///
/// Identifiers only. A payload that carried the message text would be a
/// snapshot, and a snapshot goes stale between planning and running — this job
/// deliberately reads the *newest* inbound message at run time, which is what
/// makes deduplicating a burst of replies correct rather than lossy.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClassifyPayload {
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The thread.
    pub thread_id: ThreadId,
    /// Older jobs identify the thread only.
    #[serde(default, rename = "message_id")]
    pub expected_message: Option<MessageId>,
}

/// Classify a thread and fan out the consequences.
#[derive(Debug, Clone)]
pub struct ClassifyHandler {
    /// The model, when the operator configured one. `None` is a working
    /// instance: stage 0 and the operator's rules still run.
    classifier: Option<Arc<dyn ReplyClassifier>>,
}

impl ClassifyHandler {
    /// Build the handler, with or without a model.
    #[must_use]
    pub const fn new(classifier: Option<Arc<dyn ReplyClassifier>>) -> Self {
        Self { classifier }
    }
}

#[async_trait]
impl JobHandler for ClassifyHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: ClassifyPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;
        let workspace = payload.workspace_id;
        if job.workspace_id != Some(workspace) {
            return Err(JobError::permanent(
                "workspace_mismatch",
                "The reply belongs to another workspace.",
            ));
        }
        let scope = WorkspaceScope::system_for(workspace);
        let inbox = InboxService::new(ctx.clone());

        let mut conn = scope
            .acquire(ctx.pool())
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
        let Some(thread_row) = thread::find(&mut conn, workspace, payload.thread_id)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        else {
            // The thread was deleted between enqueue and run. Nothing to do,
            // and nothing wrong.
            return Ok(Outcome::NoOp("thread no longer exists"));
        };
        let Some(row) = message::latest_inbound(&mut conn, workspace, payload.thread_id)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        else {
            return Ok(Outcome::NoOp("no inbound message on this thread"));
        };
        if payload.expected_message.is_some_and(|id| id != row.id) {
            return Ok(Outcome::NoOp("a newer reply is available"));
        }
        let eligible = !matches!(thread_row.label_set_by.as_deref(), Some("human" | "rule"))
            && super::eligible_reply(&mut conn, workspace, &thread_row, &row)
                .await
                .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
        let labels = workspace_labels(&mut conn, workspace)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
        drop(conn);

        let inbound = InboundMessage::from_row(&row);

        // An auto-responder is handled by the out-of-office path and is never
        // classified as a reply, never marked as one, and never handed to an
        // agent. Replying to an autoresponder is a mail loop, and RFC 3834 says
        // do not.
        if let Stage0::AutoReply(verdict) = stage0(inbox.policy(), &inbound) {
            let outcome = inbox
                .record_out_of_office(workspace, payload.thread_id, &inbound, &verdict)
                .await
                .map_err(super::map_inbox)?;
            tracing::info!(
                thread_id = %payload.thread_id,
                resolution = %outcome.resolution,
                tier = ?verdict.tier.unwrap_or(AutoReplyTier::Likely),
                "inbound scored as an auto-responder"
            );
            return Ok(Outcome::Done);
        }

        inbox
            .classify(
                workspace,
                payload.thread_id,
                &inbound,
                &labels,
                if eligible {
                    self.classifier.as_deref()
                } else {
                    None
                },
            )
            .await
            .map_err(super::map_inbox)?;

        apply_classification(ctx, &payload, &row).await
    }

    /// Classification writes one row and supersedes another, both inside one
    /// transaction, so re-running it is safe.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Requeue
    }
}

// A new message or a human correction may have arrived during the model call.
async fn apply_classification(
    ctx: &AppCtx,
    payload: &ClassifyPayload,
    row: &message::MessageRow,
) -> Result<Outcome, JobError> {
    let workspace = payload.workspace_id;
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
    let current = thread::current_classification(&mut conn, workspace, payload.thread_id)
        .await
        .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
    let latest = thread::find(&mut conn, workspace, payload.thread_id)
        .await
        .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
    drop(conn);

    let Some(thread_row) = latest else {
        return Ok(Outcome::Done);
    };

    let Some(classification) = current else {
        return Ok(Outcome::Done);
    };
    if classification.outcome == ClassificationOutcome::Abstained
        || classification.label_id != thread_row.label_id
        || classification.message_id != Some(row.id)
        || thread_row.last_inbound_at != Some(row.occurred_at)
    {
        // The abstain pile is a queue a human works, not a silent bucket.
        return Ok(Outcome::Done);
    }
    let Some(label_id) = classification.label_id else {
        return Ok(Outcome::Done);
    };

    let high_confidence = classification.band.as_deref() == Some("high");
    let human_set = classification.stage == "human";
    let effect = CrmService::new(ctx.clone())
        .advance_from_classification(
            workspace,
            &ClassificationInput {
                thread_id: payload.thread_id,
                lead_id: thread_row.lead_id,
                campaign_id: thread_row.campaign_id,
                step_index: None,
                variant_id: None,
                label_id,
                human_set,
                high_confidence,
                title: thread_row
                    .subject
                    .clone()
                    .unwrap_or_else(|| "Reply".to_owned()),
                owner_user_id: thread_row.assignee_user_id,
                first_reply: Some((row.id, row.occurred_at)),
            },
        )
        .await
        .map_err(|error| JobError::retryable("crm_error", error.to_string()))?;
    if let PipelineEffect::Skipped(reason) = effect {
        tracing::debug!(thread_id = %payload.thread_id, ?reason, "no deal was opened");
    }

    // Only now, and only for a matched thread with a confident label, is an
    // agent allowed to look at this. Everything else is a human's.
    if high_confidence && thread_row.lead_id.is_some() {
        enqueue_agent_drafts(ctx, workspace, payload.thread_id, thread_row.campaign_id).await?;
    }
    Ok(Outcome::Done)
}

/// The labels a classifier may choose from.
///
/// Tier-2 labels — the facts about the world — are excluded here as well as
/// being refused by the database trigger. Two mechanisms, because the trigger
/// is invisible from the prompt and the prompt is invisible from the trigger.
async fn workspace_labels(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<ReplyLabel>, tp_db::DbError> {
    sqlx::query_as(
        "select id, name, description from lead_label
          where workspace_id = $1 and tier = 1 and ai_auto_apply and deleted_at is null
          order by display_order, id",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(tp_db::DbError::from)
}

/// Queue a drafting job for every enabled reply agent scoped to this campaign.
async fn enqueue_agent_drafts(
    ctx: &AppCtx,
    workspace: WorkspaceId,
    thread: ThreadId,
    campaign: Option<tp_domain::ids::CampaignId>,
) -> Result<(), JobError> {
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
    let agents = tp_db::repo::thread::agent::agents_for_campaign(&mut conn, workspace, campaign)
        .await
        .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
    drop(conn);

    for agent in agents {
        let job = Enqueue::new(super::agent_draft::KIND, ctx.now())
            .for_workspace(workspace)
            .deduped_on(format!(
                "{}:{thread}:{}",
                super::agent_draft::KIND,
                agent.id
            ))
            .with_payload(serde_json::json!({
                "workspace_id": workspace,
                "thread_id": thread,
                "agent_id": agent.id,
            }));
        tp_db::queue::enqueue(ctx.pool(), &job)
            .await
            .map_err(|error| JobError::retryable("enqueue_failed", error.to_string()))?;
    }
    Ok(())
}

/// The scope classification runs under: the system, inside one workspace.
///
/// Not a user's scope, because classification is background work that no
/// request is waiting on, and borrowing a member's identity for it would put
/// their id on rows they never touched.
#[must_use]
pub const fn job_actor() -> Actor {
    Actor::System
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_payload_is_identifiers_only() {
        // A payload carrying the message text would be a snapshot, and the
        // dedupe key would then collapse a burst of replies onto whichever one
        // happened to be enqueued first.
        let value = serde_json::json!({
            "workspace_id": WorkspaceId::new(),
            "thread_id": ThreadId::new(),
        });
        let payload: ClassifyPayload =
            serde_json::from_value(value).expect("identifiers are enough");
        assert_ne!(payload.thread_id.as_uuid(), uuid::Uuid::nil());
    }

    #[test]
    fn background_work_acts_as_the_system() {
        assert_eq!(job_actor(), Actor::System);
    }
}
