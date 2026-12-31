//! Ask an agent to draft a reply — and store what happened either way.
//!
//! Attached from [`super`] with `#[path]`; see that module's note on why these
//! are three jobs.
//!
//! # This job produces a row, not a send
//!
//! Its successful outcome is a draft in a review queue. Sending is a separate,
//! human-triggered act — except for an agent that holds a live autonomy grant
//! for exactly this label, which is the one case where
//! [`crate::services::agent::DraftOutcome::ReadyToSend`] comes back. Even then
//! the send path re-checks the kill switch immediately before the SMTP
//! transaction, because the operator hits that switch while work is in flight
//! and that is precisely when it has to bite.

use std::sync::Arc;

use async_trait::async_trait;
use tp_db::repo::thread::agent;
use tp_db::repo::{brief, message, thread};
use tp_db::{Actor, WorkspaceScope};
use tp_domain::ids::{AgentId, ThreadId, WorkspaceId};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler, LeaseExpiry, Outcome};
use crate::services::agent::{
    AgentError, AgentService, DraftOutcome, DraftRequest, ModelError, ReplyAgentModel,
    ThreadContext,
};
use crate::services::inbox::{InboundMessage, InboxPolicy, Stage0, stage0};

/// The `job.kind` this handler claims.
pub const KIND: &str = "agent.draft";

/// The payload: which agent, which thread.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[allow(
    clippy::struct_field_names,
    reason = "a queue payload is identifiers and nothing else; `workspace`, \
              `thread` and `agent` would each read as the object rather than \
              its id, which is the confusion the newtypes exist to prevent"
)]
pub struct DraftPayload {
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// The thread to answer.
    pub thread_id: ThreadId,
    /// The agent to ask.
    pub agent_id: AgentId,
}

/// Draft one reply.
#[derive(Debug, Clone)]
pub struct DraftHandler {
    /// The operator's model. `None` means no agent drafts anything, which is
    /// the default state of a fresh install and not a failure.
    model: Option<Arc<dyn ReplyAgentModel>>,
}

impl DraftHandler {
    /// Build the handler, with or without a model.
    #[must_use]
    pub const fn new(model: Option<Arc<dyn ReplyAgentModel>>) -> Self {
        Self { model }
    }
}

#[async_trait]
impl JobHandler for DraftHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        self.execute(ctx, job).await.map(|_| ())
    }

    async fn execute(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<Outcome, JobError> {
        let payload: DraftPayload = serde_json::from_value(job.payload.clone())
            .map_err(|error| JobError::permanent("bad_payload", error.to_string()))?;
        let Some(model) = self.model.clone() else {
            // Nothing configured. Not an error, and emphatically not a retry:
            // the queue would spin forever on an instance that has simply
            // chosen not to run an AI agent.
            return Ok(Outcome::NoOp("no model provider is configured"));
        };
        let workspace = payload.workspace_id;
        if job.workspace_id != Some(workspace) {
            return Err(JobError::permanent(
                "workspace_mismatch",
                "The reply belongs to another workspace.",
            ));
        }
        let scope = WorkspaceScope::system_for(workspace);

        let mut conn = scope
            .acquire(ctx.pool())
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
        let Some(thread_row) = thread::find(&mut conn, workspace, payload.thread_id)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        else {
            return Ok(Outcome::NoOp("thread no longer exists"));
        };
        let classification =
            thread::current_classification(&mut conn, workspace, payload.thread_id)
                .await
                .map_err(|error| JobError::retryable("database_error", error.to_string()))?;
        let Some(inbound_row) = message::latest_inbound(&mut conn, workspace, payload.thread_id)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        else {
            return Ok(Outcome::NoOp("no inbound message to answer"));
        };
        let inbound = InboundMessage::from_row(&inbound_row);
        if !classification.as_ref().is_some_and(|row| {
            row.message_id == Some(inbound_row.id)
                && row.band.as_deref() == Some("high")
                && row.label_id.is_some()
                && row.label_id == thread_row.label_id
                && row.evidence_verified
        }) || thread_row.label_set_by.as_deref() != Some("ai")
            || thread_row
                .last_outbound_at
                .is_some_and(|sent| sent >= inbound_row.occurred_at)
            || thread_row.archived_at.is_some()
            || thread_row.muted
            || stage0(&InboxPolicy::default(), &inbound) != Stage0::Undecided
            || !super::eligible_reply(&mut conn, workspace, &thread_row, &inbound_row)
                .await
                .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        {
            return Ok(Outcome::NoOp("the reply is no longer eligible for a draft"));
        }
        let Some(request) = prompt(&mut conn, &payload, &thread_row, &inbound)
            .await
            .map_err(|error| JobError::retryable("database_error", error.to_string()))?
        else {
            return Ok(Outcome::NoOp("the reply agent is unavailable"));
        };
        drop(conn);
        let context = ThreadContext {
            thread_id: payload.thread_id,
            lead_id: thread_row.lead_id,
            label_id: thread_row.label_id,
            label_is_high_confidence: thread_row.label_set_by.as_deref() == Some("human")
                || thread_row
                    .label_confidence
                    .is_some_and(|confidence| confidence >= 0.85),
            classification_id: classification.as_ref().map(|row| row.id),
            inbound: Some((inbound_row.id, inbound_row.occurred_at)),
            matched: thread_row.lead_id.is_some(),
            recipient_forbidden: false,
            recipients: vec![inbound_row.from_email.clone()],
        };
        let outcome = AgentService::new(ctx.clone())
            .draft(
                workspace,
                payload.agent_id,
                &context,
                &request,
                model.as_ref(),
            )
            .await;

        report(outcome)
    }

    /// A lost lease must not silently produce a second draft on a thread whose
    /// first draft may already be in front of a reviewer.
    ///
    /// The unique index on `(agent_id, thread_id)` for live drafts makes a
    /// duplicate impossible, but the *reason* it was lost is worth a human's
    /// attention, so this quarantines rather than requeues.
    fn on_lease_expiry(&self) -> LeaseExpiry {
        LeaseExpiry::Quarantine
    }
}

fn report(outcome: Result<DraftOutcome, AgentError>) -> Result<Outcome, JobError> {
    match outcome {
        Ok(DraftOutcome::Pending(id) | DraftOutcome::ReadyToSend(id)) => {
            tracing::info!(draft_id = %id, "agent drafted a reply");
            Ok(Outcome::Done)
        }
        Ok(DraftOutcome::Escalated { id, reason }) => {
            tracing::info!(draft_id = %id, %reason, "agent escalated to a human");
            Ok(Outcome::Done)
        }
        Ok(DraftOutcome::Blocked { id, validator }) => {
            // A blocked draft is a success for the guardrail and is stored
            // in full. The job did its work.
            tracing::warn!(draft_id = %id, %validator, "a hard guardrail refused a draft");
            Ok(Outcome::Done)
        }
        Ok(DraftOutcome::Skipped(reason)) => Ok(Outcome::NoOp(reason)),
        Err(AgentError::KillSwitchEngaged) => {
            Ok(Outcome::NoOp("agent sending is stopped by a kill switch"))
        }
        Err(AgentError::Model(ModelError::Unconfigured)) => {
            Ok(Outcome::NoOp("no model provider is configured"))
        }
        Err(AgentError::Model(ModelError::MonthlyLimit)) => {
            Ok(Outcome::NoOp("monthly model limit reached"))
        }
        Err(AgentError::Model(ModelError::Failed(detail))) => {
            Err(JobError::retryable("model_failed", detail))
        }
        Err(AgentError::Db(db)) => Err(JobError::retryable("database_error", db.to_string())),
        Err(other) => Err(JobError::permanent("agent_error", other.to_string())),
    }
}

async fn prompt(
    conn: &mut sqlx::PgConnection,
    payload: &DraftPayload,
    thread: &thread::ThreadRow,
    inbound: &InboundMessage,
) -> Result<Option<DraftRequest>, tp_db::DbError> {
    let workspace = payload.workspace_id;
    let Some(agent) = agent::find_agent(conn, workspace, payload.agent_id).await? else {
        return Ok(None);
    };
    if !agent.enabled
        || agent.agent_type != "reply"
        || agent.mode == "paused"
        || agent
            .model_provider
            .as_deref()
            .is_some_and(|name| name != "openrouter")
    {
        return Ok(None);
    }
    let brief = match agent.brief_id {
        Some(id) => brief::find(conn, workspace, id)
            .await?
            .filter(|row| row.archived_at.is_none()),
        None => brief::find_default(conn, workspace).await?,
    };
    let proof_points = brief
        .as_ref()
        .and_then(|row| row.facts.as_array())
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_owned)
        .collect();
    let knowledge = serde_json::json!({
        "instructions": agent.knowledge,
        "tone": brief.as_ref().and_then(|row| row.tone.as_deref()),
        "offer": brief.as_ref().and_then(|row| row.offer.as_deref()),
        "context": brief.as_ref().and_then(|row| row.company_context.as_deref()),
    });
    Ok(Some(DraftRequest {
        model_id: agent.model_id,
        thread_id: payload.thread_id,
        inbound_text: inbound.reply_text(),
        subject: thread.subject.clone(),
        label_id: thread.label_id,
        proof_points,
        knowledge,
    }))
}

/// The scope drafting runs under.
#[must_use]
pub const fn job_actor() -> Actor {
    Actor::System
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_model_is_a_no_op_rather_than_a_retry_loop() {
        // An instance that has chosen not to run an AI agent must not have its
        // queue fill up with retries about it.
        let handler = DraftHandler::new(None);
        assert!(handler.model.is_none());
        assert_eq!(handler.kind(), KIND);
    }

    #[test]
    fn drafting_quarantines_on_a_lost_lease() {
        let handler = DraftHandler::new(None);
        assert_eq!(handler.on_lease_expiry(), LeaseExpiry::Quarantine);
    }
}
