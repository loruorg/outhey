//! Apply send policy in the inbox transaction. Queue optional playbooks separately.

mod actions;
mod rules;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use tp_db::queue::{Enqueue, enqueue};
use tp_db::repo::{
    analytics, automation as repo, lead, message::NewMessage, scheduled_send, suppression,
};
use tp_db::{DbError, WorkspaceScope};
use tp_domain::ids::{
    AutomationId, CampaignId, LeadId, MessageId, SuppressionEntryId, ThreadId, WorkspaceId,
};

use crate::services::inbox::Stage0;
use crate::{AppCtx, EventNotice, JobEnvelope, JobError, JobHandler};

pub use actions::validate_reference;
pub use rules::{
    ReplyAction, ReplyCondition, ReplyField, ReplyFlow, ReplyOperator, ReplySample, ReplyTrigger,
};

const KIND: &str = "automation.run";

#[derive(Debug, Deserialize)]
struct Pending {
    rule: AutomationId,
    revision: i32,
    message: MessageId,
    thread: ThreadId,
    occurred: DateTime<Utc>,
    lead: LeadId,
}

pub(crate) async fn on_reply(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    row: &NewMessage,
    decision: &Stage0,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    if row.is_dsn || row.is_arf {
        return Ok(());
    }
    let Ok(sender) = lead::normalize_email(&row.from_email) else {
        return Ok(());
    };
    // A forwarded message can name a different lead's thread. Only the sender
    // may change their own enrollment or trigger a rule on their lead.
    let Some(context) = repo::context(conn, workspace, thread, &sender.normalized).await? else {
        return Ok(());
    };
    let trigger = if row.is_auto_reply {
        ReplyTrigger::AutoReply
    } else if matches!(decision, Stage0::Unsubscribe) {
        let entry = suppression::add(
            conn,
            workspace,
            SuppressionEntryId::new(),
            "email",
            Some(&sender.normalized),
            Some(&sender.sha256),
            false,
            "unsubscribe",
            Some("reply"),
            "workspace",
            None,
            None,
            None,
            Some(&row.id.to_string()),
            now,
        )
        .await?;
        lead::mark_suppressed(conn, workspace, &[sender.sha256], entry.id, now).await?;
        ReplyTrigger::Unsubscribe
    } else {
        ReplyTrigger::Reply
    };
    if trigger != ReplyTrigger::AutoReply {
        repo::count_reply(conn, workspace, context.lead_id, row.occurred_at).await?;
    }
    if let Some(campaign) = context.campaign_id {
        apply_policy(
            conn,
            workspace,
            campaign,
            &context,
            trigger,
            row.occurred_at,
            now,
        )
        .await?;
    }
    for (rule, revision) in repo::active(conn, workspace, trigger.key()).await? {
        let job = Enqueue::new(KIND, now)
            .for_workspace(workspace)
            .locked_on(format!("automation:{thread}"))
            .deduped_on(format!("{KIND}:{rule}:{}", row.id))
            .with_payload(json!({
                "rule": rule, "revision": revision, "thread": thread,
                "message": row.id, "occurred": row.occurred_at, "lead": context.lead_id
            }));
        enqueue(&mut *conn, &job).await?;
    }
    Ok(())
}

async fn apply_policy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    context: &repo::Context,
    trigger: ReplyTrigger,
    occurred: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let unsubscribe = trigger == ReplyTrigger::Unsubscribe;
    if trigger != ReplyTrigger::AutoReply {
        repo::stamp_reply(
            conn,
            workspace,
            campaign,
            context.lead_id,
            occurred,
            unsubscribe,
        )
        .await?;
        analytics::mark_dirty_day(conn, workspace, occurred.date_naive(), "late_event", now)
            .await?;
    }
    let stop = match trigger {
        ReplyTrigger::Reply => context.stop_on_reply || context.stop_company_on_reply,
        ReplyTrigger::Unsubscribe => true,
        ReplyTrigger::AutoReply => context.stop_on_auto_reply,
    };
    if stop {
        stop_followups(conn, workspace, campaign, context.lead_id, unsubscribe, now).await?;
    }
    if context.stop_company_on_reply
        && trigger != ReplyTrigger::AutoReply
        && let Some(domain) = context.company_domain.as_deref().filter(|s| !s.is_empty())
    {
        repo::stop_company(conn, workspace, campaign, domain).await?;
    }
    Ok(())
}

async fn stop_followups(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
    unsubscribe: bool,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let (state, reason) = if unsubscribe {
        ("unsubscribed", scheduled_send::SkipReason::LeadUnsubscribed)
    } else {
        ("replied", scheduled_send::SkipReason::Replied)
    };
    scheduled_send::terminate_lead(conn, workspace, campaign, lead, state, None, now).await?;
    scheduled_send::cancel_pending_for_lead(conn, workspace, campaign, lead, reason).await?;
    Ok(())
}

#[derive(Debug)]
struct Handler;

#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(Handler)
}

fn database(error: impl Into<DbError>) -> JobError {
    JobError::retryable("automation_database", error.into().to_string())
}

#[async_trait]
impl JobHandler for Handler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let workspace = job
            .workspace_id
            .ok_or_else(|| JobError::permanent("automation_scope", "The job has no workspace."))?;
        let pending: Pending = serde_json::from_value(job.payload.clone()).map_err(|_| {
            JobError::permanent(
                "automation_payload",
                "The job has no valid reply reference.",
            )
        })?;
        let mut tx = WorkspaceScope::system_for(workspace)
            .begin(ctx.pool())
            .await
            .map_err(database)?;
        // A queued rule that was edited or paused is no longer authorized to run.
        let Some(definition) =
            repo::lock_revision(&mut tx, workspace, pending.rule, pending.revision)
                .await
                .map_err(database)?
        else {
            return Ok(());
        };
        let flow: ReplyFlow = serde_json::from_value(definition).map_err(|_| {
            JobError::permanent("automation_invalid", "Edit the rule and save it again.")
        })?;
        let Some(mut reply) = repo::reply(
            &mut tx,
            workspace,
            pending.thread,
            pending.message,
            pending.occurred,
            pending.lead,
        )
        .await
        .map_err(database)?
        else {
            return Ok(());
        };
        if !lead::normalize_email(&reply.sender)
            .is_ok_and(|sender| sender.normalized == reply.expected_sender)
        {
            return Ok(());
        }
        let sample = ReplySample {
            sender: std::mem::take(&mut reply.sender),
            subject: std::mem::take(&mut reply.subject),
            body: std::mem::take(&mut reply.body),
            campaign: std::mem::take(&mut reply.campaign),
        };
        let (matched, actions) = flow.select(&sample);
        let run = repo::Run {
            automation_id: pending.rule,
            revision: pending.revision,
            thread_id: pending.thread,
            created_at: ctx.now(),
            matched,
            results: json!([]),
        };
        // Claim and all writes share one commit. A lost lease can replay only
        // a rolled-back attempt, never a task or a note that already exists.
        let Some(id) = repo::claim(&mut tx, workspace, &run, pending.message)
            .await
            .map_err(database)?
        else {
            return Ok(());
        };
        let mut results = Vec::with_capacity(actions.len());
        for action in actions {
            let issue = actions::execute(&mut tx, workspace, &run, &mut reply, &sample, action)
                .await
                .map_err(database)?;
            results.push(json!({ "action": action.description(), "issue": issue }));
        }
        repo::finish(&mut tx, workspace, id, &json!(results))
            .await
            .map_err(database)?;
        tx.commit().await.map_err(DbError::from).map_err(database)?;
        ctx.bus().publish(EventNotice::new(
            workspace.as_uuid(),
            "automation.ran",
            id.as_uuid(),
        ));
        Ok(())
    }
}
