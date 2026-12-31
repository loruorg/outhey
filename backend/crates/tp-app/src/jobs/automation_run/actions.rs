use chrono::Duration;
use sqlx::PgConnection;
use tp_db::DbError;
use tp_db::repo::{automation as repo, thread};
use tp_domain::ids::{LeadLabelId, UserId, WorkspaceId};

use super::{ReplyAction, ReplySample, stop_followups};

pub async fn validate_reference(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    action: &ReplyAction,
) -> Result<Option<&'static str>, DbError> {
    match action {
        ReplyAction::Assign { user_id }
            if !repo::valid_member(conn, workspace, *user_id).await? =>
        {
            Ok(Some("Choose an active member of this workspace."))
        }
        ReplyAction::Label { label_id }
            if !repo::valid_label(conn, workspace, *label_id).await? =>
        {
            Ok(Some("Choose a label that a rule can apply."))
        }
        _ => Ok(None),
    }
}

pub(super) async fn execute(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: &repo::Run,
    reply: &mut repo::Reply,
    sample: &ReplySample,
    action: &ReplyAction,
) -> Result<Option<&'static str>, DbError> {
    if let Some(issue) = validate_reference(conn, workspace, action).await? {
        return Ok(Some(issue));
    }
    let id = run.thread_id;
    match action {
        ReplyAction::Assign { user_id } => {
            let target = Some(UserId::from_uuid(*user_id));
            if !thread::assign_if_unchanged(conn, workspace, id, reply.assignee_user_id, target)
                .await?
            {
                return Ok(Some(
                    "Another member changed the assignment. Check the conversation.",
                ));
            }
            thread::record_assignment(
                conn,
                workspace,
                id,
                reply.assignee_user_id,
                target,
                None,
                "rule",
                None,
            )
            .await?;
            reply.assignee_user_id = target;
        }
        ReplyAction::Label { label_id } => {
            if reply.manual_label {
                return Ok(Some("The conversation already has a manual label."));
            }
            thread::set_label(
                conn,
                workspace,
                id,
                Some(LeadLabelId::from_uuid(*label_id)),
                "rule",
                None,
            )
            .await?;
            repo::label_lead(conn, workspace, reply.lead_id, *label_id).await?;
        }
        ReplyAction::Task { title, due_hours } => {
            let rendered = sample.render(title, 200);
            if rendered.is_empty() {
                return Ok(Some("The task title is empty. Add text to the template."));
            }
            let due = run.created_at + Duration::hours(i64::from(*due_hours));
            repo::task(
                conn,
                workspace,
                reply.lead_id,
                reply.campaign_id,
                reply.assignee_user_id,
                &rendered,
                due,
            )
            .await?;
        }
        ReplyAction::Note { text } | ReplyAction::Draft { text } => {
            let mut body = sample.render(text, 4000);
            if body.is_empty() {
                return Ok(Some("The note is empty. Add text to the template."));
            }
            if matches!(action, ReplyAction::Draft { .. }) {
                body.insert_str(0, "Suggested reply\n");
            }
            thread::add_note(conn, workspace, id, None, &body, &[]).await?;
        }
        ReplyAction::Stop => {
            let Some(campaign) = reply.campaign_id else {
                return Ok(Some("The conversation has no campaign."));
            };
            stop_followups(
                conn,
                workspace,
                campaign,
                reply.lead_id,
                false,
                run.created_at,
            )
            .await?;
        }
        ReplyAction::Archive => {
            thread::set_archived(conn, workspace, &[id], true, run.created_at).await?;
        }
        ReplyAction::Reopen => {
            thread::set_archived(conn, workspace, &[id], false, run.created_at).await?;
            thread::raise_needs_you(conn, workspace, id).await?;
        }
    }
    Ok(None)
}
