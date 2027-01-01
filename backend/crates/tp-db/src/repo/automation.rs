//! Stored reply rules and their execution history.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;
use tp_domain::ids::{
    AutomationId, AutomationRunId, CampaignId, LeadId, MessageId, ThreadId, UserId, WorkspaceId,
};
use uuid::Uuid;

use crate::DbError;

#[derive(Debug, sqlx::FromRow)]
pub struct Rule {
    pub id: AutomationId,
    pub name: String,
    pub enabled: bool,
    pub revision: i32,
    pub definition: Value,
}

#[derive(Debug, sqlx::FromRow)]
pub struct Run {
    pub automation_id: AutomationId,
    pub revision: i32,
    pub thread_id: ThreadId,
    pub matched: bool,
    pub results: Value,
    pub created_at: DateTime<Utc>,
}

pub async fn list(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<Vec<Rule>, DbError> {
    Ok(sqlx::query_as(
        "select id, name, enabled, revision, definition from automation
         where workspace_id = $1 order by lower(name), id",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?)
}

pub async fn history(conn: &mut PgConnection, workspace: WorkspaceId) -> Result<Vec<Run>, DbError> {
    Ok(sqlx::query_as(
        "select automation_id, revision, thread_id, matched, results, created_at
         from automation_run where workspace_id = $1 order by created_at desc, id desc limit 100",
    )
    .bind(workspace)
    .fetch_all(conn)
    .await?)
}

pub async fn save(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    rule: &Rule,
) -> Result<Option<Rule>, DbError> {
    if rule.revision == 0 {
        return Ok(sqlx::query_as(
            "insert into automation (workspace_id, id, name, enabled, definition)
             values ($1, $2, $3, $4, $5) returning id, name, enabled, revision, definition",
        )
        .bind(workspace)
        .bind(rule.id)
        .bind(&rule.name)
        .bind(rule.enabled)
        .bind(&rule.definition)
        .fetch_optional(conn)
        .await?);
    }
    Ok(sqlx::query_as(
        "update automation set name = $3, enabled = $4, definition = $5, revision = revision + 1
         where workspace_id = $1 and id = $2 and revision = $6
         returning id, name, enabled, revision, definition",
    )
    .bind(workspace)
    .bind(rule.id)
    .bind(&rule.name)
    .bind(rule.enabled)
    .bind(&rule.definition)
    .bind(rule.revision)
    .fetch_optional(conn)
    .await?)
}

pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AutomationId,
    revision: i32,
) -> Result<bool, DbError> {
    Ok(
        sqlx::query("delete from automation where workspace_id = $1 and id = $2 and revision = $3")
            .bind(workspace)
            .bind(id)
            .bind(revision)
            .execute(conn)
            .await?
            .rows_affected()
            == 1,
    )
}

pub async fn active(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    trigger: &str,
) -> Result<Vec<(AutomationId, i32)>, DbError> {
    Ok(sqlx::query_as(
        "select id, revision from automation where workspace_id = $1
         and enabled and definition->>'trigger' = $2 order by id",
    )
    .bind(workspace)
    .bind(trigger)
    .fetch_all(conn)
    .await?)
}

pub async fn lock_revision(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AutomationId,
    revision: i32,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar(
        "select definition from automation where workspace_id = $1 and id = $2
         and revision = $3 and enabled for share",
    )
    .bind(workspace)
    .bind(id)
    .bind(revision)
    .fetch_optional(conn)
    .await?)
}

pub async fn claim(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: &Run,
    message: MessageId,
) -> Result<Option<AutomationRunId>, DbError> {
    Ok(sqlx::query_scalar(
        "insert into automation_run (id, workspace_id, automation_id, revision, thread_id,
         message_id, matched, results, created_at) values ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         on conflict (automation_id, message_id) do nothing returning id",
    )
    .bind(AutomationRunId::new())
    .bind(workspace)
    .bind(run.automation_id)
    .bind(run.revision)
    .bind(run.thread_id)
    .bind(message)
    .bind(run.matched)
    .bind(&run.results)
    .bind(run.created_at)
    .fetch_optional(conn)
    .await?)
}

pub async fn finish(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    run: AutomationRunId,
    results: &Value,
) -> Result<(), DbError> {
    sqlx::query(
        "update automation_run set results = $3 where workspace_id = $1 and id = $2 returning id",
    )
    .bind(workspace)
    .bind(run)
    .bind(results)
    .fetch_one(conn)
    .await?;
    Ok(())
}

pub async fn valid_label(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    label: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "select exists(select 1 from lead_label where workspace_id = $1
         and id = $2 and tier = 1 and deleted_at is null for share)",
    )
    .bind(workspace)
    .bind(label)
    .fetch_one(conn)
    .await?)
}

pub async fn valid_member(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: Uuid,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "select exists(select 1 from member where workspace_id = $1 and user_id = $2
         and status = 'active' and removed_at is null for share)",
    )
    .bind(workspace)
    .bind(user)
    .fetch_one(conn)
    .await?)
}

pub async fn label_lead(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead: LeadId,
    label: Uuid,
) -> Result<(), DbError> {
    sqlx::query(
        "update lead set label_id = $3, label_set_by = 'automation', label_set_at = now(),
         label_confidence = null where workspace_id = $1 and id = $2 and deleted_at is null
         and label_set_by is distinct from 'user'",
    )
    .bind(workspace)
    .bind(lead)
    .bind(label)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn task(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead: LeadId,
    campaign: Option<CampaignId>,
    assignee: Option<UserId>,
    title: &str,
    due: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into task (id, workspace_id, lead_id, campaign_id, assignee_user_id,
         title, kind, due_at, due_on) values ($1,$2,$3,$4,$5,$6,'follow_up',$7,($7 at time zone 'UTC')::date)",
    ).bind(Uuid::now_v7()).bind(workspace).bind(lead).bind(campaign).bind(assignee)
        .bind(title).bind(due).execute(conn).await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
pub struct Context {
    pub lead_id: LeadId,
    pub campaign_id: Option<CampaignId>,
    pub company_domain: Option<String>,
    pub stop_on_reply: bool,
    pub stop_on_auto_reply: bool,
    pub stop_company_on_reply: bool,
}

pub async fn context(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    sender: &str,
) -> Result<Option<Context>, DbError> {
    Ok(sqlx::query_as(
        "select t.lead_id, t.campaign_id, l.company_domain, coalesce(p.stop_on_reply, true) as stop_on_reply,
         coalesce(p.stop_on_auto_reply, false) as stop_on_auto_reply,
         coalesce(p.stop_company_on_reply, false) as stop_company_on_reply
         from thread t join lead l on t.workspace_id = l.workspace_id and t.lead_id = l.id
         left join campaign_policy p on p.workspace_id = t.workspace_id and p.campaign_id = t.campaign_id
         where t.workspace_id = $1 and t.id = $2 and t.deleted_at is null
         and l.deleted_at is null and l.email_normalized = $3",
    ).bind(workspace).bind(thread).bind(sender).fetch_optional(conn).await?)
}

pub async fn stamp_reply(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    lead: LeadId,
    occurred: DateTime<Utc>,
    unsubscribe: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_lead set first_replied_at = least(first_replied_at, $4),
         unsubscribed_at = case when $5 then least(unsubscribed_at, $4) else unsubscribed_at end
         where workspace_id = $1 and campaign_id = $2 and lead_id = $3",
    )
    .bind(workspace)
    .bind(campaign)
    .bind(lead)
    .bind(occurred)
    .bind(unsubscribe)
    .execute(conn)
    .await?;
    Ok(())
}

/// Count one personal reply on the lead, with or without a campaign.
pub async fn count_reply(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead: LeadId,
    occurred: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update lead set reply_count = reply_count + 1,
         last_engaged_at = greatest(last_engaged_at, $3)
         where workspace_id = $1 and id = $2",
    )
    .bind(workspace)
    .bind(lead)
    .bind(occurred)
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn stop_company(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    domain: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "with stopped as (
            update campaign_lead c set state = 'stopped', stop_reason_code = 'CANCELLED',
            completed_at = now(), next_send_at = null from lead l
            where c.workspace_id = $1 and c.campaign_id = $2 and c.lead_id = l.id
            and l.workspace_id = $1 and l.company_domain = $3 and l.deleted_at is null
            and c.state in ('pending','in_sequence','paused') returning c.lead_id
         )
         update scheduled_send s set status='skipped', skip_reason='replied'
         from stopped where s.workspace_id = $1 and s.campaign_id = $2
         and s.kind = 'campaign_step' and s.lead_id = stopped.lead_id
         and s.status in ('planned','deferred')",
    )
    .bind(workspace)
    .bind(campaign)
    .bind(domain)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
pub struct Reply {
    pub lead_id: LeadId,
    pub campaign_id: Option<CampaignId>,
    pub campaign: String,
    pub assignee_user_id: Option<UserId>,
    pub manual_label: bool,
    pub expected_sender: String,
    pub sender: String,
    pub subject: String,
    pub body: String,
}

pub async fn reply(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    thread: ThreadId,
    message: MessageId,
    occurred: DateTime<Utc>,
    lead: LeadId,
) -> Result<Option<Reply>, DbError> {
    Ok(sqlx::query_as(
        "select t.lead_id, t.campaign_id, coalesce(c.name, '') as campaign,
         t.assignee_user_id, (t.label_set_by is not distinct from 'human') as manual_label,
         l.email_normalized as expected_sender, m.from_email as sender, coalesce(m.subject,'') as subject, coalesce(m.body_text,m.snippet,'') as body
         from thread t join message m on t.id = m.thread_id and t.workspace_id = m.workspace_id
         join lead l on t.lead_id = l.id and t.workspace_id = l.workspace_id
         left join campaign c on c.id = t.campaign_id and c.workspace_id = t.workspace_id
         where t.workspace_id = $1 and t.id = $2 and m.id = $3 and m.occurred_at = $4
         and m.direction = 'inbound' and not m.is_dsn and not m.is_arf
         and t.lead_id = $5 and t.deleted_at is null and l.deleted_at is null
         and l.email_normalized is not null for update of t",
    ).bind(workspace).bind(thread).bind(message).bind(occurred).bind(lead).fetch_optional(conn).await?)
}
