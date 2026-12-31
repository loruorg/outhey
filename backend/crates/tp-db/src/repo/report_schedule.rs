//! Personal activity reports. The private view and schedule share an ID.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{UserId, WorkspaceId};
use uuid::Uuid;

use crate::DbError;

#[derive(Debug, sqlx::FromRow)]
pub struct Schedule {
    pub cadence: String,
    pub enabled: bool,
    pub next_run_at: DateTime<Utc>,
    pub last_run_at: Option<DateTime<Utc>>,
}

pub async fn get(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
) -> Result<Option<Schedule>, DbError> {
    Ok(sqlx::query_as(
        "select cadence, enabled, next_run_at, last_run_at from scheduled_report
         where workspace_id = $1 and created_by = $2 and id = saved_view_id
         and recipient_user_ids = array[$2::uuid] and cardinality(recipient_emails) = 0",
    )
    .bind(workspace)
    .bind(user)
    .fetch_optional(conn)
    .await?)
}

pub async fn history(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "select n.subject from notification_delivery n
         join scheduled_report_run r on r.workspace_id = n.workspace_id and r.id = n.id
         where n.workspace_id = $1 and n.user_id = $2 and n.kind = 'in_app'
         order by r.scheduled_for desc limit 12",
    )
    .bind(workspace)
    .bind(user)
    .fetch_all(conn)
    .await?)
}

pub async fn save(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user: UserId,
    cadence: &str,
    enabled: bool,
    next: DateTime<Utc>,
) -> Result<Schedule, DbError> {
    Ok(sqlx::query_as(
        "with personal as (
           insert into analytics_view (id, workspace_id, name, scope, view_state, created_by)
           values ($3, $1, 'Activity reports ' || $2::uuid::text, 'overview',
                   '{\"kind\":\"personal_activity\"}', $2)
           on conflict (workspace_id, name) do update set updated_at = now()
           where analytics_view.created_by = $2 and analytics_view.view_state = excluded.view_state
           returning id
         )
         insert into scheduled_report (id, workspace_id, saved_view_id, name, cadence, weekday,
             month_day, send_at_time, recipient_user_ids, enabled, next_run_at, created_by)
         select id, $1, id, 'Workspace activity', $4,
             case when $4 = 'weekly' then 1 end, case when $4 = 'monthly' then 1 end,
             time '09:00', array[$2::uuid], $5, $6, $2 from personal
         on conflict (id) do update set cadence = excluded.cadence, weekday = excluded.weekday,
             month_day = excluded.month_day, enabled = excluded.enabled, updated_at = now(),
             next_run_at = case when scheduled_report.enabled and scheduled_report.cadence = $4
                                then scheduled_report.next_run_at else excluded.next_run_at end
         where scheduled_report.workspace_id = $1 and scheduled_report.created_by = $2
         returning cadence, enabled, next_run_at, last_run_at",
    )
    .bind(workspace)
    .bind(user)
    .bind(Uuid::now_v7())
    .bind(cadence)
    .bind(enabled)
    .bind(next)
    .fetch_one(conn)
    .await?)
}

pub async fn due(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
) -> Result<Vec<(WorkspaceId, Uuid)>, DbError> {
    // outhey:cross-tenant-ok The scheduler discovers due IDs before opening a tenant transaction.
    Ok(sqlx::query_as(
        "select workspace_id, id from scheduled_report
         where enabled and next_run_at <= $1 and id = saved_view_id
         and cardinality(recipient_emails) = 0 and recipient_user_ids = array[created_by]
         order by next_run_at, id limit 100",
    )
    .bind(now)
    .fetch_all(conn)
    .await?)
}

pub async fn claim(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar(
        "select cadence from scheduled_report where workspace_id = $1 and id = $2
         and enabled and next_run_at <= $3 and id = saved_view_id
         and cardinality(recipient_emails) = 0 and recipient_user_ids = array[created_by]
         for update skip locked",
    )
    .bind(workspace)
    .bind(id)
    .bind(now)
    .fetch_optional(conn)
    .await?)
}

pub async fn totals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<(i64, i64, i64), DbError> {
    Ok(sqlx::query_as(
        "select count(*) filter (where type = 'email_sent'),
                count(*) filter (where type = 'reply_received'),
                count(*) filter (where type = 'email_bounced')
         from event where workspace_id = $1 and occurred_at >= $2 and occurred_at < $3",
    )
    .bind(workspace)
    .bind(start)
    .bind(end)
    .fetch_one(conn)
    .await?)
}

pub async fn deliver(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    now: DateTime<Utc>,
    next: DateTime<Utc>,
    subject: &str,
) -> Result<bool, DbError> {
    // A member who left the workspace must not receive a report. Pause their schedule.
    Ok(sqlx::query_scalar(
        "with advanced as (
           update scheduled_report s set last_run_at = $3, next_run_at = $4,
               enabled = exists (select 1 from member m where m.workspace_id = $1
                 and m.user_id = s.created_by and m.status = 'active' and m.removed_at is null)
           where s.workspace_id = $1 and s.id = $2 and s.enabled and s.next_run_at <= $3
           returning s.created_by, s.enabled
         ), recorded as (
           insert into scheduled_report_run (id, scheduled_report_id, workspace_id, scheduled_for,
               started_at, finished_at, status, recipients_total, recipients_delivered)
           select $5, $2, $1, s.next_run_at, $3, $3, 'delivered', 1, 1
           from scheduled_report s join advanced a on a.enabled where s.workspace_id = $1 and s.id = $2
           on conflict (scheduled_report_id, scheduled_for) do nothing returning id
         )
         insert into notification_delivery (id, workspace_id, user_id, kind, subject, severity,
             status, attempted_at, delivered_at)
         select r.id, $1, a.created_by, 'in_app', $6, 'info', 'sent', $3, $3
         from recorded r cross join advanced a returning true",
    ).bind(workspace).bind(id).bind(now).bind(next).bind(Uuid::now_v7()).bind(subject)
        .fetch_optional(conn).await?.unwrap_or(false))
}
