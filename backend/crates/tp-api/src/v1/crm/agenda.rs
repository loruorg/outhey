//! A single calendar includes manual and automated follow-ups.

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{Json as ReqJson, idempotency::Idempotent};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_db::{Actor, DbError};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate};
use tp_domain::ids::TaskId;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub(super) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_activities, create_activity))
        .routes(routes!(change_activity, remove_activity))
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
struct AgendaQuery {
    before: Option<Uuid>,
    lead_id: Option<Uuid>,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Activity {
    id: Uuid,
    title: String,
    kind: String,
    status: String,
    body: Option<String>,
    due_at: Option<DateTime<Utc>>,
    due_on: Option<chrono::NaiveDate>,
    duration_minutes: Option<i16>,
    location: Option<String>,
    meeting_url: Option<String>,
    lead_id: Option<Uuid>,
    contact: Option<String>,
    assignee_user_id: Option<Uuid>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ActivityPage {
    data: Vec<Activity>,
    next_cursor: Option<Uuid>,
}

#[utoipa::path(get,path="/crm/activities",tag="crm",params(AgendaQuery),responses((status=200,body=ActivityPage,description="Meetings and tasks")))]
async fn list_activities(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<AgendaQuery>,
) -> Result<Json<ActivityPage>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let mut data=sqlx::query_as::<_,Activity>(
        "select t.id,t.title,t.kind,t.status,t.body,t.due_at,t.due_on,t.duration_minutes,
                t.location,t.meeting_url,t.lead_id,t.assignee_user_id,
                coalesce(nullif(concat_ws(' ',l.first_name,l.last_name),''),l.email) as contact
           from task t left join lead l on l.workspace_id=t.workspace_id and l.id=t.lead_id and l.deleted_at is null
          where t.workspace_id=$1 and ($2::uuid is null or t.id < $2)
            and ($3::uuid is null or t.lead_id=$3)
          order by t.id desc limit 201")
        .bind(scoped.tenant.workspace_id.as_uuid()).bind(query.before).bind(query.lead_id)
        .fetch_all(&mut *conn).await.map_err(DbError::from)?;
    let more = data.len() > 200;
    data.truncate(200);
    let next_cursor = data.last().filter(|_| more).map(|item| item.id);
    Ok(Json(ActivityPage { data, next_cursor }))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct NewActivity {
    kind: String,
    title: String,
    body: Option<String>,
    due_at: DateTime<Utc>,
    lead_id: Option<Uuid>,
    assignee_user_id: Option<Uuid>,
    duration_minutes: Option<i16>,
    location: Option<String>,
    meeting_url: Option<String>,
}

impl Validate for NewActivity {
    fn validate(&self) -> Result<(), DomainError> {
        if !matches!(
            self.kind.as_str(),
            "manual" | "follow_up" | "call" | "meeting"
        ) {
            return Err(DomainError::field(
                "/kind",
                "invalid",
                "Choose a task, follow-up, call or meeting.",
            ));
        }
        if !(1..=200).contains(&self.title.trim().chars().count()) {
            return Err(DomainError::field(
                "/title",
                "length",
                "Enter a title with up to 200 characters.",
            ));
        }
        if self.body.as_ref().is_some_and(|s| s.len() > 20000)
            || self.location.as_ref().is_some_and(|s| s.len() > 512)
        {
            return Err(DomainError::field(
                "/body",
                "length",
                "Shorten the notes or location.",
            ));
        }
        if self.kind == "meeting" {
            if !matches!(self.duration_minutes, Some(5..=480)) {
                return Err(DomainError::field(
                    "/duration_minutes",
                    "range",
                    "Choose 5 to 480 minutes.",
                ));
            }
            if let Some(link) = &self.meeting_url
                && (link.len() > 2048
                    || !url::Url::parse(link).is_ok_and(|url| {
                        url.scheme() == "https"
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                    }))
            {
                return Err(DomainError::field(
                    "/meeting_url",
                    "invalid",
                    "Use an HTTPS meeting link.",
                ));
            }
        } else if self.duration_minutes.is_some()
            || self.meeting_url.is_some()
            || self.location.is_some()
        {
            return Err(DomainError::field(
                "/kind",
                "invalid",
                "Choose Meeting to set a location or duration.",
            ));
        }
        Ok(())
    }
}

fn person(actor: Actor) -> Option<Uuid> {
    if let Actor::User(id) = actor {
        Some(id.as_uuid())
    } else {
        None
    }
}

#[utoipa::path(post,path="/crm/activities",tag="crm",request_body=NewActivity,
    params(("Idempotency-Key" = String, Header, description="Reuse this key when you retry the same activity.")),
    responses((status=201,description="Created"),
              (status=422,description="Check the Idempotency-Key header and activity details.")))]
async fn create_activity(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<NewActivity>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let user = person(scoped.tenant.scope.actor());
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let response=plan.run(&mut tx,workspace,move |conn|Box::pin(async move{
        let id=TaskId::new();
        let result=sqlx::query(
            "insert into task (id,workspace_id,title,body,kind,due_at,due_on,lead_id,assignee_user_id,created_by_user_id,duration_minutes,location,meeting_url)
             select $1,$2,$3,$4,$5,$6,($6::timestamptz at time zone w.timezone)::date,$7,$8,$9,$10,$11,$12
             from workspace w where w.id=$2
             and ($7::uuid is null or exists(select 1 from lead where workspace_id=$2 and id=$7 and deleted_at is null))
             and ($8::uuid is null or exists(select 1 from member where workspace_id=$2 and user_id=$8 and status='active' and removed_at is null))"
        ).bind(id.as_uuid()).bind(workspace.as_uuid()).bind(body.title.trim()).bind(body.body)
        .bind(body.kind).bind(body.due_at).bind(body.lead_id).bind(body.assignee_user_id).bind(user)
        .bind(body.duration_minutes).bind(body.location).bind(body.meeting_url)
        .execute(conn).await.map_err(DbError::from)?;
        if result.rows_affected()!=1 {
            return Err(ApiError::with_detail(ErrorCode::ValidationFailed,"Choose a contact and owner from this workspace."));
        }
        Ok((StatusCode::CREATED,serde_json::json!({"id":id})))
    })).await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(response)
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
struct ChangeActivity {
    status: Option<String>,
    due_at: Option<DateTime<Utc>>,
}

#[utoipa::path(patch,path="/crm/activities/{id}",tag="crm",params(("id"=Uuid,Path)),request_body=ChangeActivity,responses((status=204,description="Changed")))]
async fn change_activity(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    ReqJson(change): ReqJson<ChangeActivity>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    if !matches!(
        change.status.as_deref(),
        None | Some("open" | "done" | "skipped" | "cancelled")
    ) || (change.status.is_none() && change.due_at.is_none())
    {
        return Err(ApiError::with_detail(
            ErrorCode::ValidationFailed,
            "Choose a status or a new time.",
        ));
    }
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let changed=sqlx::query(
        "update task t set status=coalesce($3,t.status),due_at=coalesce($4,t.due_at),
            due_on=coalesce(($4::timestamptz at time zone w.timezone)::date,t.due_on),
            completed_at=case when $3 is null or $3=t.status then t.completed_at when $3 in ('done','skipped') then now() end,
            completed_by_user_id=case when $3 is null or $3=t.status then t.completed_by_user_id when $3 in ('done','skipped') then $5::uuid end
          from workspace w where w.id=$1 and t.workspace_id=$1 and t.id=$2")
        .bind(scoped.tenant.workspace_id.as_uuid()).bind(id).bind(change.status).bind(change.due_at).bind(person(scoped.tenant.scope.actor()))
        .execute(&mut *conn).await.map_err(DbError::from)?;
    require_changed(changed.rows_affected())
}

#[utoipa::path(delete,path="/crm/activities/{id}",tag="crm",params(("id"=Uuid,Path)),responses((status=204,description="Removed")))]
async fn remove_activity(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CrmWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let removed =
        sqlx::query("delete from task where workspace_id=$1 and id=$2 and kind <> 'sequence_step'")
            .bind(scoped.tenant.workspace_id.as_uuid())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(DbError::from)?;
    require_changed(removed.rows_affected())
}

fn require_changed(rows: u64) -> Result<StatusCode, ApiError> {
    if rows == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::new(ErrorCode::NotFound))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meeting_links_and_durations_are_checked() {
        let mut meeting = NewActivity {
            kind: "meeting".into(),
            title: "Call".into(),
            body: None,
            due_at: Utc::now(),
            lead_id: None,
            assignee_user_id: None,
            duration_minutes: Some(30),
            location: None,
            meeting_url: Some("https://example.org/team".into()),
        };
        assert!(meeting.validate().is_ok());
        meeting.meeting_url = Some("javascript:alert(1)".into());
        assert!(meeting.validate().is_err());
        meeting.meeting_url = None;
        meeting.duration_minutes = Some(0);
        assert!(meeting.validate().is_err());
        meeting.duration_minutes = None;
        meeting.kind = "manual".into();
        assert!(meeting.validate().is_ok());
        meeting.kind = "sequence_step".into();
        assert!(meeting.validate().is_err());
    }
}
