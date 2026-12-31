//! Hosted lead capture. A public link grants no access to lead or workspace data.

use std::net::IpAddr;

use axum::Json;
use axum::extract::{DefaultBodyLimit, Path, State};
use chrono::{DateTime, Utc};
use http::{StatusCode, header};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as Document;
use tp_app::AppCtx;
use tp_app::services::lead::{LeadError, LeadService};
use tp_db::counters::RateClass;
use tp_db::repo::lead::{LeadInput, normalize_email, registrable_domain};
use tp_db::repo::rate_limit::{self, Dimension, Policy};
use tp_db::{DbError, WorkspaceScope};
use tp_domain::auth::Permission;
use tp_domain::ids::WorkspaceId;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::extract::Json as Body;
use crate::middleware::rate_limit::ClientAddress;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::{ApiError, ApiResult, AppState, ErrorCode};

/// Workspace management and anonymous read and submission.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(replace, remove))
        .routes(routes!(read, submit))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum Field {
    FirstName,
    LastName,
    CompanyName,
    Title,
    Phone,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Content {
    title: String,
    description: String,
    fields: Vec<Field>,
    required: Vec<Field>,
    consent: String,
    button: String,
    confirmation: String,
}

fn invalid(detail: &'static str) -> ApiError {
    ApiError::with_detail(ErrorCode::ValidationFailed, detail)
}

fn distinct(items: &[Field]) -> bool {
    items.len() <= 5
        && items
            .iter()
            .all(|item| items.iter().filter(|other| *other == item).count() == 1)
}

impl Content {
    fn validate(&self) -> ApiResult<()> {
        for (value, min, max) in [
            (&self.title, 1, 100),
            (&self.description, 0, 500),
            (&self.consent, 1, 400),
            (&self.button, 1, 42),
            (&self.confirmation, 1, 300),
        ] {
            if value.trim().chars().count() < min
                || value.chars().count() > max
                || value.contains('\0')
            {
                return Err(invalid(
                    "Check the form text. Complete all required fields within their limits.",
                ));
            }
        }
        if !distinct(&self.fields)
            || !distinct(&self.required)
            || !self
                .required
                .iter()
                .all(|field| self.fields.contains(field))
        {
            return Err(invalid(
                "Choose each field once and show all required fields.",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Settings {
    content: Content,
    published: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Change {
    revision: i32,
    content: Content,
    published: bool,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct SavedForm {
    id: Uuid,
    public_id: Uuid,
    revision: i32,
    published: bool,
    #[schema(value_type = Content)]
    content: Document<Content>,
    lead_count: i64,
    last_lead_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
struct Collection {
    can_edit: bool,
    forms: Vec<SavedForm>,
}

#[utoipa::path(get, path="/forms", tag="leads", responses((status=200,body=Collection)))]
async fn list(State(ctx): State<AppCtx>, scoped: Scoped) -> ApiResult<Json<Collection>> {
    let tenant = &scoped.tenant;
    tenant.require(scoped.principal(), Permission::LeadRead)?;
    let mut conn = tenant.scope.acquire(ctx.pool()).await?;
    let forms = sqlx::query_as::<_, SavedForm>(
        "select id, public_id, revision, published, content, lead_count, last_lead_at
           from lead_form where workspace_id = $1 order by updated_at desc, id desc",
    )
    .bind(tenant.workspace_id.as_uuid())
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?;
    Ok(Json(Collection {
        can_edit: tenant
            .require(scoped.principal(), Permission::LeadWrite)
            .is_ok(),
        forms,
    }))
}

#[utoipa::path(post, path="/forms", tag="leads", request_body=Settings,
    responses((status=201,body=SavedForm),(status=422,description="Invalid form fields")))]
async fn create(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Body(body): Body<Settings>,
) -> ApiResult<(StatusCode, Json<SavedForm>)> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    body.content.validate()?;
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    let saved = sqlx::query_as::<_, SavedForm>(
        "insert into lead_form (id, public_id, workspace_id, published, content)
         values ($1, $2, $3, $4, $5)
         returning id, public_id, revision, published, content, lead_count, last_lead_at",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::new_v4())
    .bind(scoped.tenant.workspace_id.as_uuid())
    .bind(body.published)
    .bind(Document(body.content))
    .fetch_one(&mut *conn)
    .await
    .map_err(DbError::from)?;
    Ok((StatusCode::CREATED, Json(saved)))
}

fn stale() -> ApiError {
    ApiError::with_detail(
        ErrorCode::PreconditionFailed,
        "This form changed. Reload the page and check the form.",
    )
}

#[utoipa::path(put, path="/forms/{id}", tag="leads", params(("id"=Uuid, Path)), request_body=Change,
    responses((status=200,body=SavedForm),(status=412,description="Form changed")))]
async fn replace(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    Body(body): Body<Change>,
) -> ApiResult<Json<SavedForm>> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    body.content.validate()?;
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    let saved = sqlx::query_as::<_, SavedForm>(
        "update lead_form set content = $4, published = $5, revision = revision + 1, updated_at = now()
          where workspace_id = $1 and id = $2 and revision = $3
          returning id, public_id, revision, published, content, lead_count, last_lead_at"
    )
    .bind(scoped.tenant.workspace_id.as_uuid())
    .bind(id)
    .bind(body.revision)
    .bind(Document(body.content))
    .bind(body.published)
    .fetch_optional(&mut *conn)
    .await.map_err(DbError::from)?
    .ok_or_else(stale)?;
    Ok(Json(saved))
}

#[utoipa::path(delete, path="/forms/{id}", tag="leads", params(("id"=Uuid, Path)),
    responses((status=204,description="Deleted the unpublished form. Leads are unchanged."),(status=412,description="Unpublish the form first")))]
async fn remove(
    State(ctx): State<AppCtx>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadWrite)?;
    let mut conn = scoped.tenant.scope.acquire(ctx.pool()).await?;
    let result =
        sqlx::query("delete from lead_form where workspace_id = $1 and id = $2 and not published")
            .bind(scoped.tenant.workspace_id.as_uuid())
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(DbError::from)?;
    if result.rows_affected() == 0 {
        return Err(stale());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct PublicForm {
    revision: i32,
    #[schema(value_type = Content)]
    content: Document<Content>,
}

fn missing() -> ApiError {
    ApiError::new(ErrorCode::NotFound)
}

async fn published(ctx: &AppCtx, id: Uuid) -> ApiResult<(WorkspaceId, PublicForm)> {
    let workspace = {
        let mut conn = WorkspaceScope::system().acquire(ctx.pool()).await?;
        sqlx::query_scalar::<_, Uuid>(
            "select workspace_id from lead_form where public_id = $1 and published",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(DbError::from)?
        .map(WorkspaceId::from_uuid)
        .ok_or_else(missing)?
    };
    let mut conn = WorkspaceScope::system_for(workspace)
        .acquire(ctx.pool())
        .await?;
    let form = sqlx::query_as::<_, PublicForm>(
        "select f.revision, f.content from lead_form f join workspace w on w.id = f.workspace_id
          where f.public_id = $1 and f.workspace_id = $2 and f.published
            and w.deleted_at is null and w.suspended_at is null and w.scheduled_deletion_at is null"
    )
    .bind(id)
    .bind(workspace.as_uuid())
    .fetch_optional(&mut *conn)
    .await.map_err(DbError::from)?
    .ok_or_else(missing)?;
    Ok((workspace, form))
}

async fn enforce(ctx: &AppCtx, policy: &Policy) -> ApiResult<()> {
    let result = rate_limit::count(ctx.pool(), policy, ctx.now(), 1).await?;
    if !result.allowed {
        return Err(
            ApiError::new(ErrorCode::RateLimited).with_retry_after(result.retry_after_seconds)
        );
    }
    Ok(())
}

fn visitor(address: Option<IpAddr>, write: bool) -> Policy {
    let digest = rate_limit::account_subject(
        &address.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
    );
    let (name, limit) = if write {
        ("form-submit", 8)
    } else {
        ("form-read", 120)
    };
    Policy::per_minute(
        name,
        Dimension::Ip,
        format!("{name}:{digest}"),
        RateClass::Public,
        limit,
    )
}

#[utoipa::path(get, path="/public/forms/{id}", tag="leads", params(("id"=Uuid, Path, description="Public link ID")),
    responses((status=200,body=PublicForm),(status=404,description="Unavailable form"),(status=429,description="Too many requests")))]
async fn read(
    State(ctx): State<AppCtx>,
    Path(id): Path<Uuid>,
    ClientAddress(address): ClientAddress,
) -> ApiResult<impl axum::response::IntoResponse> {
    enforce(&ctx, &visitor(address, false)).await?;
    let (_, form) = published(&ctx, id).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(form)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Submission {
    revision: i32,
    email: String,
    consent: bool,
    first_name: Option<String>,
    last_name: Option<String>,
    company_name: Option<String>,
    title: Option<String>,
    phone: Option<String>,
    website: Option<String>,
}

impl PublicForm {
    fn field(&self, field: Field, input: Option<&str>) -> ApiResult<Option<String>> {
        let value = input.unwrap_or_default().trim();
        if value.is_empty() {
            if self.content.required.contains(&field) {
                return Err(invalid("Complete all required fields."));
            }
            return Ok(None);
        }
        if !self.content.fields.contains(&field)
            || value.chars().count() > 120
            || value.chars().any(char::is_control)
        {
            return Err(invalid(
                "Check the form fields. Use up to 120 characters on each line.",
            ));
        }
        Ok(Some(value.to_owned()))
    }

    fn lead(&self, id: Uuid, body: &Submission) -> ApiResult<LeadInput> {
        if self.revision != body.revision {
            return Err(stale());
        }
        if !body.consent {
            return Err(invalid(
                "Read the consent statement and select the checkbox to continue.",
            ));
        }
        let email =
            normalize_email(&body.email).map_err(|_| invalid("Enter a valid email address."))?;
        let mut input = LeadInput::new("website_visitor");
        input.source_ref = Some(format!("form:{id}:{}", self.revision));
        input.consent_basis = Some("express".to_owned());
        input.company_domain = registrable_domain(&email.domain);
        input.email = Some(email);
        input.first_name = self.field(Field::FirstName, body.first_name.as_deref())?;
        input.last_name = self.field(Field::LastName, body.last_name.as_deref())?;
        input.company_name = self.field(Field::CompanyName, body.company_name.as_deref())?;
        input.title = self.field(Field::Title, body.title.as_deref())?;
        input.phone = self.field(Field::Phone, body.phone.as_deref())?;
        Ok(input)
    }
}

#[utoipa::path(post, path="/public/forms/{id}", tag="leads", params(("id"=Uuid, Path, description="Public link ID")), request_body=Submission,
    responses((status=204,description="Received"),(status=404,description="Unavailable form"),(status=412,description="Form changed"),(status=422,description="Check the fields and consent"),(status=429,description="Too many submissions")))]
async fn submit(
    State(ctx): State<AppCtx>,
    Path(id): Path<Uuid>,
    ClientAddress(address): ClientAddress,
    Body(body): Body<Submission>,
) -> ApiResult<StatusCode> {
    enforce(&ctx, &visitor(address, true)).await?;
    // The website input is hidden from visitors and accessibility tools.
    if body.website.as_ref().is_some_and(|value| !value.is_empty()) {
        return Ok(StatusCode::NO_CONTENT);
    }
    let (workspace, form) = published(&ctx, id).await?;
    let input = form.lead(id, &body)?;
    let policy = Policy::per_minute(
        "form-workspace",
        Dimension::Workspace,
        format!("forms:{workspace}"),
        RateClass::Public,
        120,
    );
    enforce(&ctx, &policy).await?;
    let scope = WorkspaceScope::system_for(workspace);
    let result = LeadService::new(ctx)
        .create(&scope, workspace, &input, &[], None)
        .await;
    match result {
        // A visitor cannot use this response to look up an address.
        Ok(_)
        | Err(LeadError::Duplicate { .. } | LeadError::Suppressed { .. } | LeadError::NotFound) => {
            Ok(StatusCode::NO_CONTENT)
        }
        Err(LeadError::Db(DbError::Check { constraint })) if constraint == "lead_form_closed" => {
            Err(stale())
        }
        Err(_) => Err(ApiError::new(ErrorCode::ServiceUnavailable)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> PublicForm {
        PublicForm {
            revision: 4,
            content: Document(Content {
                title: "Request a call".to_owned(),
                description: String::new(),
                fields: vec![Field::FirstName, Field::Phone],
                required: vec![Field::FirstName],
                consent: "I agree to a reply.".to_owned(),
                button: "Submit".to_owned(),
                confirmation: "Thank you.".to_owned(),
            }),
        }
    }

    fn visitor_input() -> Submission {
        serde_json::from_value(serde_json::json!({
            "revision": 4, "email": "test@example.org", "first_name": " Guest ", "consent": true
        }))
        .expect("valid form input")
    }

    #[test]
    fn accepts_only_the_visible_fields_and_current_consent() {
        let form = example();
        let id = Uuid::new_v4();
        let mut body = visitor_input();
        let lead = form.lead(id, &body).expect("valid visitor");
        assert_eq!(lead.first_name.as_deref(), Some("Guest"));
        assert_eq!(lead.source_kind, "website_visitor");
        assert_eq!(lead.source_ref, Some(format!("form:{id}:4")));
        assert_eq!(lead.consent_basis.as_deref(), Some("express"));
        assert!(lead.created_by_user_id.is_none() && lead.custom.is_empty());
        body.revision = 3;
        assert!(form.lead(id, &body).is_err());
        body.revision = 4;
        body.consent = false;
        assert!(form.lead(id, &body).is_err());
        body.consent = true;
        body.company_name = Some("Hidden".to_owned());
        assert!(form.lead(id, &body).is_err());
        body.company_name = None;
        body.first_name = None;
        assert!(form.lead(id, &body).is_err());
    }

    #[test]
    fn rejects_workspace_and_campaign_injection_and_hides_private_metadata() {
        for name in ["workspace_id", "campaign_id", "list_ids", "consent_basis"] {
            let input = serde_json::json!({
                "revision": 4, "email": "test@example.org", "first_name":"Test", "consent":true,
                (name): Uuid::new_v4()
            });
            assert!(serde_json::from_value::<Submission>(input).is_err());
        }
        let public = serde_json::to_value(example()).expect("public form");
        assert_eq!(public.as_object().expect("object").len(), 2);
        assert!(public.get("content").is_some() && public.get("revision").is_some());
    }

    #[test]
    fn rejects_duplicate_or_hidden_required_fields_and_blank_consent() {
        let mut form = example();
        assert!(form.content.validate().is_ok());
        form.content.fields.push(Field::FirstName);
        assert!(form.content.validate().is_err());
        form.content.fields = vec![Field::Phone];
        assert!(form.content.validate().is_err());
        form.content.required.clear();
        form.content.consent = " ".to_owned();
        assert!(form.content.validate().is_err());
    }

    #[test]
    fn visitor_limits_use_separate_read_and_write_counters_without_raw_addresses() {
        let ip = Some(IpAddr::from([192, 0, 2, 42]));
        let write = visitor(ip, true);
        let read = visitor(ip, false);
        assert_ne!(write.subject_key, read.subject_key);
        assert!(!write.subject_key.contains("192.0.2.42"));
        assert!(write.limit > 0 && write.limit < read.limit);
        assert_eq!(visitor(None, true).limit, write.limit);
    }
}
