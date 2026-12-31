use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use tp_app::services::campaign::preview_email;
use tp_db::DbError;
use tp_domain::auth::Permission;
use tp_domain::ids::LeadId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(update, remove))
        .routes(routes!(preview))
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct TemplateInput {
    name: String,
    subject: String,
    body_text: String,
}

#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Template {
    id: Uuid,
    name: String,
    subject: String,
    body_text: String,
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct PreviewInput {
    #[schema(value_type = String, format = Uuid)]
    lead_id: LeadId,
    subject: String,
    body_text: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct Preview {
    subject: String,
    body_text: String,
}

fn check_copy(subject: &str, body: &str) -> Result<(), ApiError> {
    if subject.trim().is_empty()
        || subject.chars().count() > 255
        || subject.contains(['\r', '\n', '\0'])
    {
        return Err(ApiError::field(
            "/subject",
            "invalid",
            "Enter a single subject line of 1 to 255 characters.",
        ));
    }
    if body.trim().is_empty() || body.chars().count() > 100_000 || body.contains('\0') {
        return Err(ApiError::field(
            "/body_text",
            "invalid",
            "Enter a message of 1 to 100,000 characters.",
        ));
    }
    Ok(())
}

#[utoipa::path(get, path = "/templates", tag = "campaigns", responses(
    (status = 200, description = "Saved email templates", body = Vec<Template>)
))]
async fn list(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<Vec<Template>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let rows = sqlx::query_as::<_, Template>(
        "select id, name, subject, body_text from campaign_template where workspace_id = $1 order by lower(name)"
    )
    .bind(scoped.tenant.workspace_id.as_uuid())
    .fetch_all(&mut *conn)
    .await.map_err(DbError::from)?;
    Ok(Json(rows))
}

async fn save(
    state: &AppState,
    scoped: &ScopedGuarded,
    id: Option<Uuid>,
    body: TemplateInput,
) -> Result<Json<Template>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    check_copy(&body.subject, &body.body_text)?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.contains('\0') {
        return Err(ApiError::field(
            "/name",
            "invalid",
            "Enter a name of 1 to 120 characters.",
        ));
    }
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let statement = if id.is_some() {
        "update campaign_template set name = $3, subject = $4, body_text = $5
         where id = $1 and workspace_id = $2 returning id, name, subject, body_text"
    } else {
        "insert into campaign_template (id, workspace_id, name, subject, body_text)
         values ($1, $2, $3, $4, $5) returning id, name, subject, body_text"
    };
    let saved = sqlx::query_as::<_, Template>(statement)
        .bind(id.unwrap_or_else(Uuid::now_v7))
        .bind(scoped.tenant.workspace_id.as_uuid())
        .bind(name)
        .bind(body.subject.trim())
        .bind(body.body_text)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|error| match DbError::from(error) {
            DbError::Conflict { .. } => {
                ApiError::field("/name", "taken", "Choose another template name.")
            }
            other => ApiError::from(other),
        })?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(saved))
}

#[utoipa::path(post, path = "/templates", tag = "campaigns", request_body = TemplateInput, responses(
    (status = 201, description = "Template saved", body = Template)
))]
async fn create(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<TemplateInput>,
) -> Result<(StatusCode, Json<Template>), ApiError> {
    Ok((
        StatusCode::CREATED,
        save(&state, &scoped, None, body).await?,
    ))
}

#[utoipa::path(put, path = "/templates/{id}", tag = "campaigns", params(("id" = String, Path)), request_body = TemplateInput, responses(
    (status = 200, description = "Template updated", body = Template)
))]
async fn update(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
    ReqJson(body): ReqJson<TemplateInput>,
) -> Result<Json<Template>, ApiError> {
    save(&state, &scoped, Some(id), body).await
}

#[utoipa::path(delete, path = "/templates/{id}", tag = "campaigns", params(("id" = String, Path)), responses(
    (status = 204, description = "Template deleted")
))]
async fn remove(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignWrite)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let result = sqlx::query("delete from campaign_template where id = $1 and workspace_id = $2")
        .bind(id)
        .bind(scoped.tenant.workspace_id.as_uuid())
        .execute(&mut *conn)
        .await
        .map_err(DbError::from)?;
    if result.rows_affected() == 0 {
        return Err(ApiError::new(ErrorCode::NotFound));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/templates/preview", tag = "campaigns", request_body = PreviewInput, responses(
    (status = 200, description = "Personalized copy without sending any email", body = Preview)
))]
async fn preview(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<PreviewInput>,
) -> Result<Json<Preview>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::CampaignRead)?;
    scoped
        .tenant
        .require(scoped.principal(), Permission::LeadRead)?;
    check_copy(&body.subject, &body.body_text)?;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let lead = tp_db::repo::lead::find(&mut conn, scoped.tenant.workspace_id, body.lead_id)
        .await?
        .filter(|row| row.deleted_at.is_none())
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    let (subject, body_text) = preview_email(&lead, &body.subject, &body.body_text)?;
    Ok(Json(Preview { subject, body_text }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_cannot_inject_a_header_or_omit_the_message() {
        assert!(check_copy("Hello {{first_name}}", "Hi").is_ok());
        assert!(check_copy("Hi\r\nBcc: someone", "Hello").is_err());
        assert!(check_copy("  ", "Body").is_err());
        assert!(check_copy("Hi", " \n").is_err());
        assert!(check_copy(&"x".repeat(256), "ok").is_err());
        assert!(check_copy("Hi", &"x".repeat(100_001)).is_err());
    }
}
