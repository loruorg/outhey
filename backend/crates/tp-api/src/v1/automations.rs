//! The preview and worker share a decision function. Preview never calls an action.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tp_app::jobs::automation_run::{ReplyAction, ReplyFlow, ReplySample, validate_reference};
use tp_db::DbError;
use tp_db::repo::automation as repo;
use tp_domain::auth::Permission;
use tp_domain::ids::AutomationId;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::extract::Json as Input;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::{ApiError, AppState, ErrorCode};

pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_automations, create_automation))
        .routes(routes!(edit_automation, delete_automation))
        .routes(routes!(test_automation))
}

#[derive(Debug, Serialize, ToSchema)]
struct AutomationView {
    id: Uuid,
    name: String,
    enabled: bool,
    revision: i32,
    definition: ReplyFlow,
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::InternalError).with_source(error)
}

impl TryFrom<repo::Rule> for AutomationView {
    type Error = ApiError;

    fn try_from(value: repo::Rule) -> Result<Self, Self::Error> {
        Ok(Self {
            id: value.id.as_uuid(),
            name: value.name,
            enabled: value.enabled,
            revision: value.revision,
            definition: serde_json::from_value(value.definition).map_err(internal)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
struct AutomationResult {
    action: String,
    issue: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
struct AutomationRun {
    automation_id: Uuid,
    thread_id: Uuid,
    revision: i32,
    matched: bool,
    results: Vec<AutomationResult>,
    created_at: DateTime<Utc>,
}

impl TryFrom<repo::Run> for AutomationRun {
    type Error = ApiError;

    fn try_from(value: repo::Run) -> Result<Self, Self::Error> {
        Ok(Self {
            automation_id: value.automation_id.as_uuid(),
            thread_id: value.thread_id.as_uuid(),
            revision: value.revision,
            matched: value.matched,
            results: serde_json::from_value(value.results).map_err(internal)?,
            created_at: value.created_at,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct AutomationList {
    data: Vec<AutomationView>,
    history: Vec<AutomationRun>,
}

#[utoipa::path(get, path = "/automations", tag = "automations",
    responses((status = 200, description = "Reply rules and the latest 100 runs", body = AutomationList)))]
async fn list_automations(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<AutomationList>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AutomationRead)?;
    let workspace = scoped.tenant.workspace_id;
    let mut conn = scoped.tenant.scope.acquire(state.ctx.pool()).await?;
    let data = repo::list(&mut conn, workspace)
        .await?
        .into_iter()
        .map(AutomationView::try_from)
        .collect::<Result<_, _>>()?;
    let history = repo::history(&mut conn, workspace)
        .await?
        .into_iter()
        .map(AutomationRun::try_from)
        .collect::<Result<_, _>>()?;
    Ok(Json(AutomationList { data, history }))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AutomationInput {
    name: String,
    enabled: bool,
    /// Zero on creation. Send the last saved revision when editing.
    revision: i32,
    definition: ReplyFlow,
}

fn invalid(detail: &'static str) -> ApiError {
    ApiError::field("/definition", "invalid_rule", detail)
}

fn changed() -> ApiError {
    ApiError::with_detail(
        ErrorCode::InvalidStateTransition,
        "This rule changed. Reload the list before you edit it.",
    )
}

async fn save(
    state: &AppState,
    scoped: &Scoped,
    id: Option<AutomationId>,
    input: AutomationInput,
) -> Result<Json<AutomationView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AutomationWrite)?;
    if input.revision < 0 || (input.revision == 0) != id.is_none() {
        return Err(changed());
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.contains('\0') {
        return Err(ApiError::field(
            "/name",
            "invalid_name",
            "Enter a name with 1 to 100 characters.",
        ));
    }
    input.definition.validate().map_err(invalid)?;
    let workspace = scoped.tenant.workspace_id;
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    for action in input
        .definition
        .actions
        .iter()
        .chain(&input.definition.otherwise)
    {
        let permission = match action {
            ReplyAction::Task { .. } => Permission::CrmWrite,
            ReplyAction::Stop => Permission::CampaignWrite,
            ReplyAction::Label { .. } => Permission::LeadWrite,
            _ => Permission::InboxWrite,
        };
        scoped.tenant.require(scoped.principal(), permission)?;
        if input.enabled
            && let Some(issue) = validate_reference(&mut tx, workspace, action).await?
        {
            return Err(invalid(issue));
        }
    }
    let rule = repo::Rule {
        id: id.unwrap_or_default(),
        name: name.to_owned(),
        enabled: input.enabled,
        revision: input.revision,
        definition: serde_json::to_value(input.definition).map_err(internal)?,
    };
    let saved = repo::save(&mut tx, workspace, &rule)
        .await
        .map_err(|error| match error {
            DbError::Conflict { .. } => ApiError::with_detail(
                ErrorCode::ResourceInUse,
                "A rule already has this name. Enter another name.",
            ),
            other => other.into(),
        })?
        .ok_or_else(changed)?;
    let view = AutomationView::try_from(saved)?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(Json(view))
}

#[utoipa::path(post, path = "/automations", tag = "automations", request_body = AutomationInput,
    responses((status = 201, description = "Created", body = AutomationView), (status = 422, description = "Invalid rule")))]
async fn create_automation(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Input(body): Input<AutomationInput>,
) -> Result<(StatusCode, Json<AutomationView>), ApiError> {
    Ok((
        StatusCode::CREATED,
        save(&state, &scoped, None, body).await?,
    ))
}

#[utoipa::path(put, path = "/automations/{id}", tag = "automations",
    params(("id" = Uuid, Path)), request_body = AutomationInput,
    responses((status = 200, description = "Saved", body = AutomationView), (status = 409, description = "Revision mismatch")))]
async fn edit_automation(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AutomationId>,
    Input(body): Input<AutomationInput>,
) -> Result<Json<AutomationView>, ApiError> {
    save(&state, &scoped, Some(id), body).await
}

#[derive(Debug, Deserialize)]
struct Revision {
    revision: i32,
}

#[utoipa::path(delete, path = "/automations/{id}", tag = "automations",
    params(("id" = Uuid, Path), ("revision" = i32, Query)),
    responses((status = 204, description = "Deleted"), (status = 409, description = "Revision mismatch")))]
async fn delete_automation(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AutomationId>,
    Query(input): Query<Revision>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AutomationWrite)?;
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    if !repo::delete(&mut tx, scoped.tenant.workspace_id, id, input.revision).await? {
        return Err(changed());
    }
    tx.commit().await.map_err(DbError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AutomationTest {
    definition: ReplyFlow,
    sample: ReplySample,
}

#[derive(Debug, Serialize, ToSchema)]
struct AutomationPreview {
    matched: bool,
    results: Vec<AutomationResult>,
    previews: Vec<Option<String>>,
}

#[utoipa::path(post, path = "/automations/test", tag = "automations", request_body = AutomationTest,
    responses((status = 200, description = "Branch and planned actions. No changes.", body = AutomationPreview)))]
async fn test_automation(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Input(input): Input<AutomationTest>,
) -> Result<Json<AutomationPreview>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AutomationRead)?;
    input.definition.validate().map_err(invalid)?;
    let sample = input.sample;
    if sample.body.len() > 65536
        || sample.sender.len() > 500
        || sample.subject.len() > 1000
        || sample.campaign.len() > 500
    {
        return Err(invalid("Use a shorter sample reply."));
    }
    let mut tx = scoped.tenant.scope.begin(state.ctx.pool()).await?;
    let (matched, actions) = input.definition.select(&sample);
    let mut results = Vec::with_capacity(actions.len());
    let mut previews = Vec::with_capacity(actions.len());
    for action in actions {
        let preview = match action {
            ReplyAction::Task { title, .. } => Some(sample.render(title, 200)),
            ReplyAction::Note { text } | ReplyAction::Draft { text } => {
                Some(sample.render(text, 4000))
            }
            _ => None,
        };
        let issue = if preview.as_deref() == Some("") {
            Some("The template gives an empty result. Add text to it.")
        } else {
            validate_reference(&mut tx, scoped.tenant.workspace_id, action).await?
        };
        results.push(AutomationResult {
            action: action.description().to_owned(),
            issue: issue.map(str::to_owned),
        });
        previews.push(preview);
    }
    tx.rollback().await.map_err(DbError::from)?;
    Ok(Json(AutomationPreview {
        matched,
        results,
        previews,
    }))
}
