//! `briefs` — the durable business context every AI surface reads.
//!
//! # Why this is its own resource and not a field on the agent
//!
//! Offer, audience, tone and qualifying criteria are authored once and consumed
//! everywhere: the reply agent, the personalisation prompts, the sequence
//! writer. Hanging them off whichever object happens to need them first means
//! four copies of the same three paragraphs, and the day the offer changes,
//! three of them are wrong. A model grounded on a stale offer writes confident,
//! specific, incorrect email — the worst possible failure for a cold-outreach
//! product, because it is indistinguishable from working.
//!
//! # `facts` is the one field quoted verbatim
//!
//! Everything else in a brief is guidance the model paraphrases. `facts` is the
//! set of claims it is permitted to make, and it goes into the prompt word for
//! word. That is why it is validated as an array of non-empty strings and why
//! the field documentation says, plainly, that it is not a place for
//! credentials: whatever is written here is sent to the operator's configured
//! endpoint.
//!
//! # One default, and promoting is its own call
//!
//! `POST /briefs/{id}/default` rather than `PATCH {"is_default": true}`, because
//! promotion demotes something. A `PATCH` that silently changed a *different*
//! row is the kind of side effect an operator discovers a week later.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use tp_app::services::ai::AiService;
use tp_db::repo::brief::{BriefPatch, BriefRow, NewBrief};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{BriefId, UserId, WorkspaceId};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};
use crate::v1::ai::map_ai_error;

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_briefs, create_brief))
        .routes(routes!(get_brief, patch_brief, delete_brief))
        .routes(routes!(make_default))
}

/// The longest a single brief field may be.
///
/// Every one of these is pasted into a prompt on every call, so length here is
/// a per-generation token cost the operator pays forever. Eight thousand
/// characters is a long, thorough answer to "what is the offer"; a novel is a
/// sign the brief wants splitting.
const MAX_FIELD_CHARS: usize = 8_000;

/// The most proof points one brief may carry.
const MAX_FACTS: usize = 100;

/// The `brief` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BriefView {
    /// Always `"brief"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: BriefId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Operator-facing name.
    pub name: String,
    /// How this workspace writes.
    pub tone: Option<String>,
    /// What is being sold.
    pub offer: Option<String>,
    /// Who it is for.
    pub audience: Option<String>,
    /// What makes a lead a fit.
    pub qualifying_criteria: Option<String>,
    /// What rules a lead out.
    pub disqualifying_criteria: Option<String>,
    /// Background a model may cite.
    pub company_context: Option<String>,
    /// The claims a model is permitted to make, quoted verbatim into the
    /// prompt. Never a place for credentials.
    #[schema(value_type = Object)]
    pub facts: serde_json::Value,
    /// Whether AI surfaces pick this when the caller names no brief.
    pub is_default: bool,
    /// Archived briefs are hidden and can never be the default.
    pub archived: bool,
    /// When it was archived.
    pub archived_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl BriefView {
    /// Render a row.
    #[must_use]
    pub fn new(row: &BriefRow) -> Self {
        Self {
            object: "brief",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            tone: row.tone.clone(),
            offer: row.offer.clone(),
            audience: row.audience.clone(),
            qualifying_criteria: row.qualifying_criteria.clone(),
            disqualifying_criteria: row.disqualifying_criteria.clone(),
            company_context: row.company_context.clone(),
            facts: row.facts.clone(),
            is_default: row.is_default,
            archived: row.archived_at.is_some(),
            archived_at: row.archived_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// `POST /briefs`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateBriefRequest {
    /// 1–120 characters, unique per workspace among live briefs.
    pub name: String,
    /// How this workspace writes.
    pub tone: Option<String>,
    /// What is being sold.
    pub offer: Option<String>,
    /// Who it is for.
    pub audience: Option<String>,
    /// What makes a lead a fit.
    pub qualifying_criteria: Option<String>,
    /// What rules a lead out.
    pub disqualifying_criteria: Option<String>,
    /// Background a model may cite.
    pub company_context: Option<String>,
    /// Claims a model may make. Strings only, ≤ 100 of them.
    pub facts: Option<Vec<String>>,
}

impl Validate for CreateBriefRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        check_name(&mut errors, &self.name);
        check_prose(&mut errors, "/tone", self.tone.as_deref());
        check_prose(&mut errors, "/offer", self.offer.as_deref());
        check_prose(&mut errors, "/audience", self.audience.as_deref());
        check_prose(
            &mut errors,
            "/qualifying_criteria",
            self.qualifying_criteria.as_deref(),
        );
        check_prose(
            &mut errors,
            "/disqualifying_criteria",
            self.disqualifying_criteria.as_deref(),
        );
        check_prose(
            &mut errors,
            "/company_context",
            self.company_context.as_deref(),
        );
        check_facts(&mut errors, self.facts.as_deref());
        errors.into_result()
    }
}

/// `PATCH /briefs/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchBriefRequest {
    /// New name.
    pub name: Option<String>,
    /// New tone.
    pub tone: Option<String>,
    /// New offer.
    pub offer: Option<String>,
    /// New audience.
    pub audience: Option<String>,
    /// New qualifying criteria.
    pub qualifying_criteria: Option<String>,
    /// New disqualifying criteria.
    pub disqualifying_criteria: Option<String>,
    /// New company context.
    pub company_context: Option<String>,
    /// A replacement proof-point list.
    pub facts: Option<Vec<String>>,
    /// Archive or restore. Archiving also clears the default flag, because an
    /// archived brief that still grounds every generation is not archived.
    pub archived: Option<bool>,
    /// Present so a client that tries to promote through `PATCH` is told to use
    /// the dedicated endpoint instead of getting a `200` and no change.
    pub is_default: Option<bool>,
}

impl Validate for PatchBriefRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.is_default.is_some() {
            errors.field(
                "/is_default",
                "immutable",
                "promoting a brief demotes another one, so it is its own call: \
                 POST /briefs/{id}/default",
            );
        }
        if let Some(name) = self.name.as_deref() {
            check_name(&mut errors, name);
        }
        check_prose(&mut errors, "/tone", self.tone.as_deref());
        check_prose(&mut errors, "/offer", self.offer.as_deref());
        check_prose(&mut errors, "/audience", self.audience.as_deref());
        check_prose(
            &mut errors,
            "/qualifying_criteria",
            self.qualifying_criteria.as_deref(),
        );
        check_prose(
            &mut errors,
            "/disqualifying_criteria",
            self.disqualifying_criteria.as_deref(),
        );
        check_prose(
            &mut errors,
            "/company_context",
            self.company_context.as_deref(),
        );
        check_facts(&mut errors, self.facts.as_deref());
        errors.into_result()
    }
}

fn check_name(errors: &mut ValidationErrors, name: &str) {
    let length = name.trim().chars().count();
    if !(1..=120).contains(&length) {
        errors.field(
            "/name",
            "invalid_length",
            "a brief name is 1–120 characters",
        );
    }
}

fn check_prose(errors: &mut ValidationErrors, pointer: &str, value: Option<&str>) {
    if let Some(text) = value
        && text.chars().count() > MAX_FIELD_CHARS
    {
        errors.field(
            pointer,
            "invalid_length",
            format!(
                "a brief field is at most {MAX_FIELD_CHARS} characters — every one of them is \
                 sent on every generation call"
            ),
        );
    }
}

fn check_facts(errors: &mut ValidationErrors, facts: Option<&[String]>) {
    let Some(facts) = facts else { return };
    if facts.len() > MAX_FACTS {
        errors.field(
            "/facts",
            "invalid_length",
            format!("a brief carries at most {MAX_FACTS} facts"),
        );
    }
    if facts.iter().any(|fact| fact.trim().is_empty()) {
        errors.field(
            "/facts",
            "invalid_value",
            "a blank fact is not a claim; remove it rather than storing it",
        );
    }
    if facts
        .iter()
        .any(|fact| fact.chars().count() > MAX_FIELD_CHARS)
    {
        errors.field(
            "/facts",
            "invalid_length",
            format!("each fact is at most {MAX_FIELD_CHARS} characters"),
        );
    }
}

/// Turn a supplied fact list into the JSON array the column stores.
fn facts_json(facts: Option<&[String]>) -> Option<serde_json::Value> {
    facts.map(|values| {
        serde_json::Value::Array(
            values
                .iter()
                .map(|value| serde_json::Value::String(value.trim().to_owned()))
                .collect(),
        )
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort a brief listing accepts.
const SORT: &str = "created_at";

/// Query parameters for `GET /briefs`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListBriefsQuery {
    /// Include archived briefs. Off by default.
    pub include_archived: Option<bool>,
}

/// The briefs in this workspace.
#[utoipa::path(
    get,
    path = "/briefs",
    tag = "briefs",
    params(ListBriefsQuery),
    responses(
        (status = 200, description = "A page of briefs"),
        (status = 400, description = "The cursor does not match this query"),
    ),
)]
async fn list_briefs(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListBriefsQuery>,
) -> Result<Json<ListResponse<BriefView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let include_archived = query.include_archived.unwrap_or(false);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[(
        "include_archived",
        if include_archived { "true" } else { "false" },
    )]);
    let after = crate::v1::ai::created_at_cursor(&pagination, sort, &fingerprint)?
        .map(|(at, id)| (at, BriefId::from_uuid(id)));

    let rows = AiService::new(state.ctx.clone())
        .list_briefs(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            include_archived,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_ai_error)?;

    let views: Vec<BriefView> = rows.iter().map(BriefView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// Create a brief.
///
/// `Idem: yes` (design-api.md §1.8: the header applies to every `POST`). Two
/// briefs with the same name is a `409` only while both are live; a retry that
/// races the first request's commit can still leave one of each, and an agent
/// grounded on the wrong twin says slightly different things for reasons nobody
/// can see.
#[utoipa::path(
    post,
    path = "/briefs",
    tag = "briefs",
    request_body = CreateBriefRequest,
    responses(
        (status = 201, description = "The brief", body = BriefView),
        (status = 409, description = "A live brief already has that name, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A field is too long, or a fact is blank"),
    ),
)]
async fn create_brief(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateBriefRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let facts =
        facts_json(body.facts.as_deref()).unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    let created_by = actor_user(&scoped);
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let row = AiService::new(ctx)
                .create_brief(
                    &scope,
                    &NewBrief {
                        id: BriefId::new(),
                        workspace_id: workspace,
                        name: body.name.trim(),
                        tone: body.tone.as_deref(),
                        offer: body.offer.as_deref(),
                        audience: body.audience.as_deref(),
                        qualifying_criteria: body.qualifying_criteria.as_deref(),
                        disqualifying_criteria: body.disqualifying_criteria.as_deref(),
                        company_context: body.company_context.as_deref(),
                        facts: &facts,
                        created_by,
                    },
                )
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(BriefView::new(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// The acting human, when there is one. An API key acts for the workspace and
/// leaves the authorship columns null rather than borrowing somebody's name.
fn actor_user(scoped: &Scoped) -> Option<UserId> {
    scoped.tenant.scope.actor().user_id()
}

/// One brief.
#[utoipa::path(
    get,
    path = "/briefs/{id}",
    tag = "briefs",
    params(("id" = String, Path, description = "The brief id")),
    responses(
        (status = 200, description = "The brief", body = BriefView),
        (status = 404, description = "No such brief here"),
    ),
)]
async fn get_brief(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<BriefId>,
) -> Result<Json<BriefView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let row = AiService::new(state.ctx.clone())
        .find_brief(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(Json(BriefView::new(&row)))
}

/// Edit a brief.
#[utoipa::path(
    patch,
    path = "/briefs/{id}",
    tag = "briefs",
    params(("id" = String, Path, description = "The brief id")),
    request_body = PatchBriefRequest,
    responses(
        (status = 200, description = "The brief", body = BriefView),
        (status = 404, description = "No such brief here"),
        (status = 422, description = "A field is too long, or `is_default` was supplied"),
    ),
)]
async fn patch_brief(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<BriefId>,
    ValidJson(body): ValidJson<PatchBriefRequest>,
) -> Result<Json<BriefView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let facts = facts_json(body.facts.as_deref());
    let row = AiService::new(state.ctx.clone())
        .update_brief(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &BriefPatch {
                name: body.name.as_deref().map(str::trim),
                tone: body.tone.as_deref(),
                offer: body.offer.as_deref(),
                audience: body.audience.as_deref(),
                qualifying_criteria: body.qualifying_criteria.as_deref(),
                disqualifying_criteria: body.disqualifying_criteria.as_deref(),
                company_context: body.company_context.as_deref(),
                facts: facts.as_ref(),
                archived: body.archived,
            },
            actor_user(&scoped),
        )
        .await
        .map_err(map_ai_error)?;
    Ok(Json(BriefView::new(&row)))
}

/// Make this brief the workspace default.
///
/// Its own endpoint because it demotes the incumbent. The two writes are one
/// transaction: the partial unique index refuses the state where two rows claim
/// the default, so a half-applied promotion would leave the workspace with none.
#[utoipa::path(
    post,
    path = "/briefs/{id}/default",
    tag = "briefs",
    params(("id" = String, Path, description = "The brief id")),
    responses(
        (status = 200, description = "The promoted brief", body = BriefView),
        (status = 404, description = "No such live brief here"),
    ),
)]
async fn make_default(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<BriefId>,
) -> Result<Json<BriefView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let row = AiService::new(state.ctx.clone())
        .set_default_brief(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(Json(BriefView::new(&row)))
}

/// Delete a brief.
///
/// An agent that referenced it keeps running, ungrounded — `agent.brief_id` is
/// `on delete set null`. That is visible on the agent object; substituting some
/// other brief would not be.
#[utoipa::path(
    delete,
    path = "/briefs/{id}",
    tag = "briefs",
    params(("id" = String, Path, description = "The brief id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such brief here"),
    ),
)]
async fn delete_brief(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<BriefId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    AiService::new(state.ctx.clone())
        .delete_brief(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn create(name: &str) -> CreateBriefRequest {
        CreateBriefRequest {
            name: name.to_owned(),
            tone: None,
            offer: None,
            audience: None,
            qualifying_criteria: None,
            disqualifying_criteria: None,
            company_context: None,
            facts: None,
        }
    }

    #[test]
    fn a_nameless_brief_is_refused() {
        assert!(create("   ").validate().is_err());
        assert!(create("ICP v2").validate().is_ok());
    }

    #[test]
    fn a_field_long_enough_to_dominate_every_prompt_is_refused() {
        let mut request = create("ICP v2");
        request.offer = Some("x".repeat(MAX_FIELD_CHARS + 1));
        let error = request.validate().expect_err("too long");
        assert!(error.to_string().contains("offer"));
    }

    #[test]
    fn a_blank_fact_is_refused_rather_than_stored() {
        // A blank entry renders as an empty bullet in the prompt, which reads
        // to a model as a claim it cannot see rather than as nothing.
        let mut request = create("ICP v2");
        request.facts = Some(vec!["We are SOC 2 Type II".to_owned(), "  ".to_owned()]);
        assert!(request.validate().is_err());
    }

    #[test]
    fn promoting_through_patch_is_refused_out_loud() {
        let request = PatchBriefRequest {
            name: None,
            tone: None,
            offer: None,
            audience: None,
            qualifying_criteria: None,
            disqualifying_criteria: None,
            company_context: None,
            facts: None,
            archived: None,
            is_default: Some(true),
        };
        let error = request.validate().expect_err("is_default is not patchable");
        assert!(error.to_string().contains("default"));
    }

    #[test]
    fn facts_are_trimmed_into_a_json_array_of_strings() {
        let json = facts_json(Some(&["  a claim  ".to_owned()])).expect("some facts");
        assert_eq!(json, serde_json::json!(["a claim"]));
        assert!(facts_json(None).is_none());
    }
}
