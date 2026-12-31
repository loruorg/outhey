//! `ai` — prompts, immutable versions, generations, and the preview loop.
//!
//! # What this surface is shaped to make easy
//!
//! Seeing the output before paying for all of it. `POST
//! /ai/prompts/{id}/preview` runs a prompt against at most ten leads and writes
//! **nothing**: no cells, no cost rows, no review queue entries. Then
//! `POST /ai/prompts/{id}/generate` commits. That two-step is the only part of
//! the parity target's AI column writer worth copying, and it is the reason
//! this module exists in this shape rather than as one fire-and-hope endpoint.
//!
//! # What it deliberately does not offer
//!
//! A way to edit a prompt version. `PATCH /ai/prompts/{id}` changes the name,
//! the destination column, the fallback and the review requirement — never the
//! template, the model or the params. Those mint a new version, because a line
//! that went to ten thousand prospects has to stay recoverable exactly as it
//! was, and an editable version makes that impossible. Rolling back is
//! `POST …/versions/{version}/activate`, which is free and loses nothing.
//!
//! There is also no endpoint that turns a generation into output without a
//! reviewer when the prompt says review is required: `require_review` puts
//! every `ok` row into `pending`, and the unreviewed count is on the prompt
//! object so a campaign preflight can block on a number rather than a hope.
//!
//! # With no provider configured
//!
//! `GET /ai/model` answers plainly — what is configured, where it points,
//! whether that address is private, and whether spend can be priced. With
//! nothing configured, generation returns `422 llm_unconfigured` and the rest
//! of the product is untouched. Nothing here ever substitutes placeholder text
//! for a generation: personalisation that silently produces garbage for three
//! per cent of rows is a deliverability problem discovered from a spam folder.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use tp_app::services::agent::ModelError;
use tp_app::services::ai::{
    AiError, AiService, GenerationOutcome, ModelStatus, PreviewRun, PromptDraft, VersionDraft,
    template_placeholders,
};
use tp_db::repo::ai_prompt::{
    AiGenerationRow, AiPromptRow, AiPromptVersionRow, FALLBACK_KINDS, GENERATION_STATUSES,
    PromptPatch, REVIEW_STATES,
};
use tp_domain::auth::Permission;
use tp_domain::error::{DomainError, Validate, ValidationErrors};
use tp_domain::ids::{
    AiGenerationId, AiPromptId, AiPromptVersionId, BriefId, LeadId, ProviderId, WorkspaceId,
};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::idempotency::{MaybeIdempotent, Plan};
use crate::extract::{ListResponse, Pagination, ValidJson, filter_fingerprint};
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(model_status))
        .routes(routes!(list_prompts, create_prompt))
        .routes(routes!(get_prompt, patch_prompt, delete_prompt))
        .routes(routes!(prompt_usage))
        .routes(routes!(list_versions, create_version))
        .routes(routes!(get_version))
        .routes(routes!(activate_version))
        .routes(routes!(retire_version))
        .routes(routes!(preview_prompt))
        .routes(routes!(generate_prompt))
        .routes(routes!(list_generations))
        .routes(routes!(review_generation))
}

/// The longest template this API accepts.
///
/// The column allows 100 000; this is the same number, stated at the edge so a
/// caller gets a field-shaped `422` rather than a check-constraint violation
/// they cannot act on.
const MAX_TEMPLATE_CHARS: usize = 100_000;

/// Turn a service failure into a problem document.
///
/// Shared with [`crate::v1::briefs`], which is the other half of this surface.
pub fn map_ai_error(error: AiError) -> ApiError {
    match error {
        AiError::Db(db) => ApiError::from(db),
        AiError::NotFound => ApiError::new(ErrorCode::NotFound),
        AiError::NoActiveVersion => ApiError::with_detail(
            ErrorCode::InvalidStateTransition,
            "this prompt has no active version, so there is nothing to run. Create a version \
             first, or activate one of the existing ones.",
        ),
        AiError::TooManyRows { requested, allowed } => ApiError::with_detail(
            ErrorCode::ValidationFailed,
            format!(
                "{requested} leads were supplied; this endpoint runs at most {allowed} at a time"
            ),
        )
        .with_field_error(
            tp_domain::FieldError::new("/lead_ids", "invalid_length", "too many leads")
                .with("max", allowed),
        ),
        AiError::BadReviewState(state) => ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{state}` is not a review state. Accepted: {}",
                REVIEW_STATES.join(", ")
            ),
        ),
        AiError::Model(error @ ModelError::MonthlyLimit) => {
            ApiError::with_detail(ErrorCode::RateLimited, error.to_string())
        }
        AiError::Model(ModelError::Unconfigured) => ApiError::with_detail(
            ErrorCode::LlmUnconfigured,
            "No model provider is configured, so nothing was generated. Configure an endpoint \
             and a key — the rest of the product is unaffected.",
        ),
        // A misconfigured endpoint is not the same as no endpoint, and saying
        // "unconfigured" to an operator who just configured one sends them
        // looking in the wrong place.
        AiError::Model(ModelError::Failed(reason)) => {
            ApiError::with_detail(ErrorCode::ProviderUnconfigured, reason)
        }
    }
}

/// Decode a `(created_at, id)` keyset cursor into its two halves.
///
/// Shared by every list in this surface. Returns the raw `Uuid` because the id
/// newtypes have no common trait; the caller wraps it in the right one, which
/// is a line of code and no ambiguity.
pub fn created_at_cursor(
    pagination: &Pagination,
    sort: &str,
    fingerprint: &str,
) -> Result<Option<(DateTime<Utc>, uuid::Uuid)>, ApiError> {
    let Some(cursor) = pagination.cursor(sort, fingerprint)? else {
        return Ok(None);
    };
    let at = cursor
        .keys
        .first()
        .and_then(|value| serde_json::from_value::<DateTime<Utc>>(value.clone()).ok());
    Ok(at.map(|at| (at, cursor.id)))
}

// ─────────────────────────────────────────────────────────────────────────────
// Views
// ─────────────────────────────────────────────────────────────────────────────

/// The `ai_model_status` object — what this instance can actually do.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct ModelStatusView {
    /// UTC reset time when the instance key has no calls left this month.
    pub limit_resets_at: Option<DateTime<Utc>>,
    /// Always `"ai_model_status"`.
    pub object: &'static str,
    /// Whether a generation call would be attempted at all.
    pub configured: bool,
    /// `workspace_provider`, `instance` or `none`.
    pub source: &'static str,
    /// The adapter slug.
    pub provider: Option<String>,
    /// The operator's default model, when one is set.
    pub model_id: Option<String>,
    /// The endpoint, so an operator can see it points where they think.
    pub base_url: Option<String>,
    /// Whether that endpoint is a private address — the case in which prospect
    /// data does not leave the network.
    pub is_local: bool,
    /// Whether spend can be priced from the operator's rate card. `false` means
    /// generations will record `cost_source: "none"`, which is "nobody priced
    /// this" and not "this was free".
    pub can_price_spend: bool,
    /// A plain sentence, shown verbatim.
    pub detail: String,
}

impl ModelStatusView {
    fn new(status: ModelStatus) -> Self {
        Self {
            object: "ai_model_status",
            limit_resets_at: status.limit_resets_at,
            configured: status.configured,
            source: status.source,
            provider: status.provider,
            model_id: status.model_id,
            base_url: status.base_url,
            is_local: status.is_local,
            can_price_spend: status.has_rate_card,
            detail: status.detail,
        }
    }
}

/// The `ai_prompt` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PromptView {
    /// Always `"ai_prompt"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AiPromptId,
    /// The workspace.
    #[schema(value_type = String, format = Uuid)]
    pub workspace_id: WorkspaceId,
    /// Operator-facing name.
    pub name: String,
    /// The custom field this writes into.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub output_custom_field_id: Option<tp_domain::ids::CustomFieldId>,
    /// `static` | `expression` | `exclude_lead`. Mandatory, so a campaign can
    /// never render an empty personalisation slot.
    pub fallback_kind: String,
    /// The literal or expression. Null exactly when the kind is `exclude_lead`.
    pub fallback_value: Option<String>,
    /// Whether a human must read output before a campaign may use it.
    pub require_review: bool,
    /// The version a run uses when the caller names none.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub current_version_id: Option<AiPromptVersionId>,
    /// Whether it has been deleted.
    pub deleted: bool,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl PromptView {
    fn new(row: &AiPromptRow) -> Self {
        Self {
            object: "ai_prompt",
            id: row.id,
            workspace_id: row.workspace_id,
            name: row.name.clone(),
            output_custom_field_id: row.output_custom_field_id,
            fallback_kind: row.fallback_kind.clone(),
            fallback_value: row.fallback_value.clone(),
            require_review: row.require_review,
            current_version_id: row.current_version_id,
            deleted: row.deleted_at.is_some(),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// The `ai_prompt_version` object. Immutable except `retired_at`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct VersionView {
    /// Always `"ai_prompt_version"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AiPromptVersionId,
    /// The prompt this revises.
    #[schema(value_type = String, format = Uuid)]
    pub ai_prompt_id: AiPromptId,
    /// Monotonic per prompt, from 1.
    pub version: i32,
    /// The template, verbatim.
    pub template: String,
    /// The placeholders the template reads, derived from the template itself.
    pub placeholders: Vec<String>,
    /// Which configured provider, when one was pinned.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub provider_id: Option<ProviderId>,
    /// The model id, free text.
    pub model_id: String,
    /// Provider knobs, passed through untouched.
    #[schema(value_type = Object)]
    pub params: serde_json::Value,
    /// The inputs a lead must have, or the row is skipped free of charge.
    pub input_fields: Vec<String>,
    /// Declared preconditions, stored verbatim.
    #[schema(value_type = Object)]
    pub preconditions: serde_json::Value,
    /// Declared post-generation validators.
    #[schema(value_type = Object)]
    pub validators: serde_json::Value,
    /// Ceiling on output tokens.
    pub max_output_tokens: Option<i32>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// When it stopped being offered for new runs. It stays readable and stays
    /// cited by every generation it produced.
    pub retired_at: Option<DateTime<Utc>>,
}

impl VersionView {
    fn new(row: &AiPromptVersionRow) -> Self {
        Self {
            object: "ai_prompt_version",
            id: row.id,
            ai_prompt_id: row.ai_prompt_id,
            version: row.version,
            placeholders: template_placeholders(&row.template),
            template: row.template.clone(),
            provider_id: row.provider_id,
            model_id: row.model_id.clone(),
            params: row.params.clone(),
            input_fields: row.input_fields.clone(),
            preconditions: row.preconditions.clone(),
            validators: row.validators.clone(),
            max_output_tokens: row.max_output_tokens,
            created_at: row.created_at,
            retired_at: row.retired_at,
        }
    }
}

/// The `ai_generation` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GenerationView {
    /// Always `"ai_generation"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: AiGenerationId,
    /// The lead whose cell this is.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// The prompt.
    #[schema(value_type = String, format = Uuid)]
    pub ai_prompt_id: AiPromptId,
    /// The exact version that produced it.
    #[schema(value_type = String, format = Uuid)]
    pub ai_prompt_version_id: AiPromptVersionId,
    /// One of the declared statuses.
    pub status: String,
    /// What the model returned. Present only when `status` is `ok`.
    pub output: Option<String>,
    /// A reviewer's replacement, stored beside the original rather than over it.
    pub edited_output: Option<String>,
    /// Prompt tokens, as reported by the endpoint.
    pub tokens_in: i32,
    /// Completion tokens, as reported.
    pub tokens_out: i32,
    /// What it cost. Zero with `cost_source: "none"` means nobody priced it.
    #[schema(value_type = String)]
    pub cost_amount: Decimal,
    /// The currency, when there is one.
    pub cost_currency: Option<String>,
    /// `provider_reported` | `operator_rate_card` | `none`.
    pub cost_source: String,
    /// What the endpoint answered as. Differs from the requested model when the
    /// provider routed elsewhere.
    pub model_id_returned: Option<String>,
    /// Validators this output failed. Non-empty means `held_validator`.
    pub validator_failures: Vec<String>,
    /// Non-blocking observations.
    pub advisory_flags: Vec<String>,
    /// One of the declared review states.
    pub review_state: String,
    /// When a human ruled on it.
    pub reviewed_at: Option<DateTime<Utc>>,
    /// When the model answered.
    pub generated_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

impl GenerationView {
    fn new(row: &AiGenerationRow) -> Self {
        Self {
            object: "ai_generation",
            id: row.id,
            lead_id: row.lead_id,
            ai_prompt_id: row.ai_prompt_id,
            ai_prompt_version_id: row.ai_prompt_version_id,
            status: row.status.clone(),
            output: row.output.clone(),
            edited_output: row.edited_output.clone(),
            tokens_in: row.tokens_in,
            tokens_out: row.tokens_out,
            cost_amount: row.cost_amount,
            cost_currency: row.cost_currency.clone(),
            cost_source: row.cost_source.clone(),
            model_id_returned: row.model_id_returned.clone(),
            validator_failures: row.validator_failures.clone(),
            advisory_flags: row.advisory_flags.clone(),
            review_state: row.review_state.clone(),
            reviewed_at: row.reviewed_at,
            generated_at: row.generated_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// One row of a dry run. Nothing behind this was written down.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PreviewUnitView {
    /// Always `"ai_preview_unit"`.
    pub object: &'static str,
    /// The lead.
    #[schema(value_type = String, format = Uuid)]
    pub lead_id: LeadId,
    /// The prompt exactly as it was sent, so a bad answer is reproducible
    /// without guessing at what the template rendered to.
    pub rendered_prompt: String,
    /// What happened.
    pub status: String,
    /// The text, when there is any.
    pub output: Option<String>,
    /// Declared inputs this lead did not have. Non-empty means the row was
    /// skipped before any token was spent.
    pub missing_inputs: Vec<String>,
    /// Validators the output failed.
    pub validator_failures: Vec<String>,
    /// Non-blocking observations.
    pub advisory_flags: Vec<String>,
    /// Prompt tokens.
    pub tokens_in: i32,
    /// Completion tokens.
    pub tokens_out: i32,
    /// What this row would cost.
    #[schema(value_type = String)]
    pub cost_amount: Decimal,
    /// The currency, when the rate card gave one.
    pub cost_currency: Option<String>,
    /// Where that number came from.
    pub cost_source: String,
    /// Why it failed, when it did. Never rendered as output.
    pub error: Option<String>,
}

impl PreviewUnitView {
    fn new(outcome: &GenerationOutcome) -> Self {
        Self {
            object: "ai_preview_unit",
            lead_id: outcome.lead_id,
            rendered_prompt: outcome.rendered_prompt.clone(),
            status: outcome.status.to_owned(),
            output: outcome.output.clone(),
            missing_inputs: outcome.missing_inputs.clone(),
            validator_failures: outcome.validator_failures.clone(),
            advisory_flags: outcome.advisory_flags.clone(),
            tokens_in: outcome.tokens_in,
            tokens_out: outcome.tokens_out,
            cost_amount: outcome.cost.amount,
            cost_currency: outcome.cost.currency.clone(),
            cost_source: outcome.cost.source.to_owned(),
            error: outcome.error.clone(),
        }
    }
}

/// The result of a dry run.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PreviewView {
    /// Always `"ai_preview"`.
    pub object: &'static str,
    /// Which version was exercised.
    pub version: i32,
    /// Which brief grounded it. Null means the run was grounded on nothing,
    /// which is stated rather than implied.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub brief_id: Option<BriefId>,
    /// Whether these rows were written down. Always `false` here.
    pub committed: bool,
    /// The rows.
    pub data: Vec<PreviewUnitView>,
}

impl PreviewView {
    fn new(run: &PreviewRun, committed: bool) -> Self {
        Self {
            object: "ai_preview",
            version: run.version.version,
            brief_id: run.brief_id,
            committed,
            data: run.outcomes.iter().map(PreviewUnitView::new).collect(),
        }
    }
}

/// The result of a committed run.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct GenerateView {
    /// Always `"ai_generation_run"`.
    pub object: &'static str,
    /// Which version ran.
    pub version: i32,
    /// Which brief grounded it.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub brief_id: Option<BriefId>,
    /// The rows written.
    pub data: Vec<GenerationView>,
}

/// Per-model spend for one prompt.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UsageLineView {
    /// The model the version asked for.
    pub model_id: String,
    /// Units attempted.
    pub generations: i64,
    /// Units that produced output.
    pub ok_count: i64,
    /// Prompt tokens.
    pub tokens_in: i64,
    /// Completion tokens.
    pub tokens_out: i64,
    /// Money, summed.
    #[schema(value_type = String)]
    pub cost_amount: Decimal,
    /// The currency, when every priced row agreed on one. Null means the rows
    /// span currencies and the total must not be added up.
    pub cost_currency: Option<String>,
    /// How many rows anybody priced. The difference between this and
    /// `generations` is the number whose cost is unknown — shown, not assumed
    /// to be zero.
    pub priced_count: i64,
}

/// What a prompt has cost, and what it still owes a reviewer.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PromptUsageView {
    /// Always `"ai_prompt_usage"`.
    pub object: &'static str,
    /// Per-model lines.
    pub data: Vec<UsageLineView>,
    /// How many `ok` cells still await a human. A campaign preflight blocks on
    /// this number.
    pub unreviewed: i64,
}

// ─────────────────────────────────────────────────────────────────────────────
// Requests
// ─────────────────────────────────────────────────────────────────────────────

/// The version fields shared by prompt creation and version creation.
#[derive(Debug, Clone, serde::Deserialize, utoipa::ToSchema)]
pub struct VersionBody {
    /// The template. `{{first_name}}`, `{{company_name}}`,
    /// `{{custom_fields.<key>}}` — the same addressing segment filters use.
    pub template: String,
    /// The model id. Free text: this product carries no model list to go stale.
    pub model_id: String,
    /// Which configured provider to call. Omit to use the workspace's default.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub provider_id: Option<ProviderId>,
    /// Provider knobs, merged into the request body untouched.
    #[schema(value_type = Option<Object>)]
    pub params: Option<serde_json::Value>,
    /// Inputs a lead must have. A lead missing one is skipped free of charge
    /// rather than sent to the model with a blank in the prompt.
    pub input_fields: Option<Vec<String>>,
    /// Declared preconditions, stored verbatim.
    #[schema(value_type = Option<Object>)]
    pub preconditions: Option<serde_json::Value>,
    /// Post-generation validators, each `{"kind": …, "value": …}`. Recognised
    /// kinds: `max_chars`, `min_chars`, `forbid`, `require_contains`,
    /// `single_line`, `no_unrendered_placeholder`. An unrecognised kind is
    /// stored and reported as an advisory flag on every generation, never
    /// silently ignored.
    #[schema(value_type = Option<Object>)]
    pub validators: Option<serde_json::Value>,
    /// Ceiling on output tokens.
    pub max_output_tokens: Option<i32>,
}

impl VersionBody {
    fn check(&self, errors: &mut ValidationErrors, prefix: &str) {
        let length = self.template.chars().count();
        if !(1..=MAX_TEMPLATE_CHARS).contains(&length) {
            errors.field(
                format!("{prefix}/template"),
                "invalid_length",
                format!("a template is 1–{MAX_TEMPLATE_CHARS} characters"),
            );
        }
        let model = self.model_id.trim().chars().count();
        if !(1..=200).contains(&model) {
            errors.field(
                format!("{prefix}/model_id"),
                "invalid_length",
                "a model id is 1–200 characters",
            );
        }
        if let Some(params) = self.params.as_ref()
            && !params.is_object()
        {
            errors.field(
                format!("{prefix}/params"),
                "invalid_type",
                "params is an object of provider knobs",
            );
        }
        if let Some(value) = self.preconditions.as_ref()
            && !value.is_array()
        {
            errors.field(
                format!("{prefix}/preconditions"),
                "invalid_type",
                "preconditions is an array",
            );
        }
        if let Some(value) = self.validators.as_ref()
            && !value.is_array()
        {
            errors.field(
                format!("{prefix}/validators"),
                "invalid_type",
                "validators is an array of {kind, value} objects",
            );
        }
        if self.max_output_tokens.is_some_and(|value| value <= 0) {
            errors.field(
                format!("{prefix}/max_output_tokens"),
                "out_of_range",
                "max_output_tokens is a positive number of tokens",
            );
        }
        // An input the template never reads is a row skipped for no reason —
        // the operator meant to name a placeholder and named something else.
        let placeholders = template_placeholders(&self.template);
        if let Some(declared) = self.input_fields.as_ref() {
            for field in declared {
                if !placeholders.iter().any(|name| name == field) {
                    errors.field(
                        format!("{prefix}/input_fields"),
                        "unknown_variable",
                        format!(
                            "`{field}` is declared as required but the template never reads it, \
                             so every lead missing it would be skipped for nothing"
                        ),
                    );
                }
            }
        }
    }

    fn into_draft(
        self,
        id: AiPromptVersionId,
        workspace: WorkspaceId,
        prompt: AiPromptId,
        author: Option<tp_domain::ids::UserId>,
    ) -> VersionDraft {
        VersionDraft {
            id,
            workspace_id: workspace,
            ai_prompt_id: prompt,
            template: self.template,
            provider_id: self.provider_id,
            model_id: self.model_id.trim().to_owned(),
            params: self.params.unwrap_or_else(|| serde_json::json!({})),
            input_fields: self.input_fields.unwrap_or_default(),
            preconditions: self.preconditions.unwrap_or_else(|| serde_json::json!([])),
            validators: self.validators.unwrap_or_else(|| serde_json::json!([])),
            max_output_tokens: self.max_output_tokens,
            author_user_id: author,
        }
    }
}

/// `POST /ai/prompts`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreatePromptRequest {
    /// 1–200 characters, unique per workspace among live prompts.
    pub name: String,
    /// The custom field this writes into.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub output_custom_field_id: Option<tp_domain::ids::CustomFieldId>,
    /// `static` | `expression` | `exclude_lead`. Defaults to `exclude_lead`,
    /// the only fallback that cannot put an empty slot in front of a prospect.
    pub fallback_kind: Option<String>,
    /// Required for `static` and `expression`, forbidden for `exclude_lead`.
    pub fallback_value: Option<String>,
    /// Whether a human must read output first. Defaults to `true`.
    pub require_review: Option<bool>,
    /// The first version. A prompt with no version cannot run, so there is no
    /// way to create one.
    pub version: VersionBody,
}

impl Validate for CreatePromptRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        let length = self.name.trim().chars().count();
        if !(1..=200).contains(&length) {
            errors.field(
                "/name",
                "invalid_length",
                "a prompt name is 1–200 characters",
            );
        }
        check_fallback(
            &mut errors,
            self.fallback_kind.as_deref(),
            self.fallback_value.as_deref(),
        );
        self.version.check(&mut errors, "/version");
        errors.into_result()
    }
}

/// `PATCH /ai/prompts/{id}`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PatchPromptRequest {
    /// New name.
    pub name: Option<String>,
    /// New destination column.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub output_custom_field_id: Option<tp_domain::ids::CustomFieldId>,
    /// New fallback kind. Supplying one replaces the value too.
    pub fallback_kind: Option<String>,
    /// New fallback value.
    pub fallback_value: Option<String>,
    /// Whether a human must read output first.
    pub require_review: Option<bool>,
    /// Present so a client that tries to edit the running template through
    /// `PATCH` is told where versions live, instead of getting a `200` and an
    /// unchanged prompt.
    pub template: Option<String>,
    /// Same, for the model.
    pub model_id: Option<String>,
}

impl Validate for PatchPromptRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.template.is_some() || self.model_id.is_some() {
            errors.field(
                "/template",
                "immutable",
                "a version's template and model are immutable: every generation cites the exact \
                 version that produced it, and editing one in place would make ten thousand \
                 already-sent lines unexplainable. POST a new version instead.",
            );
        }
        if let Some(name) = self.name.as_deref() {
            let length = name.trim().chars().count();
            if !(1..=200).contains(&length) {
                errors.field(
                    "/name",
                    "invalid_length",
                    "a prompt name is 1–200 characters",
                );
            }
        }
        if self.fallback_kind.is_some() {
            check_fallback(
                &mut errors,
                self.fallback_kind.as_deref(),
                self.fallback_value.as_deref(),
            );
        } else if self.fallback_value.is_some() {
            errors.field(
                "/fallback_kind",
                "required",
                "changing the fallback value means naming the kind it belongs to",
            );
        }
        errors.into_result()
    }
}

/// What `fallback_kind` becomes when a request names none.
///
/// The one that cannot embarrass anybody: the lead is not mailed at all rather
/// than mailed with an empty slot or a guessed word where the model's output
/// should be.
///
/// Named because it is applied twice — here, to decide what to validate, and in
/// `create_prompt`, to decide what to store. Two literals could drift, and the
/// drift would validate one kind and persist another.
pub const DEFAULT_FALLBACK_KIND: &str = "exclude_lead";

/// The fallback pair moves together, and the schema requires it.
fn check_fallback(errors: &mut ValidationErrors, kind: Option<&str>, value: Option<&str>) {
    let kind = kind.unwrap_or(DEFAULT_FALLBACK_KIND);
    if !FALLBACK_KINDS.contains(&kind) {
        errors.field(
            "/fallback_kind",
            "invalid_enum_value",
            format!("a fallback kind is one of {FALLBACK_KINDS:?}"),
        );
        return;
    }
    // The two shapes that are wrong: `exclude_lead` carrying a value it has no
    // use for, and any other kind missing the value it exists to supply.
    if kind == "exclude_lead" {
        if value.is_some() {
            errors.field(
                "/fallback_value",
                "invalid_value",
                "`exclude_lead` takes no value: it means the lead is not mailed at all when the \
                 cell is empty",
            );
        }
    } else if value.is_none() {
        errors.field(
            "/fallback_value",
            "required",
            "a `static` or `expression` fallback needs the value to fall back to — otherwise a \
             campaign renders an empty personalisation slot",
        );
    }
}

/// `POST /ai/prompts/{id}/versions`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateVersionRequest {
    /// The version.
    #[serde(flatten)]
    pub version: VersionBody,
    /// Make this the version new runs use. Defaults to `true`.
    pub activate: Option<bool>,
}

impl Validate for CreateVersionRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        self.version.check(&mut errors, "");
        errors.into_result()
    }
}

/// `POST /ai/prompts/{id}/preview` and `…/generate`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RunRequest {
    /// The leads to run against.
    #[schema(value_type = Vec<String>, format = Uuid)]
    pub lead_ids: Vec<LeadId>,
    /// Which version. Omit for the active one.
    pub version: Option<i32>,
    /// Which brief grounds it. Omit for the workspace default; there may be
    /// none, and the response says so.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub brief_id: Option<BriefId>,
}

impl Validate for RunRequest {
    fn validate(&self) -> Result<(), DomainError> {
        let mut errors = ValidationErrors::new();
        if self.lead_ids.is_empty() {
            errors.field(
                "/lead_ids",
                "required",
                "name at least one lead to run against",
            );
        }
        if self.version.is_some_and(|value| value < 1) {
            errors.field("/version", "out_of_range", "version numbers start at 1");
        }
        errors.into_result()
    }
}

/// `POST /ai/generations/{id}/review`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ReviewRequest {
    /// `approved`, `bulk_approved`, `edited` or `rejected`.
    pub review_state: String,
    /// The reviewer's replacement text. Required for `edited`; stored beside
    /// the model's original rather than over it, so "what did the model
    /// actually write" survives the fix.
    pub edited_output: Option<String>,
}

impl Validate for ReviewRequest {
    fn validate(&self) -> Result<(), DomainError> {
        // `not_required` and `pending` are machine states, not verdicts. A
        // reviewer moving a row back to `pending` would make the queue depth a
        // number that can go up on its own.
        const VERDICTS: &[&str] = &["approved", "bulk_approved", "edited", "rejected"];

        let mut errors = ValidationErrors::new();
        if !VERDICTS.contains(&self.review_state.as_str()) {
            errors.field(
                "/review_state",
                "invalid_enum_value",
                format!("a review verdict is one of {VERDICTS:?}"),
            );
        }
        if self.review_state == "edited" && self.edited_output.is_none() {
            errors.field(
                "/edited_output",
                "required",
                "`edited` means you rewrote it; supply the replacement text",
            );
        }
        errors.into_result()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// The only sort these listings accept.
const SORT: &str = "created_at";

/// Can this instance generate, and on whose key?
///
/// Answered without decrypting anything, and answered honestly with nothing
/// configured — a fresh install is a working instance, not a degraded one.
#[utoipa::path(
    get,
    path = "/ai/model",
    tag = "ai",
    responses((status = 200, description = "Model configuration", body = ModelStatusView)),
)]
async fn model_status(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<ModelStatusView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let status = AiService::new(state.ctx.clone())
        .model_status(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await
        .map_err(map_ai_error)?;
    Ok(Json(ModelStatusView::new(status)))
}

/// Query parameters for `GET /ai/prompts`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListPromptsQuery {
    /// Include deleted prompts. Off by default.
    pub include_deleted: Option<bool>,
}

/// The prompts in this workspace.
#[utoipa::path(
    get,
    path = "/ai/prompts",
    tag = "ai",
    params(ListPromptsQuery),
    responses((status = 200, description = "A page of prompts")),
)]
async fn list_prompts(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListPromptsQuery>,
) -> Result<Json<ListResponse<PromptView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let include_deleted = query.include_deleted.unwrap_or(false);
    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[(
        "include_deleted",
        if include_deleted { "true" } else { "false" },
    )]);
    let after = created_at_cursor(&pagination, sort, &fingerprint)?
        .map(|(at, id)| (at, AiPromptId::from_uuid(id)));

    let rows = AiService::new(state.ctx.clone())
        .list_prompts(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            include_deleted,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_ai_error)?;

    let views: Vec<PromptView> = rows.iter().map(PromptView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// The prompt and its first version.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PromptCreatedView {
    /// The prompt.
    pub prompt: PromptView,
    /// Version 1, already active.
    pub version: VersionView,
}

/// Create a prompt and its first version.
///
/// `Idem: yes` (design-api.md §1.8: the header applies to every `POST`). A
/// duplicate here is not merely untidy — a second prompt with the same intent
/// and a different id can be attached to an agent and start writing cells that
/// nobody can trace back to the prompt they were reviewing.
#[utoipa::path(
    post,
    path = "/ai/prompts",
    tag = "ai",
    request_body = CreatePromptRequest,
    responses(
        (status = 201, description = "The prompt and version 1", body = PromptCreatedView),
        (status = 409, description = "A live prompt already has that name, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A malformed fallback, template or declared input"),
    ),
)]
async fn create_prompt(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreatePromptRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let prompt_id = AiPromptId::new();
    let kind = body
        .fallback_kind
        .clone()
        .unwrap_or_else(|| DEFAULT_FALLBACK_KIND.to_owned());
    let prompt = PromptDraft {
        id: prompt_id,
        workspace_id: workspace,
        name: body.name.trim().to_owned(),
        output_custom_field_id: body.output_custom_field_id,
        fallback_kind: kind,
        fallback_value: body.fallback_value.clone(),
        require_review: body.require_review.unwrap_or(true),
    };
    let version = body.version.into_draft(
        AiPromptVersionId::new(),
        workspace,
        prompt_id,
        scoped.tenant.scope.actor().user_id(),
    );
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let (prompt_row, version_row) = AiService::new(ctx)
                .create_prompt(&scope, prompt, version)
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(PromptCreatedView {
                prompt: PromptView::new(&prompt_row),
                version: VersionView::new(&version_row),
            })
            .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// One prompt.
#[utoipa::path(
    get,
    path = "/ai/prompts/{id}",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    responses(
        (status = 200, description = "The prompt", body = PromptView),
        (status = 404, description = "No such prompt here"),
    ),
)]
async fn get_prompt(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AiPromptId>,
) -> Result<Json<PromptView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let row = AiService::new(state.ctx.clone())
        .find_prompt(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(Json(PromptView::new(&row)))
}

/// Edit a prompt's name, destination, fallback or review requirement.
///
/// Never the template or the model. Those are version fields; see the
/// `422 immutable` this returns for them.
#[utoipa::path(
    patch,
    path = "/ai/prompts/{id}",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    request_body = PatchPromptRequest,
    responses(
        (status = 200, description = "The prompt", body = PromptView),
        (status = 404, description = "No such live prompt here"),
        (status = 422, description = "A version field was supplied, or a malformed fallback"),
    ),
)]
async fn patch_prompt(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiPromptId>,
    ValidJson(body): ValidJson<PatchPromptRequest>,
) -> Result<Json<PromptView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let row = AiService::new(state.ctx.clone())
        .update_prompt(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            &PromptPatch {
                name: body.name.as_deref().map(str::trim),
                output_custom_field_id: body.output_custom_field_id,
                fallback_kind: body.fallback_kind.as_deref(),
                fallback_value: body.fallback_value.as_deref(),
                require_review: body.require_review,
            },
        )
        .await
        .map_err(map_ai_error)?;
    Ok(Json(PromptView::new(&row)))
}

/// Delete a prompt.
///
/// Soft: the generations it produced keep their cost and their provenance. A
/// hard delete would take the record of what was spent with it.
#[utoipa::path(
    delete,
    path = "/ai/prompts/{id}",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such live prompt here"),
    ),
)]
async fn delete_prompt(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiPromptId>,
) -> Result<StatusCode, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    AiService::new(state.ctx.clone())
        .delete_prompt(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// What this prompt has cost, per model, and what it still owes a reviewer.
#[utoipa::path(
    get,
    path = "/ai/prompts/{id}/usage",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    responses(
        (status = 200, description = "Spend and review backlog", body = PromptUsageView),
        (status = 404, description = "No such prompt here"),
    ),
)]
async fn prompt_usage(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AiPromptId>,
) -> Result<Json<PromptUsageView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let service = AiService::new(state.ctx.clone());
    // Prove the prompt is here before reporting on it: a usage call for an id
    // from another workspace must be a 404, not an empty report.
    service
        .find_prompt(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    let (lines, unreviewed) = service
        .prompt_usage(&scoped.tenant.scope, scoped.tenant.workspace_id, id)
        .await
        .map_err(map_ai_error)?;
    Ok(Json(PromptUsageView {
        object: "ai_prompt_usage",
        data: lines.into_iter().map(usage_line).collect(),
        unreviewed,
    }))
}

fn usage_line(row: tp_db::repo::ai_prompt::GenerationUsageRow) -> UsageLineView {
    UsageLineView {
        model_id: row.model_id,
        generations: row.generations,
        ok_count: row.ok_count,
        tokens_in: row.tokens_in,
        tokens_out: row.tokens_out,
        cost_amount: row.cost_amount,
        cost_currency: row.cost_currency,
        priced_count: row.priced_count,
    }
}

/// The versions of a prompt, newest first.
#[utoipa::path(
    get,
    path = "/ai/prompts/{id}/versions",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    responses((status = 200, description = "A page of versions")),
)]
async fn list_versions(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<AiPromptId>,
    pagination: Pagination,
) -> Result<Json<ListResponse<VersionView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    // `version` is unique per prompt, so it is a total order on its own — the
    // cursor carries one number and no tiebreaker is needed.
    let sort = pagination.sort_key(&["version"], "version")?;
    let fingerprint = filter_fingerprint(&[("prompt", &id.to_string())]);
    let after = pagination.cursor(sort, &fingerprint)?.and_then(|cursor| {
        cursor
            .keys
            .first()
            .and_then(serde_json::Value::as_i64)
            .and_then(|value| i32::try_from(value).ok())
    });

    let rows = AiService::new(state.ctx.clone())
        .list_versions(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_ai_error)?;

    let views: Vec<VersionView> = rows.iter().map(VersionView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.version)], view.id.as_uuid()),
    )?))
}

/// Add a version. Never mutates an existing one.
#[utoipa::path(
    post,
    path = "/ai/prompts/{id}/versions",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    request_body = CreateVersionRequest,
    responses(
        (status = 201, description = "The new version", body = VersionView),
        (status = 404, description = "No such prompt here"),
        (status = 409, description = "The `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "A malformed template or declared input"),
    ),
)]
async fn create_version(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiPromptId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<CreateVersionRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let workspace = scoped.tenant.workspace_id;
    let service = AiService::new(state.ctx.clone());
    service
        .find_prompt(&scoped.tenant.scope, workspace, id)
        .await
        .map_err(map_ai_error)?;
    let draft = body.version.into_draft(
        AiPromptVersionId::new(),
        workspace,
        id,
        scoped.tenant.scope.actor().user_id(),
    );
    let activate = body.activate.unwrap_or(true);
    // `Idem: yes`. Version numbers are monotonic, so a retry does not overwrite
    // — it *appends*, silently bumping the prompt to a v4 identical to v3 and,
    // with `activate` defaulting on, switching production to a version nobody
    // reviewed as a separate change.
    let scope = scoped.tenant.scope;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::CREATED,
        move || async move {
            let row = service
                .add_version(&scope, draft, activate)
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(VersionView::new(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

/// One version, exactly as it was written.
#[utoipa::path(
    get,
    path = "/ai/prompts/{id}/versions/{version}",
    tag = "ai",
    params(
        ("id" = String, Path, description = "The prompt id"),
        ("version" = i32, Path, description = "The version number"),
    ),
    responses(
        (status = 200, description = "The version", body = VersionView),
        (status = 404, description = "No such version"),
    ),
)]
async fn get_version(
    State(state): State<AppState>,
    scoped: Scoped,
    Path((id, version)): Path<(AiPromptId, i32)>,
) -> Result<Json<VersionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    let row = AiService::new(state.ctx.clone())
        .find_version(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            version,
        )
        .await
        .map_err(map_ai_error)?;
    Ok(Json(VersionView::new(&row)))
}

/// Point the prompt at this version — the free rollback.
#[utoipa::path(
    post,
    path = "/ai/prompts/{id}/versions/{version}/activate",
    tag = "ai",
    params(
        ("id" = String, Path, description = "The prompt id"),
        ("version" = i32, Path, description = "The version number"),
    ),
    responses(
        (status = 200, description = "The prompt", body = PromptView),
        (status = 404, description = "No such version"),
    ),
)]
async fn activate_version(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, version)): Path<(AiPromptId, i32)>,
) -> Result<Json<PromptView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let row = AiService::new(state.ctx.clone())
        .activate_version(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            version,
        )
        .await
        .map_err(map_ai_error)?;
    Ok(Json(PromptView::new(&row)))
}

/// Stop offering this version for new runs.
///
/// It stays readable and stays cited by every generation it produced. Retiring
/// is not deleting, and it is reversible with `activate`.
#[utoipa::path(
    post,
    path = "/ai/prompts/{id}/versions/{version}/retire",
    tag = "ai",
    params(
        ("id" = String, Path, description = "The prompt id"),
        ("version" = i32, Path, description = "The version number"),
    ),
    responses(
        (status = 200, description = "The version", body = VersionView),
        (status = 404, description = "No such version"),
    ),
)]
async fn retire_version(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path((id, version)): Path<(AiPromptId, i32)>,
) -> Result<Json<VersionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let row = AiService::new(state.ctx.clone())
        .retire_version(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            id,
            version,
        )
        .await
        .map_err(map_ai_error)?;
    Ok(Json(VersionView::new(&row)))
}

/// Run a prompt against a handful of leads and write nothing.
///
/// The loop this whole surface exists for. `committed: false` on the response
/// is the promise: no cells, no cost rows, no review-queue entries. Tokens are
/// spent — a preview really does call the model, because a preview that did not
/// would be a preview of nothing — but the results are yours to read and throw
/// away.
///
/// `Idem: yes` (design-api.md §4.16.2): the header is accepted and deduplicates,
/// so a retry from a flaky connection does not pay for the sample twice.
#[utoipa::path(
    post,
    path = "/ai/prompts/{id}/preview",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    request_body = RunRequest,
    responses(
        (status = 200, description = "What it would produce", body = PreviewView),
        (status = 404, description = "No such prompt, version, brief or lead"),
        (status = 409, description = "The prompt has no active version, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "Too many leads, or no model provider is configured"),
    ),
)]
async fn preview_prompt(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiPromptId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<RunRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AiInvoke)?;
    let ctx = state.ctx.clone();
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let run = AiService::new(ctx)
                .preview(
                    &scope,
                    workspace,
                    id,
                    body.version,
                    &body.lead_ids,
                    body.brief_id,
                )
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(PreviewView::new(&run, false))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

/// Run a prompt and record every unit.
///
/// Idempotent twice over: the header deduplicates the request, and
/// `(version, lead)` is unique in the table, so a retry after a timeout
/// re-states the same outcomes rather than charging for them again.
#[utoipa::path(
    post,
    path = "/ai/prompts/{id}/generate",
    tag = "ai",
    params(("id" = String, Path, description = "The prompt id")),
    request_body = RunRequest,
    responses(
        (status = 200, description = "The rows written", body = GenerateView),
        (status = 404, description = "No such prompt, version, brief or lead"),
        (status = 409, description = "The prompt has no active version, or the `Idempotency-Key` was reused with a different body"),
        (status = 422, description = "Too many leads, or no model provider is configured"),
    ),
)]
async fn generate_prompt(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiPromptId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<RunRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AiInvoke)?;
    let ctx = state.ctx.clone();
    let workspace = scoped.tenant.workspace_id;
    let scope = scoped.tenant.scope;
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let (run, rows) = AiService::new(ctx)
                .generate(
                    &scope,
                    workspace,
                    id,
                    body.version,
                    &body.lead_ids,
                    body.brief_id,
                )
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(GenerateView {
                object: "ai_generation_run",
                version: run.version.version,
                brief_id: run.brief_id,
                data: rows.iter().map(GenerationView::new).collect(),
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))
        },
    )
    .await
}

/// Query parameters for `GET /ai/generations`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct ListGenerationsQuery {
    /// Only this prompt's cells.
    #[param(value_type = Option<String>, format = Uuid)]
    pub prompt_id: Option<AiPromptId>,
    /// One of the declared statuses.
    pub status: Option<String>,
    /// One of the declared review states — `pending` is the review queue.
    pub review_state: Option<String>,
}

/// The generated cells.
#[utoipa::path(
    get,
    path = "/ai/generations",
    tag = "ai",
    params(ListGenerationsQuery),
    responses(
        (status = 200, description = "A page of generations"),
        (status = 422, description = "An unknown status or review state"),
    ),
)]
async fn list_generations(
    State(state): State<AppState>,
    scoped: Scoped,
    pagination: Pagination,
    Query(query): Query<ListGenerationsQuery>,
) -> Result<Json<ListResponse<GenerationView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentRead)?;
    if let Some(status) = query.status.as_deref()
        && !GENERATION_STATUSES.contains(&status)
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{status}` is not a generation status. Accepted: {}",
                GENERATION_STATUSES.join(", ")
            ),
        ));
    }
    if let Some(state_name) = query.review_state.as_deref()
        && !REVIEW_STATES.contains(&state_name)
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!(
                "`{state_name}` is not a review state. Accepted: {}",
                REVIEW_STATES.join(", ")
            ),
        ));
    }

    let sort = pagination.sort_key(&[SORT], SORT)?;
    let fingerprint = filter_fingerprint(&[
        (
            "prompt_id",
            &query.prompt_id.map(|id| id.to_string()).unwrap_or_default(),
        ),
        ("status", query.status.as_deref().unwrap_or_default()),
        (
            "review_state",
            query.review_state.as_deref().unwrap_or_default(),
        ),
    ]);
    let after = created_at_cursor(&pagination, sort, &fingerprint)?
        .map(|(at, id)| (at, AiGenerationId::from_uuid(id)));

    let rows = AiService::new(state.ctx.clone())
        .list_generations(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.prompt_id,
            query.status.as_deref(),
            query.review_state.as_deref(),
            after,
            pagination.fetch_limit(),
        )
        .await
        .map_err(map_ai_error)?;

    let views: Vec<GenerationView> = rows.iter().map(GenerationView::new).collect();
    Ok(Json(pagination.into_page(
        views,
        sort,
        &fingerprint,
        |view| (vec![serde_json::json!(view.created_at)], view.id.as_uuid()),
    )?))
}

/// Record a human's verdict on one generated cell.
///
/// `Idem: yes`. The verdict itself overwrites, so a replay lands on the same
/// state — but it also re-stamps `reviewed_by` and `reviewed_at`, and a review
/// trail whose timestamps move because a client retried is a trail that cannot
/// be used to answer "when was this approved".
#[utoipa::path(
    post,
    path = "/ai/generations/{id}/review",
    tag = "ai",
    params(("id" = String, Path, description = "The generation id")),
    request_body = ReviewRequest,
    responses(
        (status = 200, description = "The generation", body = GenerationView),
        (status = 404, description = "No such generation here"),
        (status = 409, description = "The `Idempotency-Key` was reused with a different verdict"),
        (status = 422, description = "Not a verdict, or `edited` with no replacement"),
    ),
)]
async fn review_generation(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Path(id): Path<AiGenerationId>,
    MaybeIdempotent { body, plan }: MaybeIdempotent<ReviewRequest>,
) -> Result<axum::response::Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::AgentWrite)?;
    let ctx = state.ctx.clone();
    let scope = scoped.tenant.scope;
    let workspace = scoped.tenant.workspace_id;
    let reviewer = scope.actor().user_id();
    Plan::run_optional(
        plan,
        state.ctx.pool(),
        &scope,
        workspace,
        StatusCode::OK,
        move || async move {
            let row = AiService::new(ctx)
                .review_generation(
                    &scope,
                    workspace,
                    id,
                    &body.review_state,
                    body.edited_output.as_deref(),
                    reviewer,
                )
                .await
                .map_err(map_ai_error)?;
            serde_json::to_value(GenerationView::new(&row))
                .map_err(|error| ApiError::new(ErrorCode::InternalError).with_source(error))
        },
    )
    .await
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn version_body(template: &str) -> VersionBody {
        VersionBody {
            template: template.to_owned(),
            model_id: "local-7b".to_owned(),
            provider_id: None,
            params: None,
            input_fields: None,
            preconditions: None,
            validators: None,
            max_output_tokens: None,
        }
    }

    fn create(name: &str) -> CreatePromptRequest {
        CreatePromptRequest {
            name: name.to_owned(),
            output_custom_field_id: None,
            fallback_kind: None,
            fallback_value: None,
            require_review: None,
            version: version_body("Hi {{first_name}}"),
        }
    }

    #[test]
    fn a_static_fallback_without_a_value_would_render_an_empty_slot() {
        let mut request = create("opener");
        request.fallback_kind = Some("static".to_owned());
        let error = request.validate().expect_err("needs a value");
        assert!(error.to_string().contains("fallback_value"));
        request.fallback_value = Some("Hi there".to_owned());
        assert!(request.validate().is_ok());
    }

    #[test]
    fn exclude_lead_takes_no_value() {
        let mut request = create("opener");
        request.fallback_kind = Some("exclude_lead".to_owned());
        request.fallback_value = Some("Hi there".to_owned());
        assert!(request.validate().is_err());
    }

    #[test]
    fn the_default_fallback_is_the_one_that_cannot_embarrass_anybody() {
        // The name is a claim about *which* default. Asserting only that a
        // request with no fallback validates would leave that claim unchecked —
        // a default of `static` with no value would fail validation, but a
        // default of `expression` would pass this and be the wrong answer.
        assert_eq!(DEFAULT_FALLBACK_KIND, "exclude_lead");
        assert!(FALLBACK_KINDS.contains(&DEFAULT_FALLBACK_KIND));

        // And it is genuinely what an unnamed fallback lands on: `exclude_lead`
        // forbids a value, so a request that carries one is refused *by the
        // default alone*.
        assert!(create("opener").validate().is_ok());
        let mut with_value = create("opener");
        with_value.fallback_value = Some("Hi there".to_owned());
        assert!(
            with_value.validate().is_err(),
            "an unnamed fallback is validated as `{DEFAULT_FALLBACK_KIND}`, which takes no value"
        );
    }

    #[test]
    fn a_declared_input_the_template_never_reads_is_refused() {
        // Otherwise every lead missing that field is skipped for nothing, and
        // the operator sees a run that produced no rows and no explanation.
        let mut request = create("opener");
        request.version.input_fields = Some(vec!["title".to_owned()]);
        let error = request.validate().expect_err("template never reads title");
        assert!(error.to_string().contains("title"));

        request.version.input_fields = Some(vec!["first_name".to_owned()]);
        assert!(request.validate().is_ok());
    }

    #[test]
    fn editing_a_template_through_patch_is_refused_out_loud() {
        // serde would drop the member and answer 200, leaving the caller
        // believing the running prompt changed.
        let request = PatchPromptRequest {
            name: None,
            output_custom_field_id: None,
            fallback_kind: None,
            fallback_value: None,
            require_review: None,
            template: Some("new".to_owned()),
            model_id: None,
        };
        let error = request.validate().expect_err("templates are immutable");
        assert!(error.to_string().contains("version"));
    }

    #[test]
    fn a_run_needs_at_least_one_lead() {
        let request = RunRequest {
            lead_ids: Vec::new(),
            version: None,
            brief_id: None,
        };
        assert!(request.validate().is_err());
    }

    #[test]
    fn only_verdicts_are_accepted_as_review_states() {
        // `pending` is where the machine puts a row; a reviewer moving one back
        // there would make the preflight's blocking count able to rise on its
        // own.
        for state in ["approved", "bulk_approved", "rejected"] {
            let request = ReviewRequest {
                review_state: state.to_owned(),
                edited_output: None,
            };
            assert!(request.validate().is_ok(), "{state} is a verdict");
        }
        for state in ["pending", "not_required", "nonsense"] {
            let request = ReviewRequest {
                review_state: state.to_owned(),
                edited_output: None,
            };
            assert!(request.validate().is_err(), "{state} is not a verdict");
        }
    }

    #[test]
    fn editing_without_the_replacement_text_is_refused() {
        let request = ReviewRequest {
            review_state: "edited".to_owned(),
            edited_output: None,
        };
        assert!(request.validate().is_err());
    }

    // "Preview must be smaller than commit" is asserted at compile time in
    // `tp_app::services::ai`, next to the two constants, so a bad edit fails the
    // build rather than one test run.

    #[test]
    fn an_unconfigured_model_is_a_422_that_names_itself() {
        let problem = map_ai_error(AiError::Model(ModelError::Unconfigured));
        // The name says 422. It was never asserted, so the name was free to go
        // false — the same way `a_5xx_never_carries_a_detail` did.
        assert_eq!(problem.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let json = problem.to_problem_json();
        assert_eq!(json["code"], "llm_unconfigured");
        assert!(
            json["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("Configure")),
            "a 422 keeps its detail, and this one has to say what would fix it"
        );
    }

    #[test]
    fn a_broken_endpoint_is_not_reported_as_an_absent_one() {
        // Telling an operator who just configured a provider that nothing is
        // configured sends them to the wrong screen.
        let problem = map_ai_error(AiError::Model(ModelError::Failed(
            "bad base_url".to_owned(),
        )));
        let json = problem.to_problem_json();
        assert_ne!(json["code"], "llm_unconfigured");
        // `assert_ne!` alone is satisfied by *every* other outcome, including
        // the 500 this mapping exists to avoid. Name the code that is right.
        assert_eq!(json["code"], "provider_unconfigured");
        assert_eq!(problem.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            json["detail"], "bad base_url",
            "the endpoint's own complaint is what tells the operator where to look"
        );
    }
}
