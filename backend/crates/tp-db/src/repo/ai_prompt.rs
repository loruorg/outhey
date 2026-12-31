//! `ai_prompt`, `ai_prompt_version` and `ai_generation` — the AI column writer.
//!
//! # The shape, and why it is three tables
//!
//! A prompt is a *name and a destination*: which custom field it writes, what
//! happens when it produces nothing, whether a human has to read the output
//! first. Everything that decides what the model is actually asked lives in an
//! **immutable version**: template, model id, params, declared inputs,
//! validators. The prompt row carries `current_version_id` and nothing else
//! that could change an answer.
//!
//! That split is the whole point. A personalisation line that went out to ten
//! thousand prospects has to be recoverable exactly as it was written — the
//! template, the model, the temperature — months later, when the operator is
//! asking why one of them was wrong. If the version were editable, the answer
//! would be unrecoverable, and "we think it said something like this" is not an
//! answer. So [`insert_version`] only ever inserts, and the sole update this
//! module performs on `ai_prompt_version` is [`retire_version`] stamping
//! `retired_at`, which changes nothing about what the version *said*.
//!
//! # `ai_generation` is the cell, and it is idempotent
//!
//! `ai_generation_uniq` is `(ai_prompt_version_id, lead_id)`. A resumed run
//! re-inserts the same pairs and gets the same rows back, so a retry after a
//! crash cannot double-charge a cell. [`upsert_generation`] leans on that
//! constraint rather than checking first, because a check-then-insert races
//! against a concurrent worker and the constraint does not.
//!
//! # Cost is recorded, never estimated
//!
//! `cost_source` is `provider_reported`, `operator_rate_card` or `none`, and
//! `cost_amount` is zero unless one of the first two applies. Most endpoints
//! report tokens and not money, so `operator_rate_card` — the operator's own
//! published prices, from `provider.rate_card` — is the usual answer, and
//! `none` with a zero is the honest answer when the operator has not entered a
//! rate card. An invented per-token price would make every spend report a
//! fiction.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::{PgConnection, query, query_as};
use tp_domain::ids::{
    AiGenerationId, AiPromptId, AiPromptVersionId, CustomFieldId, LeadId, ProviderId, UserId,
    WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// Count attempts before dispatch so concurrent workers cannot spend the same
/// last call. Failure after dispatch can still incur a charge.
pub async fn reserve_instance_call<'e>(
    conn: impl sqlx::PgExecutor<'e>,
    now: DateTime<Utc>,
    limit: u64,
) -> Result<bool, DbError> {
    if limit == 0 {
        return Ok(true);
    }
    let result = query(
        "insert into instance_model_usage (month_start, calls)
         values (date_trunc('month', $1::timestamptz at time zone 'UTC')::date, 1)
         on conflict (month_start) do update set calls = instance_model_usage.calls + 1
         where instance_model_usage.calls < $2",
    )
    .bind(now)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn instance_limit_resets_at<'e>(
    conn: impl sqlx::PgExecutor<'e>,
    now: DateTime<Utc>,
    limit: u64,
) -> Result<Option<DateTime<Utc>>, DbError> {
    if limit == 0 {
        return Ok(None);
    }
    Ok(sqlx::query_scalar(
        "select (month_start + interval '1 month') at time zone 'UTC'
         from instance_model_usage
         where month_start = date_trunc('month', $1::timestamptz at time zone 'UTC')::date
           and calls >= $2",
    )
    .bind(now)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_optional(conn)
    .await?)
}

/// The fallback kinds `ai_prompt_fallback_kind_chk` admits.
///
/// `exclude_lead` is the default and the only one that takes no value: it means
/// "if this cell is empty, do not mail this lead", which is the only fallback
/// that cannot render an empty personalisation slot into a prospect's inbox.
pub const FALLBACK_KINDS: &[&str] = &["static", "expression", "exclude_lead"];

/// The statuses `ai_generation_status_chk` admits.
pub const GENERATION_STATUSES: &[&str] = &[
    "queued",
    "running",
    "ok",
    "skipped_no_input",
    "held_validator",
    "failed",
    "cancelled",
];

/// The review states `ai_generation_review_state_chk` admits.
pub const REVIEW_STATES: &[&str] = &[
    "not_required",
    "pending",
    "approved",
    "bulk_approved",
    "edited",
    "rejected",
];

/// The cost sources `ai_generation_cost_source_chk` admits.
pub const COST_SOURCES: &[&str] = &["provider_reported", "operator_rate_card", "none"];

// ─────────────────────────────────────────────────────────────────────────────
// ai_prompt
// ─────────────────────────────────────────────────────────────────────────────

/// A named prompt and its destination column.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AiPromptRow {
    /// Primary key.
    pub id: AiPromptId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Operator-facing name, unique per workspace while not deleted.
    pub name: String,
    /// The custom field this prompt writes into.
    pub output_custom_field_id: Option<CustomFieldId>,
    /// `static` | `expression` | `exclude_lead`.
    pub fallback_kind: String,
    /// The literal or expression, `NULL` exactly when the kind is `exclude_lead`.
    pub fallback_value: Option<String>,
    /// Whether output must be read by a human before a campaign may use it.
    pub require_review: bool,
    /// The version a run uses when the caller names none.
    pub current_version_id: Option<AiPromptVersionId>,
    /// Soft deletion.
    pub deleted_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! prompt_columns {
    () => {
        "id, workspace_id, name, output_custom_field_id, fallback_kind, fallback_value, \
         require_review, current_version_id, deleted_at, created_at, updated_at"
    };
}

/// Everything a new prompt carries.
#[derive(Debug, Clone)]
pub struct NewPrompt<'a> {
    /// Primary key.
    pub id: AiPromptId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Name.
    pub name: &'a str,
    /// Destination column.
    pub output_custom_field_id: Option<CustomFieldId>,
    /// One of [`FALLBACK_KINDS`].
    pub fallback_kind: &'a str,
    /// `None` exactly when the kind is `exclude_lead`.
    pub fallback_value: Option<&'a str>,
    /// Whether a human must read the output.
    pub require_review: bool,
}

/// Create a prompt.
pub async fn insert_prompt(
    conn: &mut PgConnection,
    new: &NewPrompt<'_>,
    now: DateTime<Utc>,
) -> Result<AiPromptRow, DbError> {
    query_as::<_, AiPromptRow>(concat!(
        "insert into ai_prompt (id, workspace_id, name, output_custom_field_id, fallback_kind, \
             fallback_value, require_review, created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $8) returning ",
        prompt_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.name)
    .bind(new.output_custom_field_id.map(|id| id.as_uuid()))
    .bind(new.fallback_kind)
    .bind(new.fallback_value)
    .bind(new.require_review)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One prompt, deleted or not.
pub async fn find_prompt(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptId,
) -> Result<Option<AiPromptRow>, DbError> {
    query_as::<_, AiPromptRow>(concat!(
        "select ",
        prompt_columns!(),
        " from ai_prompt where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of prompts, keyset-ordered by `(created_at desc, id desc)`.
pub async fn list_prompts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    include_deleted: bool,
    after: Option<(DateTime<Utc>, AiPromptId)>,
    limit: i64,
) -> Result<Vec<AiPromptRow>, DbError> {
    let (after_at, after_id) = match after {
        Some((at, id)) => (Some(at), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, AiPromptRow>(concat!(
        "select ",
        prompt_columns!(),
        " from ai_prompt \
          where workspace_id = $1 \
            and ($2 or deleted_at is null) \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(include_deleted)
    .bind(after_at)
    .bind(after_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What a `PATCH` may change on a prompt.
///
/// Deliberately absent: `template`, `model_id`, `params`. Those are version
/// fields, and changing one has to mint a version — an edit that silently
/// rewrote the current version would break every generation that cites it.
#[derive(Debug, Clone, Default)]
pub struct PromptPatch<'a> {
    /// New name.
    pub name: Option<&'a str>,
    /// New destination column.
    pub output_custom_field_id: Option<CustomFieldId>,
    /// New fallback kind. Must be supplied together with a coherent value.
    pub fallback_kind: Option<&'a str>,
    /// New fallback value.
    pub fallback_value: Option<&'a str>,
    /// Whether output must be reviewed.
    pub require_review: Option<bool>,
}

/// Edit a prompt's name, destination, fallback or review requirement.
///
/// `fallback_kind` and `fallback_value` move together: when a kind is supplied,
/// the value is written verbatim (including `NULL`), because
/// `ai_prompt_fallback_value_chk` requires exactly one of the two states and a
/// `coalesce` here could leave a stale value attached to `exclude_lead`.
pub async fn update_prompt(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptId,
    patch: &PromptPatch<'_>,
    now: DateTime<Utc>,
) -> Result<Option<AiPromptRow>, DbError> {
    query_as::<_, AiPromptRow>(concat!(
        "update ai_prompt set name = coalesce($3, name), \
                output_custom_field_id = coalesce($4, output_custom_field_id), \
                fallback_kind = coalesce($5, fallback_kind), \
                fallback_value = case when $5::text is null then fallback_value else $6 end, \
                require_review = coalesce($7, require_review), \
                updated_at = $8 \
          where workspace_id = $1 and id = $2 and deleted_at is null returning ",
        prompt_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(patch.name)
    .bind(patch.output_custom_field_id.map(|id| id.as_uuid()))
    .bind(patch.fallback_kind)
    .bind(patch.fallback_value)
    .bind(patch.require_review)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Point a prompt at one of its versions.
///
/// The `where` clause proves the version belongs to this prompt and this
/// workspace before the pointer moves, so a caller cannot activate another
/// prompt's version by id.
pub async fn set_current_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptId,
    version_id: AiPromptVersionId,
    now: DateTime<Utc>,
) -> Result<Option<AiPromptRow>, DbError> {
    query_as::<_, AiPromptRow>(concat!(
        "update ai_prompt set current_version_id = $3, updated_at = $4 \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and exists (select 1 from ai_prompt_version v \
                         where v.id = $3 and v.ai_prompt_id = $2 and v.workspace_id = $1) \
          returning ",
        prompt_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(version_id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Soft-delete a prompt.
///
/// Soft, because `ai_generation.ai_prompt_id` is `on delete cascade` and a hard
/// delete would take the cost history with it — the record of what was spent
/// outlives the prompt that spent it.
pub async fn soft_delete_prompt(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = query(
        "update ai_prompt set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

// ─────────────────────────────────────────────────────────────────────────────
// ai_prompt_version
// ─────────────────────────────────────────────────────────────────────────────

/// One immutable revision of a prompt.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AiPromptVersionRow {
    /// Primary key.
    pub id: AiPromptVersionId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The prompt this revises.
    pub ai_prompt_id: AiPromptId,
    /// Monotonic per prompt, from 1.
    pub version: i32,
    /// The template, with `{{field}}` placeholders.
    pub template: String,
    /// Which configured provider to call. `None` means "the instance default".
    pub provider_id: Option<ProviderId>,
    /// Free-text model id. No hardcoded model list to go stale.
    pub model_id: String,
    /// Provider-specific knobs, passed through untouched.
    pub params: serde_json::Value,
    /// Declared inputs, checked before a single token is spent.
    pub input_fields: Vec<String>,
    /// Declared preconditions.
    pub preconditions: serde_json::Value,
    /// Declared post-generation validators.
    pub validators: serde_json::Value,
    /// Ceiling on output tokens.
    pub max_output_tokens: Option<i32>,
    /// Who wrote it.
    pub author_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// When it stopped being offered for new runs. Existing generations keep
    /// citing it; retiring is not deleting.
    pub retired_at: Option<DateTime<Utc>>,
}

macro_rules! version_columns {
    () => {
        "id, workspace_id, ai_prompt_id, version, template, provider_id, model_id, params, \
         input_fields, preconditions, validators, max_output_tokens, author_user_id, \
         created_at, retired_at"
    };
}

/// Everything a new version carries. There is no `version` field: the number is
/// derived inside [`insert_version`] so two concurrent writers cannot pick the
/// same one.
#[derive(Debug, Clone)]
pub struct NewPromptVersion<'a> {
    /// Primary key.
    pub id: AiPromptVersionId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The prompt.
    pub ai_prompt_id: AiPromptId,
    /// The template.
    pub template: &'a str,
    /// Which provider.
    pub provider_id: Option<ProviderId>,
    /// Which model.
    pub model_id: &'a str,
    /// Provider knobs.
    pub params: &'a serde_json::Value,
    /// Declared inputs.
    pub input_fields: &'a [String],
    /// Declared preconditions.
    pub preconditions: &'a serde_json::Value,
    /// Declared validators.
    pub validators: &'a serde_json::Value,
    /// Output ceiling.
    pub max_output_tokens: Option<i32>,
    /// Author.
    pub author_user_id: Option<UserId>,
}

/// Insert the next version of a prompt.
///
/// The number comes from `coalesce(max(version), 0) + 1` computed in the same
/// statement as the insert, so `ai_prompt_version_uidx` is the arbiter: two
/// racing writers cannot both claim v4 — one of them gets a conflict and
/// retries against the new maximum. Reading the max in a separate round trip
/// and binding it would be the classic lost-update.
pub async fn insert_version(
    conn: &mut PgConnection,
    new: &NewPromptVersion<'_>,
    now: DateTime<Utc>,
) -> Result<AiPromptVersionRow, DbError> {
    query_as::<_, AiPromptVersionRow>(concat!(
        "insert into ai_prompt_version (id, workspace_id, ai_prompt_id, version, template, \
             provider_id, model_id, params, input_fields, preconditions, validators, \
             max_output_tokens, author_user_id, created_at) \
         select $1, $2, $3, coalesce(max(v.version), 0) + 1, $4, $5, $6, $7, $8, $9, $10, \
                $11, $12, $13 \
           from ai_prompt_version v where v.ai_prompt_id = $3 \
         returning ",
        version_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.ai_prompt_id.as_uuid())
    .bind(new.template)
    .bind(new.provider_id.map(|id| id.as_uuid()))
    .bind(new.model_id)
    .bind(new.params)
    .bind(new.input_fields)
    .bind(new.preconditions)
    .bind(new.validators)
    .bind(new.max_output_tokens)
    .bind(new.author_user_id.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One version by id.
pub async fn find_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptVersionId,
) -> Result<Option<AiPromptVersionRow>, DbError> {
    query_as::<_, AiPromptVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from ai_prompt_version where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One version by its number within a prompt — the way an operator refers to it.
pub async fn find_version_by_number(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    prompt: AiPromptId,
    version: i32,
) -> Result<Option<AiPromptVersionRow>, DbError> {
    query_as::<_, AiPromptVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from ai_prompt_version \
          where workspace_id = $1 and ai_prompt_id = $2 and version = $3"
    ))
    .bind(workspace.as_uuid())
    .bind(prompt.as_uuid())
    .bind(version)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of versions, newest first, keyset-ordered by `version`.
///
/// `version` is unique per prompt, so it is a total order on its own and the
/// cursor needs no tiebreaker beyond the id it already carries.
pub async fn list_versions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    prompt: AiPromptId,
    after_version: Option<i32>,
    limit: i64,
) -> Result<Vec<AiPromptVersionRow>, DbError> {
    query_as::<_, AiPromptVersionRow>(concat!(
        "select ",
        version_columns!(),
        " from ai_prompt_version \
          where workspace_id = $1 and ai_prompt_id = $2 \
            and ($3::integer is null or version < $3) \
          order by version desc limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(prompt.as_uuid())
    .bind(after_version)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Stamp `retired_at`. The only column on a version this module ever updates.
///
/// A retired version is still readable, still cited by every generation it
/// produced, and still activatable if the operator decides the newer one was
/// worse. Retiring says "do not start new runs with this", nothing more.
pub async fn retire_version(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiPromptVersionId,
    now: DateTime<Utc>,
) -> Result<Option<AiPromptVersionRow>, DbError> {
    query_as::<_, AiPromptVersionRow>(concat!(
        "update ai_prompt_version set retired_at = coalesce(retired_at, $3) \
          where workspace_id = $1 and id = $2 returning ",
        version_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// ai_generation
// ─────────────────────────────────────────────────────────────────────────────

/// One prompt version applied to one lead.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AiGenerationRow {
    /// Primary key.
    pub id: AiGenerationId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The lead this wrote a cell for.
    pub lead_id: LeadId,
    /// The prompt.
    pub ai_prompt_id: AiPromptId,
    /// The exact version that produced it.
    pub ai_prompt_version_id: AiPromptVersionId,
    /// The provider batch, when the run went through one.
    pub provider_batch_id: Option<Uuid>,
    /// One of [`GENERATION_STATUSES`].
    pub status: String,
    /// What the model returned. Non-null exactly when `status = 'ok'`.
    pub output: Option<String>,
    /// Prompt tokens, as reported.
    pub tokens_in: i32,
    /// Completion tokens, as reported.
    pub tokens_out: i32,
    /// Money, or zero.
    pub cost_amount: Decimal,
    /// ISO 4217, lowercase.
    pub cost_currency: Option<String>,
    /// One of [`COST_SOURCES`]. `none` means nobody priced it.
    pub cost_source: String,
    /// What the endpoint answered as. Catches silent routing to another model.
    pub model_id_returned: Option<String>,
    /// Validators this output failed.
    pub validator_failures: Vec<String>,
    /// Non-blocking observations.
    pub advisory_flags: Vec<String>,
    /// Near-duplicate cluster, when similarity was computed.
    pub similarity_cluster_id: Option<Uuid>,
    /// Similarity within that cluster.
    pub similarity_score: Option<f32>,
    /// One of [`REVIEW_STATES`].
    pub review_state: String,
    /// Who reviewed it.
    pub reviewed_by_user_id: Option<UserId>,
    /// When.
    pub reviewed_at: Option<DateTime<Utc>>,
    /// The bulk approval that covered it, if any.
    pub bulk_approval_id: Option<Uuid>,
    /// The human's replacement text. Wins over `output` when present.
    pub edited_output: Option<String>,
    /// When the model answered.
    pub generated_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! generation_columns {
    () => {
        "id, workspace_id, lead_id, ai_prompt_id, ai_prompt_version_id, provider_batch_id, \
         status, output, tokens_in, tokens_out, cost_amount, cost_currency, cost_source, \
         model_id_returned, validator_failures, advisory_flags, similarity_cluster_id, \
         similarity_score, review_state, reviewed_by_user_id, reviewed_at, bulk_approval_id, \
         edited_output, generated_at, created_at, updated_at"
    };
}

/// One completed unit of work, ready to be written down.
#[derive(Debug, Clone)]
pub struct NewGeneration<'a> {
    /// Primary key, used only when the row does not already exist.
    pub id: AiGenerationId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The lead.
    pub lead_id: LeadId,
    /// The prompt.
    pub ai_prompt_id: AiPromptId,
    /// The version.
    pub ai_prompt_version_id: AiPromptVersionId,
    /// One of [`GENERATION_STATUSES`].
    pub status: &'a str,
    /// The output. Must be present when `status = 'ok'`.
    pub output: Option<&'a str>,
    /// Prompt tokens.
    pub tokens_in: i32,
    /// Completion tokens.
    pub tokens_out: i32,
    /// Money.
    pub cost_amount: Decimal,
    /// Currency, lowercase ISO 4217.
    pub cost_currency: Option<&'a str>,
    /// One of [`COST_SOURCES`].
    pub cost_source: &'a str,
    /// What the endpoint said it was.
    pub model_id_returned: Option<&'a str>,
    /// Validators that failed.
    pub validator_failures: &'a [String],
    /// Advisory observations.
    pub advisory_flags: &'a [String],
    /// One of [`REVIEW_STATES`].
    pub review_state: &'a str,
    /// When the model answered.
    pub generated_at: Option<DateTime<Utc>>,
}

/// Record a generation, idempotently on `(version, lead)`.
///
/// A resumed run re-offers rows it already wrote. The `do update` re-states the
/// same outcome rather than doing nothing, so a unit that was `queued` when the
/// worker died becomes `ok` on the retry; the `where` guard stops a completed,
/// **already reviewed** cell from being reset by a stray replay — a human's
/// verdict outranks a machine's retry.
pub async fn upsert_generation(
    conn: &mut PgConnection,
    new: &NewGeneration<'_>,
    now: DateTime<Utc>,
) -> Result<AiGenerationRow, DbError> {
    query_as::<_, AiGenerationRow>(concat!(
        "insert into ai_generation (id, workspace_id, lead_id, ai_prompt_id, \
             ai_prompt_version_id, status, output, tokens_in, tokens_out, cost_amount, \
             cost_currency, cost_source, model_id_returned, validator_failures, \
             advisory_flags, review_state, generated_at, created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17, $18, $18) \
         on conflict (ai_prompt_version_id, lead_id) do update set \
             status = excluded.status, \
             output = excluded.output, \
             tokens_in = excluded.tokens_in, \
             tokens_out = excluded.tokens_out, \
             cost_amount = excluded.cost_amount, \
             cost_currency = excluded.cost_currency, \
             cost_source = excluded.cost_source, \
             model_id_returned = excluded.model_id_returned, \
             validator_failures = excluded.validator_failures, \
             advisory_flags = excluded.advisory_flags, \
             review_state = excluded.review_state, \
             generated_at = excluded.generated_at, \
             updated_at = excluded.updated_at \
           where ai_generation.review_state in ('not_required', 'pending') \
         returning ",
        generation_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.lead_id.as_uuid())
    .bind(new.ai_prompt_id.as_uuid())
    .bind(new.ai_prompt_version_id.as_uuid())
    .bind(new.status)
    .bind(new.output)
    .bind(new.tokens_in)
    .bind(new.tokens_out)
    .bind(new.cost_amount)
    .bind(new.cost_currency)
    .bind(new.cost_source)
    .bind(new.model_id_returned)
    .bind(new.validator_failures)
    .bind(new.advisory_flags)
    .bind(new.review_state)
    .bind(new.generated_at)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One generation by id.
pub async fn find_generation(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiGenerationId,
) -> Result<Option<AiGenerationRow>, DbError> {
    query_as::<_, AiGenerationRow>(concat!(
        "select ",
        generation_columns!(),
        " from ai_generation where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of generations, keyset-ordered by `(created_at desc, id desc)`.
///
/// Both filters are `($n is null or …)` rather than a query built from
/// fragments, so the statement text is fixed and a missing `workspace_id`
/// cannot hide in a branch.
pub async fn list_generations(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    prompt: Option<AiPromptId>,
    status: Option<&str>,
    review_state: Option<&str>,
    after: Option<(DateTime<Utc>, AiGenerationId)>,
    limit: i64,
) -> Result<Vec<AiGenerationRow>, DbError> {
    let (after_at, after_id) = match after {
        Some((at, id)) => (Some(at), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, AiGenerationRow>(concat!(
        "select ",
        generation_columns!(),
        " from ai_generation \
          where workspace_id = $1 \
            and ($2::uuid is null or ai_prompt_id = $2) \
            and ($3::text is null or status = $3) \
            and ($4::text is null or review_state = $4) \
            and ($5::timestamptz is null or (created_at, id) < ($5, $6)) \
          order by created_at desc, id desc limit $7"
    ))
    .bind(workspace.as_uuid())
    .bind(prompt.map(|id| id.as_uuid()))
    .bind(status)
    .bind(review_state)
    .bind(after_at)
    .bind(after_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record a human's verdict on one generation.
///
/// `edited` is the state where a reviewer rewrote the line; `edited_output` is
/// stored beside the model's original rather than replacing it, because "what
/// did the model actually write" stays answerable after the fix.
pub async fn review_generation(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AiGenerationId,
    review_state: &str,
    edited_output: Option<&str>,
    reviewer: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<Option<AiGenerationRow>, DbError> {
    query_as::<_, AiGenerationRow>(concat!(
        "update ai_generation set review_state = $3, \
                edited_output = coalesce($4, edited_output), \
                reviewed_by_user_id = $5, \
                reviewed_at = $6, \
                updated_at = $6 \
          where workspace_id = $1 and id = $2 returning ",
        generation_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(review_state)
    .bind(edited_output)
    .bind(reviewer.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// What one prompt has cost, per model, over its whole history.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GenerationUsageRow {
    /// The model the version asked for.
    pub model_id: String,
    /// How many units were attempted.
    pub generations: i64,
    /// How many succeeded.
    pub ok_count: i64,
    /// Prompt tokens.
    pub tokens_in: i64,
    /// Completion tokens.
    pub tokens_out: i64,
    /// Money, summed.
    pub cost_amount: Decimal,
    /// The currency, when every priced row agreed on one. `None` when they did
    /// not, and the caller must not add the numbers up across currencies.
    pub cost_currency: Option<String>,
    /// How many rows were priced from a rate card or a provider report. The
    /// difference between this and `generations` is the number of rows whose
    /// cost nobody knows, and it is shown rather than assumed to be zero.
    pub priced_count: i64,
}

/// Per-model spend for one prompt.
///
/// Grouped by the model the *version* asked for, not the one the endpoint
/// answered as: the operator's question is "what did this prompt cost me",
/// and `model_id_returned` is kept on the row for the separate question of
/// whether the provider quietly routed elsewhere.
pub async fn prompt_usage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    prompt: AiPromptId,
) -> Result<Vec<GenerationUsageRow>, DbError> {
    query_as::<_, GenerationUsageRow>(
        "select v.model_id as model_id, \
                count(*) as generations, \
                count(*) filter (where g.status = 'ok') as ok_count, \
                coalesce(sum(g.tokens_in), 0)::bigint as tokens_in, \
                coalesce(sum(g.tokens_out), 0)::bigint as tokens_out, \
                coalesce(sum(g.cost_amount), 0) as cost_amount, \
                case when count(distinct g.cost_currency) = 1 \
                     then min(g.cost_currency) else null end as cost_currency, \
                count(*) filter (where g.cost_source <> 'none') as priced_count \
           from ai_generation g \
           join ai_prompt_version v on v.id = g.ai_prompt_version_id \
          where g.workspace_id = $1 and g.ai_prompt_id = $2 \
          group by v.model_id \
          order by v.model_id",
    )
    .bind(workspace.as_uuid())
    .bind(prompt.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many `ok` cells this prompt still has waiting on a human.
///
/// The campaign preflight's blocking question, served by
/// `ai_generation_unreviewed_idx` in one index probe.
pub async fn unreviewed_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    prompt: AiPromptId,
) -> Result<i64, DbError> {
    let (count,): (i64,) = query_as(
        "select count(*) from ai_generation \
          where workspace_id = $1 and ai_prompt_id = $2 \
            and review_state = 'pending' and status = 'ok'",
    )
    .bind(workspace.as_uuid())
    .bind(prompt.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

// ─────────────────────────────────────────────────────────────────────────────
// The configured model provider
// ─────────────────────────────────────────────────────────────────────────────

/// A workspace's own LLM endpoint, as configured in the `provider` table.
///
/// The secret is **not** read here. This is the shape the API needs to answer
/// "is anything configured, and what is it", which is a question an operator
/// asks constantly and which must never require decrypting a key.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LlmProviderRow {
    /// Primary key.
    pub id: ProviderId,
    /// Adapter identifier: `anthropic`, `openai_compatible`, `ollama`, …
    pub slug: String,
    /// Operator-facing name.
    pub display_name: String,
    /// Whether it is switched on.
    pub enabled: bool,
    /// The endpoint. Required for every adapter that is not a hosted default.
    pub base_url: Option<String>,
    /// Adapter options, including the operator's default model.
    pub options: serde_json::Value,
    /// Whether a key is stored. Not the key.
    pub has_secret: bool,
    /// The operator's own prices, keyed by model. Never a resold credit.
    pub rate_card: serde_json::Value,
    /// The currency the rate card is written in.
    pub rate_card_currency: Option<String>,
    /// `unknown` | `ok` | `degraded` | `failing` | `quarantined`.
    pub health_state: String,
    /// When a quarantine lifts.
    pub quarantined_until: Option<DateTime<Utc>>,
}

macro_rules! llm_provider_columns {
    () => {
        "id, slug, display_name, enabled, base_url, options, \
         (secret_ciphertext is not null) as has_secret, rate_card, rate_card_currency, \
         health_state, quarantined_until"
    };
}

/// Every LLM provider the workspace has configured, best first.
pub async fn list_llm_providers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<LlmProviderRow>, DbError> {
    query_as::<_, LlmProviderRow>(concat!(
        "select ",
        llm_provider_columns!(),
        " from provider \
          where workspace_id = $1 and kind = 'llm' and deleted_at is null \
          order by priority asc, id asc"
    ))
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The provider a run should use: enabled, not quarantined, lowest priority
/// number — or the one the prompt version pinned, when it pinned one.
///
/// Returning `None` is a first-class outcome, not a failure. It is the state of
/// a fresh install, and every generation path answers it with an explicit
/// refusal rather than inventing text.
pub async fn resolve_llm_provider(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pinned: Option<ProviderId>,
    now: DateTime<Utc>,
) -> Result<Option<LlmProviderRow>, DbError> {
    query_as::<_, LlmProviderRow>(concat!(
        "select ",
        llm_provider_columns!(),
        " from provider \
          where workspace_id = $1 and kind = 'llm' and deleted_at is null and enabled \
            and (quarantined_until is null or quarantined_until <= $3) \
            and ($2::uuid is null or id = $2) \
          order by priority asc, id asc limit 1"
    ))
    .bind(workspace.as_uuid())
    .bind(pinned.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The logical column name the provider secret's AAD binds to.
///
/// `Aad::for_row(workspace_id, "provider", PROVIDER_SECRET_COLUMN, provider_id)`
/// is the binding, and it is a **convention that cannot be changed after a key
/// is written**: a stored ciphertext cannot be re-bound. It is a constant here
/// so the code that eventually writes `provider.secret_ciphertext` uses the
/// same string this code reads with, rather than a coincidentally-similar one
/// that produces an `OpenFailed` nobody can explain.
pub const PROVIDER_SECRET_COLUMN: &str = "secret";

/// The four encryption columns of one provider row.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ProviderSecretRow {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_id: String,
    alg: Option<String>,
}

/// Open a workspace provider's API key.
///
/// `Ok(None)` when the row stores no key — a local model server usually needs
/// none, and an empty `Authorization` header is worse than an absent one. A
/// stored key with **no keyring** is a configuration fault and is reported as
/// one rather than silently treated as absent: an instance that quietly stopped
/// authenticating would look like the vendor rejecting the operator's key.
pub async fn open_llm_provider_secret(
    conn: &mut PgConnection,
    keyring: Option<&crate::crypto::master::Keyring>,
    workspace: WorkspaceId,
    provider: ProviderId,
) -> Result<Option<String>, DbError> {
    let Some(row) = query_as::<_, ProviderSecretRow>(
        "select secret_ciphertext as ciphertext, secret_nonce as nonce, \
                secret_key_id as key_id, secret_alg as alg \
           from provider \
          where workspace_id = $1 and id = $2 and kind = 'llm' \
            and secret_ciphertext is not null",
    )
    .bind(workspace.as_uuid())
    .bind(provider.as_uuid())
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let keyring = keyring.ok_or_else(|| {
        DbError::Crypto(
            "this provider has a stored key but the instance has no encryption keyring".to_owned(),
        )
    })?;
    let aad = crate::crypto::envelope::Aad::for_row(
        workspace.as_uuid(),
        "provider",
        PROVIDER_SECRET_COLUMN,
        provider.as_uuid(),
    );
    let envelope = crate::crypto::envelope::Envelope::from_columns(
        row.ciphertext,
        &row.nonce,
        &row.key_id,
        row.alg.as_deref(),
    )
    .map_err(|error| DbError::Crypto(error.to_string()))?;
    let plaintext = envelope
        .open(keyring, crate::crypto::dek::PROVIDER_SECRET, &aad)
        .map_err(|error| DbError::Crypto(error.to_string()))?;
    let text = String::from_utf8(plaintext.to_vec())
        .map_err(|_| DbError::Crypto("a provider key is not valid UTF-8".to_owned()))?;
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_declared_enums_match_the_check_constraints() {
        // These lists are duplicated from `0098_ai_columns_provenance.sql`. If
        // the migration gains a value and this does not, a legal state becomes
        // unreachable through the API; if this gains one the migration does
        // not, every write of it fails at runtime instead of at validation.
        assert_eq!(FALLBACK_KINDS.len(), 3);
        assert!(FALLBACK_KINDS.contains(&"exclude_lead"));
        assert_eq!(GENERATION_STATUSES.len(), 7);
        assert!(GENERATION_STATUSES.contains(&"skipped_no_input"));
        assert_eq!(REVIEW_STATES.len(), 6);
        assert!(REVIEW_STATES.contains(&"bulk_approved"));
        assert_eq!(
            COST_SOURCES,
            &["provider_reported", "operator_rate_card", "none"]
        );
    }

    #[test]
    fn none_is_a_cost_source_and_not_a_zero_price() {
        // The distinction the whole spend report rests on: `none` means nobody
        // priced this call, which is different from "it was free".
        assert!(COST_SOURCES.contains(&"none"));
    }
}
