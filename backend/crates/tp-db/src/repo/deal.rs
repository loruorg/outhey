//! Queries and row structs for the `deal` aggregate — the outbound pipeline.
//!
//! # Honest scope
//!
//! This is a pipeline for outbound conversations, not a CRM. There are no
//! contacts-and-companies hierarchies, no products, no quotes and no
//! forecasting model. What it does have, and what a general-purpose CRM cannot
//! give you without an integration project, is **attribution**: which campaign,
//! which step, which variant and which exact reply started this deal. That is
//! the number that justifies the spend, and it is a column here rather than a
//! report somebody has to build.
//!
//! # What automation may and may not do
//!
//! `pipeline_stage.entry_stage` marks the one stage automation may create a
//! deal in. **Nothing automatic moves a deal past the entry stage on the
//! strength of message text** — a classifier that decides a meeting happened is
//! a classifier asserting a fact about the world, which §2.9.7 of
//! design-ux-flows forbids. Movement past entry is a human action, or an
//! explicit API call from a system that actually knows.
//!
//! `deal_auto_uidx` makes auto-creation once per (lead, campaign): a second
//! positive reply on the same conversation must not open a second deal.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    CampaignId, DealId, DealStageHistoryId, LeadId, MessageId, PipelineId, PipelineStageId,
    SequenceVariantId, ThreadId, UserId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// An ordered set of stages.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PipelineRow {
    /// Primary key.
    pub id: PipelineId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Name.
    pub name: String,
    /// The one a new deal lands in when no pipeline is named.
    pub is_default: bool,
    /// Whether a positive reply opens a deal without asking.
    pub auto_create_deals: bool,
    /// The value a deal starts with, in minor units.
    pub default_value_amount: i64,
    /// ISO 4217, lowercase.
    pub default_currency: String,
    /// When it was archived.
    pub archived_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// One column of a pipeline.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PipelineStageRow {
    /// Primary key.
    pub id: PipelineStageId,
    /// Its pipeline.
    pub pipeline_id: PipelineId,
    /// Name.
    pub name: String,
    /// Left to right.
    pub position: i32,
    /// The operator's own estimate. Never used to forecast anything on its own.
    pub probability_pct: i16,
    /// Terminal, won.
    pub is_won: bool,
    /// Terminal, lost.
    pub is_lost: bool,
    /// The only stage automation may create a deal in.
    pub entry_stage: bool,
}

/// Create a pipeline.
pub async fn insert_pipeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineId,
    name: &str,
    is_default: bool,
    auto_create_deals: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into pipeline (id, workspace_id, name, is_default, auto_create_deals) \
         values ($1, $2, $3, $4, $5)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(is_default)
    .bind(auto_create_deals)
    .execute(conn)
    .await?;
    Ok(())
}

/// Add a stage.
#[allow(
    clippy::too_many_arguments,
    reason = "a stage is its name, its position, its probability and three \
              independent flags; a struct here would only rename the arguments"
)]
pub async fn insert_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
    id: PipelineStageId,
    name: &str,
    position: i32,
    probability_pct: i16,
    is_won: bool,
    is_lost: bool,
    entry_stage: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into pipeline_stage \
             (id, workspace_id, pipeline_id, name, position, probability_pct, is_won, is_lost, \
              entry_stage) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(pipeline.as_uuid())
    .bind(name)
    .bind(position)
    .bind(probability_pct.clamp(0, 100))
    .bind(is_won)
    .bind(is_lost)
    .bind(entry_stage)
    .execute(conn)
    .await?;
    Ok(())
}

/// Every pipeline in the workspace.
pub async fn list_pipelines(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<PipelineRow>, DbError> {
    sqlx::query_as::<_, PipelineRow>(
        "select id, workspace_id, name, is_default, auto_create_deals, default_value_amount, \
                default_currency, archived_at, created_at \
           from pipeline where workspace_id = $1 and archived_at is null order by created_at",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One pipeline by id.
pub async fn find_pipeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineId,
) -> Result<Option<PipelineRow>, DbError> {
    sqlx::query_as::<_, PipelineRow>(
        "select id, workspace_id, name, is_default, auto_create_deals, default_value_amount, \
                default_currency, archived_at, created_at \
           from pipeline where workspace_id = $1 and id = $2 and archived_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Edit a pipeline's own fields. Absent means unchanged.
///
/// `is_default` is deliberately not editable here: `pipeline_default_uidx`
/// allows exactly one, so switching it is a two-row operation the service does
/// inside a transaction rather than a coalesce.
pub async fn update_pipeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineId,
    name: Option<&str>,
    auto_create_deals: Option<bool>,
    default_value_amount: Option<i64>,
    default_currency: Option<&str>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update pipeline set \
             name                 = coalesce($3, name), \
             auto_create_deals    = coalesce($4, auto_create_deals), \
             default_value_amount = coalesce($5, default_value_amount), \
             default_currency     = coalesce($6, default_currency) \
          where workspace_id = $1 and id = $2 and archived_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(auto_create_deals)
    .bind(default_value_amount.map(|value| value.max(0)))
    .bind(default_currency)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Archive a pipeline.
///
/// Archived rather than deleted, because `deal.pipeline_id` is a foreign key
/// and a hard delete would cascade away the attribution history that is the
/// entire reason these rows exist. The caller moves or refuses the deals first.
pub async fn archive_pipeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update pipeline set archived_at = $3, is_default = false \
          where workspace_id = $1 and id = $2 and archived_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// How many deals still point at a pipeline.
pub async fn count_pipeline_deals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
) -> Result<i64, DbError> {
    let (count,): (i64,) =
        sqlx::query_as("select count(*) from deal where workspace_id = $1 and pipeline_id = $2")
            .bind(workspace.as_uuid())
            .bind(pipeline.as_uuid())
            .fetch_one(conn)
            .await?;
    Ok(count)
}

/// Repoint every deal of one pipeline at another pipeline's stage.
///
/// Used by `DELETE /crm/pipelines/{id}?move_deals_to=`. Status is reset to the
/// destination stage's terminality for the same reason [`move_stage`] does it:
/// a deal in a non-terminal column with `status = 'won'` is unrepresentable.
pub async fn repoint_pipeline_deals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    from: PipelineId,
    stage: &PipelineStageRow,
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update deal set \
             pipeline_id = $3, \
             stage_id    = $4, \
             status      = case when $5 then 'won' when $6 then 'lost' else 'open' end, \
             closed_at   = case when $5 or $6 then $7 else null end \
          where workspace_id = $1 and pipeline_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(from.as_uuid())
    .bind(stage.pipeline_id.as_uuid())
    .bind(stage.id.as_uuid())
    .bind(stage.is_won)
    .bind(stage.is_lost)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Rename or reposition one stage. Absent means unchanged.
///
/// `is_won`, `is_lost` and `entry_stage` are not editable: flipping the entry
/// flag or a terminal flag under deals that already sit in the column silently
/// rewrites what those deals mean. Adding a column and moving the deals is the
/// honest way to change a board's shape.
pub async fn update_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineStageId,
    name: Option<&str>,
    position: Option<i32>,
    probability_pct: Option<i16>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update pipeline_stage set \
             name            = coalesce($3, name), \
             position        = coalesce($4, position), \
             probability_pct = coalesce($5, probability_pct) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(position)
    .bind(probability_pct)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Park every stage of a pipeline at a position no reorder will collide with.
///
/// `pipeline_stage_position_uidx` is not deferrable, so a reorder that writes
/// the new positions directly trips the index halfway through. Two passes —
/// park, then place — is what makes a drag-and-drop reorder land.
pub async fn park_stage_positions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
) -> Result<(), DbError> {
    sqlx::query(
        "update pipeline_stage set position = position + $3 \
          where workspace_id = $1 and pipeline_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(pipeline.as_uuid())
    .bind(PARK_OFFSET)
    .execute(conn)
    .await?;
    Ok(())
}

/// The gap the two-pass reorder parks positions in.
///
/// Larger than any board a person will build, small enough that
/// `position + PARK_OFFSET` cannot overflow `int`.
const PARK_OFFSET: i32 = 10_000;

/// Hand many deals to one owner, or to nobody.
pub async fn set_owner_bulk(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[DealId],
    owner: Option<UserId>,
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(DealId::as_uuid).collect();
    let result =
        sqlx::query("update deal set owner_user_id = $3 where workspace_id = $1 and id = any($2)")
            .bind(workspace.as_uuid())
            .bind(&uuids)
            .bind(owner.map(|user| user.as_uuid()))
            .execute(conn)
            .await?;
    Ok(result.rows_affected())
}

/// Delete many deals.
pub async fn delete_deals_bulk(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[DealId],
) -> Result<u64, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(DealId::as_uuid).collect();
    let result = sqlx::query("delete from deal where workspace_id = $1 and id = any($2)")
        .bind(workspace.as_uuid())
        .bind(&uuids)
        .execute(conn)
        .await?;
    Ok(result.rows_affected())
}

/// The workspace's default pipeline, if it has one.
pub async fn default_pipeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<PipelineRow>, DbError> {
    sqlx::query_as::<_, PipelineRow>(
        "select id, workspace_id, name, is_default, auto_create_deals, default_value_amount, \
                default_currency, archived_at, created_at \
           from pipeline where workspace_id = $1 and is_default and archived_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A pipeline's stages, left to right.
pub async fn list_stages(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
) -> Result<Vec<PipelineStageRow>, DbError> {
    sqlx::query_as::<_, PipelineStageRow>(
        "select id, pipeline_id, name, position, probability_pct, is_won, is_lost, entry_stage \
           from pipeline_stage where workspace_id = $1 and pipeline_id = $2 order by position",
    )
    .bind(workspace.as_uuid())
    .bind(pipeline.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The stage automation is allowed to create a deal in.
pub async fn entry_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
) -> Result<Option<PipelineStageRow>, DbError> {
    sqlx::query_as::<_, PipelineStageRow>(
        "select id, pipeline_id, name, position, probability_pct, is_won, is_lost, entry_stage \
           from pipeline_stage \
          where workspace_id = $1 and pipeline_id = $2 and entry_stage",
    )
    .bind(workspace.as_uuid())
    .bind(pipeline.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// One stage by id, so a move can be checked before it happens.
pub async fn find_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: PipelineStageId,
) -> Result<Option<PipelineStageRow>, DbError> {
    sqlx::query_as::<_, PipelineStageRow>(
        "select id, pipeline_id, name, position, probability_pct, is_won, is_lost, entry_stage \
           from pipeline_stage where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The interest polarity of a lead label, which is what decides whether a
/// classification is worth opening a deal for.
///
/// Reads `lead_label`, which the leads package owns. It is one column and a
/// read; duplicating the polarity onto `thread` to avoid the join would create
/// a second copy that can disagree with the first.
pub async fn label_polarity(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    label: tp_domain::ids::LeadLabelId,
) -> Result<Option<String>, DbError> {
    let found: Option<(String,)> =
        sqlx::query_as("select polarity::text from lead_label where workspace_id = $1 and id = $2")
            .bind(workspace.as_uuid())
            .bind(label.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(found.map(|(polarity,)| polarity))
}

// ── Deals ───────────────────────────────────────────────────────────────────

/// A pipeline record.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DealRow {
    /// Primary key.
    pub id: DealId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Its pipeline.
    pub pipeline_id: PipelineId,
    /// Its column.
    pub stage_id: PipelineStageId,
    /// The person.
    pub lead_id: Option<LeadId>,
    /// What it is called.
    pub title: String,
    /// Minor units.
    pub value_amount: i64,
    /// ISO 4217, lowercase.
    pub value_currency: String,
    /// `open`, `won`, `lost`.
    pub status: String,
    /// Who owns it.
    pub owner_user_id: Option<UserId>,
    /// When it is expected to close.
    pub expected_close_on: Option<chrono::NaiveDate>,
    /// When it closed.
    pub closed_at: Option<DateTime<Utc>>,
    /// Why it was lost.
    pub lost_reason: Option<String>,
    /// The campaign that produced the reply.
    pub source_campaign_id: Option<CampaignId>,
    /// Which step.
    pub source_step_index: Option<i32>,
    /// Which variant.
    pub source_variant_id: Option<SequenceVariantId>,
    /// The conversation.
    pub source_thread_id: Option<ThreadId>,
    /// The exact reply that started it.
    pub first_reply_message_id: Option<MessageId>,
    /// `automatic`, `human`, `automation`, `api`.
    pub created_by: String,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The columns every deal read selects.
macro_rules! deal_columns {
    () => {
        "id, workspace_id, pipeline_id, stage_id, lead_id, title, value_amount, value_currency, \
         status, owner_user_id, expected_close_on, closed_at, lost_reason, source_campaign_id, \
         source_step_index, source_variant_id, source_thread_id, first_reply_message_id, \
         created_by, created_at, updated_at"
    };
}

/// A deal to create, with its attribution.
#[derive(Debug, Clone)]
pub struct NewDeal {
    /// Minted before the insert.
    pub id: DealId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Pipeline.
    pub pipeline_id: PipelineId,
    /// Stage. For automation this must be the entry stage.
    pub stage_id: PipelineStageId,
    /// The person.
    pub lead_id: Option<LeadId>,
    /// Title.
    pub title: String,
    /// Value in minor units.
    pub value_amount: i64,
    /// Currency.
    pub value_currency: String,
    /// Owner.
    pub owner_user_id: Option<UserId>,
    /// Campaign attribution.
    pub source_campaign_id: Option<CampaignId>,
    /// Step attribution.
    pub source_step_index: Option<i32>,
    /// Variant attribution.
    pub source_variant_id: Option<SequenceVariantId>,
    /// Conversation attribution.
    pub source_thread_id: Option<ThreadId>,
    /// The reply that started it, and when it arrived.
    pub first_reply: Option<(MessageId, DateTime<Utc>)>,
    /// Who or what created it.
    pub created_by: String,
}

/// Create a deal.
///
/// An automatic second deal for the same (lead, campaign) surfaces as
/// [`DbError::Conflict`] on `deal_auto_uidx`. The caller treats that as
/// success-by-idempotency, not as an error: the deal already exists, which is
/// exactly the outcome that was wanted.
pub async fn insert_deal(conn: &mut PgConnection, deal: &NewDeal) -> Result<(), DbError> {
    sqlx::query(
        "insert into deal \
             (id, workspace_id, pipeline_id, stage_id, lead_id, title, value_amount, \
              value_currency, owner_user_id, source_campaign_id, source_step_index, \
              source_variant_id, source_thread_id, first_reply_message_id, \
              first_reply_occurred_at, created_by) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(deal.id.as_uuid())
    .bind(deal.workspace_id.as_uuid())
    .bind(deal.pipeline_id.as_uuid())
    .bind(deal.stage_id.as_uuid())
    .bind(deal.lead_id.map(|id| id.as_uuid()))
    .bind(&deal.title)
    .bind(deal.value_amount.max(0))
    .bind(&deal.value_currency)
    .bind(deal.owner_user_id.map(|id| id.as_uuid()))
    .bind(deal.source_campaign_id.map(|id| id.as_uuid()))
    .bind(deal.source_step_index)
    .bind(deal.source_variant_id.map(|id| id.as_uuid()))
    .bind(deal.source_thread_id.map(|id| id.as_uuid()))
    .bind(deal.first_reply.map(|(id, _)| id.as_uuid()))
    .bind(deal.first_reply.map(|(_, at)| at))
    .bind(&deal.created_by)
    .execute(&mut *conn)
    .await?;
    super::analytics::mark_today_dirty(conn, deal.workspace_id, "deal").await
}

/// One deal.
pub async fn find_deal(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DealId,
) -> Result<Option<DealRow>, DbError> {
    sqlx::query_as::<_, DealRow>(concat!(
        "select ",
        deal_columns!(),
        " from deal where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The deal already opened for this lead and campaign, if any.
///
/// The auto-create path reads this first so that the common case is a lookup
/// rather than a caught unique violation.
pub async fn find_automatic(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead: LeadId,
    campaign: Option<CampaignId>,
) -> Result<Option<DealRow>, DbError> {
    sqlx::query_as::<_, DealRow>(concat!(
        "select ",
        deal_columns!(),
        " from deal \
          where workspace_id = $1 and lead_id = $2 \
            and source_campaign_id is not distinct from $3 \
            and created_by = 'automatic'"
    ))
    .bind(workspace.as_uuid())
    .bind(lead.as_uuid())
    .bind(campaign.map(|id| id.as_uuid()))
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// What the board and the deal list can filter on.
#[derive(Debug, Clone, Default)]
pub struct DealFilter {
    /// One pipeline.
    pub pipeline_id: Option<PipelineId>,
    /// One stage.
    pub stage_id: Option<PipelineStageId>,
    /// One owner.
    pub owner_user_id: Option<UserId>,
    /// One lead.
    pub lead_id: Option<LeadId>,
    /// One campaign — the attribution question.
    pub campaign_id: Option<CampaignId>,
    /// `open`, `won` or `lost`.
    pub status: Option<String>,
    /// Minimum value, minor units.
    pub value_min: Option<i64>,
    /// Maximum value, minor units.
    pub value_max: Option<i64>,
    /// Created at or after.
    pub created_after: Option<DateTime<Utc>>,
    /// Created at or before.
    pub created_before: Option<DateTime<Utc>>,
    /// Title match.
    pub query: Option<String>,
}

/// One page of deals, newest first.
pub async fn list_deals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    filter: &DealFilter,
    after: Option<DealId>,
    limit: i64,
) -> Result<Vec<DealRow>, DbError> {
    sqlx::query_as::<_, DealRow>(concat!(
        "select ",
        deal_columns!(),
        " from deal \
          where workspace_id = $1 \
            and ($2::uuid is null or pipeline_id = $2) \
            and ($3::uuid is null or stage_id = $3) \
            and ($4::uuid is null or owner_user_id = $4) \
            and ($5::uuid is null or lead_id = $5) \
            and ($6::uuid is null or source_campaign_id = $6) \
            and ($7::text is null or status = $7) \
            and ($8::bigint is null or value_amount >= $8) \
            and ($9::bigint is null or value_amount <= $9) \
            and ($10::timestamptz is null or created_at >= $10) \
            and ($11::timestamptz is null or created_at <= $11) \
            and ($12::text is null or title ilike '%' || $12 || '%') \
            and ($13::uuid is null or id < $13) \
          order by id desc limit $14"
    ))
    .bind(workspace.as_uuid())
    .bind(filter.pipeline_id.map(|id| id.as_uuid()))
    .bind(filter.stage_id.map(|id| id.as_uuid()))
    .bind(filter.owner_user_id.map(|id| id.as_uuid()))
    .bind(filter.lead_id.map(|id| id.as_uuid()))
    .bind(filter.campaign_id.map(|id| id.as_uuid()))
    .bind(filter.status.as_deref())
    .bind(filter.value_min)
    .bind(filter.value_max)
    .bind(filter.created_after)
    .bind(filter.created_before)
    .bind(filter.query.as_deref())
    .bind(after.map(|id| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Move a deal to a stage, closing it when the stage is terminal.
///
/// The status follows the stage rather than being set separately, so a deal
/// sitting in `Won` with `status = 'open'` is unrepresentable.
pub async fn move_stage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DealId,
    stage: &PipelineStageRow,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update deal set \
             stage_id  = $3, \
             status    = case when $4 then 'won' when $5 then 'lost' else 'open' end, \
             closed_at = case when $4 or $5 then $6 else null end \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(stage.id.as_uuid())
    .bind(stage.is_won)
    .bind(stage.is_lost)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// What a `PATCH` on a deal is asking to change.
///
/// Ownership is its own three-state enum rather than an `Option<Option<UserId>>`:
/// "leave it alone", "hand it to this person" and "nobody owns this" are three
/// different requests, and a nested option is the shape where the second and
/// third get confused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OwnerChange {
    /// Not part of this request.
    #[default]
    Unchanged,
    /// Hand it to this person.
    To(UserId),
    /// Explicitly unassign.
    Cleared,
}

impl OwnerChange {
    /// `(is the field being written, the value to write)`.
    const fn binds(self) -> (bool, Option<UserId>) {
        match self {
            Self::Unchanged => (false, None),
            Self::To(user) => (true, Some(user)),
            Self::Cleared => (true, None),
        }
    }
}

/// Change the fields a human edits on the board.
///
/// Every argument is "leave unchanged" when absent, which is the same rule the
/// bulk editor states in the UI: blank means unchanged.
pub async fn update_deal(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DealId,
    title: Option<&str>,
    value_amount: Option<i64>,
    owner: OwnerChange,
    expected_close_on: Option<chrono::NaiveDate>,
    lost_reason: Option<&str>,
) -> Result<bool, DbError> {
    let (writes_owner, owner_value) = owner.binds();
    let result = sqlx::query(
        "update deal set \
             title             = coalesce($3, title), \
             value_amount      = coalesce($4, value_amount), \
             owner_user_id     = case when $5 then $6 else owner_user_id end, \
             expected_close_on = coalesce($7, expected_close_on), \
             lost_reason       = coalesce($8, lost_reason) \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(title)
    .bind(value_amount.map(|value| value.max(0)))
    .bind(writes_owner)
    .bind(owner_value.map(|user| user.as_uuid()))
    .bind(expected_close_on)
    .bind(lost_reason)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Delete a deal.
pub async fn delete_deal(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DealId,
) -> Result<bool, DbError> {
    let result = sqlx::query("delete from deal where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .execute(conn)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// One deal a bulk move actually changed, and the column it came from.
///
/// The `from_stage_id` is what makes the history row a bulk move writes as
/// answerable as the one a single move writes: "where did this card come from"
/// has the same answer whether the operator dragged it or selected fifty.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub struct BulkMoved {
    /// The deal.
    pub id: DealId,
    /// The column it was in before this statement ran.
    pub from_stage_id: PipelineStageId,
}

/// Bulk-move deals to one stage, reporting the rows that actually moved.
///
/// Returns a row per deal **changed**, not per id asked for. Ids that name a
/// deal in another workspace, or no deal at all, match nothing and appear
/// nowhere in the result. That distinction is the whole contract: the caller
/// writes a `deal_stage_history` row per returned deal, and `deal_stage_history`
/// has a foreign key to `deal`. Recording history for the ids *requested*
/// instead put `deal_stage_history_deal_fk` in front of a bulk move containing
/// any unknown id, and the whole request — including the deals that were
/// perfectly movable — came back `500`.
///
/// `from deal as before` reads the pre-update snapshot, so `before.stage_id` is
/// the column the deal is leaving rather than the one it is arriving in.
pub async fn move_stage_bulk(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    ids: &[DealId],
    stage: &PipelineStageRow,
    at: DateTime<Utc>,
) -> Result<Vec<BulkMoved>, DbError> {
    let uuids: Vec<Uuid> = ids.iter().map(DealId::as_uuid).collect();
    sqlx::query_as::<_, BulkMoved>(
        "update deal as d set \
             stage_id  = $3, \
             status    = case when $4 then 'won' when $5 then 'lost' else 'open' end, \
             closed_at = case when $4 or $5 then $6 else null end \
           from deal as before \
          where before.id = d.id and d.workspace_id = $1 and d.id = any($2) \
        returning d.id, before.stage_id as from_stage_id",
    )
    .bind(workspace.as_uuid())
    .bind(&uuids)
    .bind(stage.id.as_uuid())
    .bind(stage.is_won)
    .bind(stage.is_lost)
    .bind(at)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── Stage history ───────────────────────────────────────────────────────────

/// Close the open interval and open a new one.
///
/// `deal_stage_history_open_uidx` allows exactly one open interval per deal, so
/// both statements have to happen together or the next move fails. Doing them
/// in one function is what makes stage-duration reporting trustworthy.
pub async fn record_stage_entry(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    deal: DealId,
    stage: PipelineStageId,
    from_stage: Option<PipelineStageId>,
    by_user: Option<UserId>,
    source: &str,
    at: DateTime<Utc>,
) -> Result<DealStageHistoryId, DbError> {
    sqlx::query(
        "update deal_stage_history set left_at = $3 \
          where workspace_id = $1 and deal_id = $2 and left_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(deal.as_uuid())
    .bind(at)
    .execute(&mut *conn)
    .await?;

    let id = DealStageHistoryId::new();
    sqlx::query(
        "insert into deal_stage_history \
             (id, workspace_id, deal_id, stage_id, from_stage_id, entered_at, moved_by_user_id, \
              source) \
         values ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(deal.as_uuid())
    .bind(stage.as_uuid())
    .bind(from_stage.map(|value| value.as_uuid()))
    .bind(at)
    .bind(by_user.map(|value| value.as_uuid()))
    .bind(source)
    .execute(conn)
    .await?;
    Ok(id)
}

/// One interval a deal spent in one stage.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StageHistoryRow {
    /// Primary key.
    pub id: DealStageHistoryId,
    /// The stage.
    pub stage_id: PipelineStageId,
    /// Where it came from.
    pub from_stage_id: Option<PipelineStageId>,
    /// When it arrived.
    pub entered_at: DateTime<Utc>,
    /// When it left. `NULL` while it is still there.
    pub left_at: Option<DateTime<Utc>>,
    /// `human`, `automation`, `classification`, `api`.
    pub source: String,
    /// Why, when whoever moved it said why.
    pub note: Option<String>,
}

/// Attach the reason a deal was moved.
///
/// Written after [`record_stage_entry`] rather than as a ninth argument to it,
/// because the note is the only part of a move that is optional and the only
/// part that is prose.
pub async fn annotate_stage_entry(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: DealStageHistoryId,
    note: &str,
) -> Result<(), DbError> {
    sqlx::query("update deal_stage_history set note = $3 where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(note)
        .execute(conn)
        .await?;
    Ok(())
}

/// A deal's stage history, oldest first.
pub async fn stage_history(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    deal: DealId,
) -> Result<Vec<StageHistoryRow>, DbError> {
    sqlx::query_as::<_, StageHistoryRow>(
        "select id, stage_id, from_stage_id, entered_at, left_at, source, note \
           from deal_stage_history where workspace_id = $1 and deal_id = $2 order by entered_at",
    )
    .bind(workspace.as_uuid())
    .bind(deal.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One stage column of the board: how many deals and how much value.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct StageSummary {
    /// The stage.
    pub stage_id: PipelineStageId,
    /// Deals in it.
    pub deal_count: i64,
    /// Sum of their values, in minor units.
    pub value_total: i64,
}

/// The board header.
///
/// Sums stated values only. There is no weighted-forecast number here, because
/// multiplying an operator's guess at a stage probability by an operator's
/// guess at a deal value produces a figure that looks measured and is not.
pub async fn board_summary(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pipeline: PipelineId,
) -> Result<Vec<StageSummary>, DbError> {
    // `value_amount` is `bigint`, and Postgres widens `sum(int8)` to `numeric`
    // to guarantee it never overflows. Decoding that into `i64` is a
    // `ColumnDecode` error at run time — "Rust type `i64` (as SQL type `INT8`)
    // is not compatible with SQL type `NUMERIC`" — which reached the caller as
    // a `500` on every board that had a deal on it. The cast is explicit, and
    // it saturates rather than raising `bigint out of range`, matching what
    // `pipeline_board` already does with `saturating_add` when it adds the
    // columns together.
    sqlx::query_as::<_, StageSummary>(
        "select stage_id, count(*) as deal_count, \
                coalesce(least(sum(value_amount), 9223372036854775807::numeric), 0)::bigint \
                    as value_total \
           from deal where workspace_id = $1 and pipeline_id = $2 and status = 'open' \
          group by stage_id",
    )
    .bind(workspace.as_uuid())
    .bind(pipeline.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What one campaign produced, counted from deals rather than estimated.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct CampaignAttribution {
    /// The campaign.
    pub campaign_id: Option<CampaignId>,
    /// Deals it started.
    pub deals: i64,
    /// Of those, how many closed won.
    pub won: i64,
    /// The value of the won ones, in minor units.
    pub won_value: i64,
}

/// Deals grouped by the campaign that produced the reply.
///
/// The one report a general-purpose CRM cannot produce without an integration
/// project, and the reason the attribution columns exist.
pub async fn attribution_by_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<CampaignAttribution>, DbError> {
    // The same `sum(int8) -> numeric` widening as `board_summary`, and the same
    // consequence: `GET /crm/attribution` answered `500` for any workspace that
    // had opened a deal in the window, and `200` with an empty list for one
    // that had not — so the report looked healthy on exactly the instances
    // where nobody could tell it was broken.
    sqlx::query_as::<_, CampaignAttribution>(
        "select source_campaign_id as campaign_id, \
                count(*) as deals, \
                count(*) filter (where status = 'won') as won, \
                coalesce(least(sum(value_amount) filter (where status = 'won'), \
                               9223372036854775807::numeric), 0)::bigint as won_value \
           from deal where workspace_id = $1 and created_at >= $2 \
          group by source_campaign_id order by deals desc",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_default_filter_restricts_nothing() {
        let filter = DealFilter::default();
        assert!(filter.pipeline_id.is_none());
        assert!(filter.status.is_none());
        assert!(filter.value_min.is_none());
    }

    #[test]
    fn a_new_deal_carries_its_attribution() {
        // The point of this table. A deal without the campaign, step, variant
        // and reply that produced it is a row a spreadsheet could hold.
        let deal = NewDeal {
            id: DealId::new(),
            workspace_id: WorkspaceId::new(),
            pipeline_id: PipelineId::new(),
            stage_id: PipelineStageId::new(),
            lead_id: Some(LeadId::new()),
            title: "Acme".to_owned(),
            value_amount: 0,
            value_currency: "usd".to_owned(),
            owner_user_id: None,
            source_campaign_id: Some(CampaignId::new()),
            source_step_index: Some(2),
            source_variant_id: Some(SequenceVariantId::new()),
            source_thread_id: Some(ThreadId::new()),
            first_reply: None,
            created_by: "automatic".to_owned(),
        };
        assert!(deal.source_campaign_id.is_some());
        assert_eq!(deal.source_step_index, Some(2));
        assert_eq!(deal.created_by, "automatic");
    }
}
