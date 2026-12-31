//! The `brief` aggregate — the durable business context every AI surface reads.
//!
//! # Why this is a table and not a field on the agent
//!
//! Offer, audience, tone and qualifying criteria are authored once and consumed
//! by the reply agent, the sequence writer and every personalisation prompt
//! (SPEC.md §3.2, F-304). Storing them per-agent or per-prompt would mean the
//! same three paragraphs retyped in four places, drifting apart the moment the
//! offer changes — and a model grounded on a stale copy of the offer writes
//! confident, wrong email.
//!
//! # `facts` is a list of claims, never a place for credentials
//!
//! The column comment in `0131_brief.sql` says so, and the reason is that
//! `facts` is the one part of the brief quoted **verbatim** into a prompt. A
//! secret placed here would be sent to whatever endpoint the operator
//! configured. The API refuses to write a non-array, and nothing in this module
//! interprets the contents.
//!
//! # One default, enforced by the schema
//!
//! `brief_one_default_idx` is a partial unique index on
//! `(workspace_id) where is_default and archived_at is null`. Promoting a brief
//! therefore has to demote the incumbent in the *same* statement batch;
//! [`set_default`] does that, and the index is the backstop if a future caller
//! forgets.

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, query, query_as};
use tp_domain::ids::{BriefId, UserId, WorkspaceId};

use crate::error::DbError;

/// A workspace's reusable knowledge object.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct BriefRow {
    /// Primary key.
    pub id: BriefId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Operator-facing name.
    pub name: String,
    /// How the workspace writes.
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
    /// Verbatim proof points. Always a JSON array.
    pub facts: serde_json::Value,
    /// Whether this is the brief an AI surface picks when none is named.
    pub is_default: bool,
    /// Who created it.
    pub created_by_user_id: Option<UserId>,
    /// Who last edited it.
    pub updated_by_user_id: Option<UserId>,
    /// When it was archived, if it was.
    pub archived_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

macro_rules! brief_columns {
    () => {
        "id, workspace_id, name, tone, offer, audience, qualifying_criteria, \
         disqualifying_criteria, company_context, facts, is_default, created_by_user_id, \
         updated_by_user_id, archived_at, created_at, updated_at"
    };
}

/// Everything a new brief carries.
#[derive(Debug, Clone)]
pub struct NewBrief<'a> {
    /// Primary key, minted by the caller.
    pub id: BriefId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Name.
    pub name: &'a str,
    /// Tone.
    pub tone: Option<&'a str>,
    /// Offer.
    pub offer: Option<&'a str>,
    /// Audience.
    pub audience: Option<&'a str>,
    /// Qualifying criteria.
    pub qualifying_criteria: Option<&'a str>,
    /// Disqualifying criteria.
    pub disqualifying_criteria: Option<&'a str>,
    /// Company context.
    pub company_context: Option<&'a str>,
    /// Verbatim proof points, as a JSON array.
    pub facts: &'a serde_json::Value,
    /// Who is creating it.
    pub created_by: Option<UserId>,
}

/// Insert a brief. Never `is_default` — promotion is [`set_default`], which has
/// to demote the incumbent and therefore cannot be a side effect of a create.
pub async fn insert(
    conn: &mut PgConnection,
    new: &NewBrief<'_>,
    now: DateTime<Utc>,
) -> Result<BriefRow, DbError> {
    query_as::<_, BriefRow>(concat!(
        "insert into brief (id, workspace_id, name, tone, offer, audience, \
             qualifying_criteria, disqualifying_criteria, company_context, facts, \
             created_by_user_id, updated_by_user_id, created_at, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $12, $12) returning ",
        brief_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.name)
    .bind(new.tone)
    .bind(new.offer)
    .bind(new.audience)
    .bind(new.qualifying_criteria)
    .bind(new.disqualifying_criteria)
    .bind(new.company_context)
    .bind(new.facts)
    .bind(new.created_by.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One brief, archived or not.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: BriefId,
) -> Result<Option<BriefRow>, DbError> {
    query_as::<_, BriefRow>(concat!(
        "select ",
        brief_columns!(),
        " from brief where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The workspace's default brief, when one is set.
///
/// This is what an AI surface reads when the caller named no brief. `None` is a
/// legitimate answer and means "ground on nothing" — which is honest, and which
/// the generation path reports rather than papering over.
pub async fn find_default(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<BriefRow>, DbError> {
    query_as::<_, BriefRow>(concat!(
        "select ",
        brief_columns!(),
        " from brief \
          where workspace_id = $1 and is_default and archived_at is null"
    ))
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of briefs, keyset-ordered by `(created_at desc, id desc)`.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    include_archived: bool,
    after: Option<(DateTime<Utc>, BriefId)>,
    limit: i64,
) -> Result<Vec<BriefRow>, DbError> {
    let (after_at, after_id) = match after {
        Some((at, id)) => (Some(at), Some(id.as_uuid())),
        None => (None, None),
    };
    query_as::<_, BriefRow>(concat!(
        "select ",
        brief_columns!(),
        " from brief \
          where workspace_id = $1 \
            and ($2 or archived_at is null) \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5"
    ))
    .bind(workspace.as_uuid())
    .bind(include_archived)
    .bind(after_at)
    .bind(after_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The fields a `PATCH` may change.
///
/// Every field is `Option`: `None` leaves the column alone. There is no
/// three-state "clear it" here because every one of these columns is prose the
/// operator can set to an empty string if they mean empty.
#[derive(Debug, Clone, Default)]
pub struct BriefPatch<'a> {
    /// New name.
    pub name: Option<&'a str>,
    /// New tone.
    pub tone: Option<&'a str>,
    /// New offer.
    pub offer: Option<&'a str>,
    /// New audience.
    pub audience: Option<&'a str>,
    /// New qualifying criteria.
    pub qualifying_criteria: Option<&'a str>,
    /// New disqualifying criteria.
    pub disqualifying_criteria: Option<&'a str>,
    /// New company context.
    pub company_context: Option<&'a str>,
    /// A replacement proof-point array.
    pub facts: Option<&'a serde_json::Value>,
    /// `Some(true)` archives, `Some(false)` restores, `None` leaves it alone.
    pub archived: Option<bool>,
}

/// Edit a brief.
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: BriefId,
    patch: &BriefPatch<'_>,
    actor: Option<UserId>,
    now: DateTime<Utc>,
) -> Result<Option<BriefRow>, DbError> {
    query_as::<_, BriefRow>(concat!(
        "update brief set name = coalesce($3, name), \
                tone = coalesce($4, tone), \
                offer = coalesce($5, offer), \
                audience = coalesce($6, audience), \
                qualifying_criteria = coalesce($7, qualifying_criteria), \
                disqualifying_criteria = coalesce($8, disqualifying_criteria), \
                company_context = coalesce($9, company_context), \
                facts = coalesce($10, facts), \
                archived_at = case \
                    when $11::boolean is null then archived_at \
                    when $11 then coalesce(archived_at, $13) \
                    else null end, \
                is_default = case when $11::boolean is true then false else is_default end, \
                updated_by_user_id = coalesce($12, updated_by_user_id), \
                updated_at = $13 \
          where workspace_id = $1 and id = $2 returning ",
        brief_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(patch.name)
    .bind(patch.tone)
    .bind(patch.offer)
    .bind(patch.audience)
    .bind(patch.qualifying_criteria)
    .bind(patch.disqualifying_criteria)
    .bind(patch.company_context)
    .bind(patch.facts)
    .bind(patch.archived)
    .bind(actor.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Promote one brief to the workspace default, demoting whatever held it.
///
/// Two statements, and the caller must run them inside one transaction — the
/// partial unique index refuses the intermediate state where two rows claim the
/// default, so a demote-then-promote that is not atomic can fail halfway and
/// leave the workspace with no default at all.
pub async fn set_default(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: BriefId,
    now: DateTime<Utc>,
) -> Result<Option<BriefRow>, DbError> {
    query("update brief set is_default = false, updated_at = $2 where workspace_id = $1 and is_default")
        .bind(workspace.as_uuid())
        .bind(now)
        .execute(&mut *conn)
        .await?;
    query_as::<_, BriefRow>(concat!(
        "update brief set is_default = true, updated_at = $3 \
          where workspace_id = $1 and id = $2 and archived_at is null returning ",
        brief_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Delete a brief outright.
///
/// `agent.brief_id` is `on delete set null`, so an agent that referenced this
/// brief keeps running — ungrounded, which is visible on the agent object
/// rather than silently substituted.
pub async fn delete(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: BriefId,
) -> Result<bool, DbError> {
    let result = query("delete from brief where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .execute(conn)
        .await?;
    Ok(result.rows_affected() > 0)
}
