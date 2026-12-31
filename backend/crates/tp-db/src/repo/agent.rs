//! Queries and row structs for the `agent` aggregate — AI reply agents.
//!
//! # Attached, not registered
//!
//! `repo/mod.rs` is WP-01's registration file and never gains a line from a
//! later package (SPEC.md §5.0 rule 2), and it does not declare `agent`. This
//! module is attached from [`super`] with `#[path]`, so its full path is
//! `tp_db::repo::thread::agent` — the same technique WP-04 used for `member`.
//!
//! # What this module refuses to make easy
//!
//! Every function here is written so that the untrustworthy version of the
//! feature is the harder one to write:
//!
//! - A draft is a row **before** it is a send, and the row survives every
//!   outcome. [`insert_draft`] stores the generated body immutably; the sent
//!   body is a separate column written later. A log of what was stopped is an
//!   audit; a feed of what was sent is marketing.
//! - [`kill_switch_active`] is one index probe and the send path calls it
//!   before every agent send. There is no cached variant, because a kill switch
//!   that takes effect in a minute is not a kill switch.
//! - Autonomy is a **grant** with an expiry, per agent and per label, not a
//!   boolean on the agent. [`live_grant`] is the only thing that authorises an
//!   autonomous send.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{
    AgentActionId, AgentAutonomyGrantId, AgentDraftId, AgentGuardrailCheckId, AgentId,
    AgentKillSwitchId, BriefId, CampaignId, ClassificationId, LeadId, LeadLabelId, MessageId,
    ScheduledMessageId, ScheduledSendId, ThreadId, UserId, WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// How much rope the agent has.
///
/// A new agent can only be `review`. Autonomy is earned on measured evidence
/// and granted per label; it is never a checkbox on creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    /// Drafts go to a human. The default, and the only mode a new agent has.
    Review,
    /// May send without review, inside the labels it holds a live grant for.
    AutonomousScoped,
    /// Does nothing at all.
    Paused,
}

impl AgentMode {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::AutonomousScoped => "autonomous_scoped",
            Self::Paused => "paused",
        }
    }

    /// Parse a stored or submitted mode.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "review" => Some(Self::Review),
            "autonomous_scoped" => Some(Self::AutonomousScoped),
            "paused" => Some(Self::Paused),
            _ => None,
        }
    }
}

/// A configured AI worker.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentRow {
    /// Primary key.
    pub id: AgentId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `reply`, `sales`, `deliverability`, `lead_finder`.
    #[sqlx(rename = "type")]
    pub agent_type: String,
    /// Operator-visible name.
    pub name: String,
    /// `review`, `autonomous_scoped`, `paused`.
    pub mode: String,
    /// Whether it runs at all.
    pub enabled: bool,
    /// Campaign scope. Empty means every campaign.
    pub campaign_ids: Vec<Uuid>,
    /// Tag scope. Empty means every tag.
    pub tag_ids: Vec<Uuid>,
    /// Allowlist of labels it may act on.
    pub only_trigger_label_ids: Vec<Uuid>,
    /// Denylist, evaluated last and always winning.
    pub never_trigger_label_ids: Vec<Uuid>,
    /// Weekends off.
    pub business_days_only: bool,
    /// Whether it answers follow-ups as well as first replies.
    pub handle_follow_ups: bool,
    /// How many times it may reply to one thread without a human in between.
    pub max_replies_per_thread: i32,
    /// Below this, an autonomous agent escalates instead of sending.
    pub confidence_threshold: f64,
    /// Hard stop on tokens.
    pub monthly_token_cap: Option<i64>,
    /// Hard stop on reported spend.
    pub monthly_spend_cap_micros: Option<i64>,
    /// Bring-your-own model: which provider.
    pub model_provider: Option<String>,
    /// Bring-your-own model: which model.
    pub model_id: Option<String>,
    /// Which prompt version produced its drafts.
    pub prompt_version: Option<String>,
    /// The Brief it draws facts from. Nothing outside it may be asserted.
    pub brief_id: Option<BriefId>,
    /// Structured knowledge: tone, product, goals, objection handling.
    pub knowledge: serde_json::Value,
    /// Hash of every behaviour-changing field, recorded on each draft.
    pub config_hash: String,
    /// Who acknowledged autonomy, when the mode requires it.
    pub acknowledged_autonomy_by: Option<UserId>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The columns every agent read selects.
macro_rules! agent_columns {
    () => {
        "id, workspace_id, type, name, mode, enabled, campaign_ids, tag_ids, \
         only_trigger_label_ids, never_trigger_label_ids, business_days_only, handle_follow_ups, \
         max_replies_per_thread, confidence_threshold, monthly_token_cap, \
         monthly_spend_cap_micros, model_provider, model_id, prompt_version, brief_id, \
         knowledge, config_hash, acknowledged_autonomy_by, created_at, updated_at"
    };
}

/// A new agent.
///
/// There is no `mode` field: the column defaults to `review` and this struct
/// deliberately offers no way to create an agent that is autonomous from birth.
#[derive(Debug, Clone)]
pub struct NewAgent {
    /// Minted before the insert.
    pub id: AgentId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `reply`, `sales`, `deliverability`, `lead_finder`.
    pub agent_type: String,
    /// Name.
    pub name: String,
    /// Campaign scope.
    pub campaign_ids: Vec<CampaignId>,
    /// Allowlist.
    pub only_trigger_label_ids: Vec<LeadLabelId>,
    /// Denylist.
    pub never_trigger_label_ids: Vec<LeadLabelId>,
    /// Weekends off.
    pub business_days_only: bool,
    /// Answer follow-ups too.
    pub handle_follow_ups: bool,
    /// Escalation threshold.
    pub confidence_threshold: f64,
    /// Token cap.
    pub monthly_token_cap: Option<i64>,
    /// Spend cap.
    pub monthly_spend_cap_micros: Option<i64>,
    /// Provider.
    pub model_provider: Option<String>,
    /// Model.
    pub model_id: Option<String>,
    /// Brief.
    pub brief_id: Option<BriefId>,
    /// Structured knowledge.
    pub knowledge: serde_json::Value,
    /// Behaviour hash.
    pub config_hash: String,
    /// Who created it.
    pub created_by: Option<UserId>,
}

/// Create an agent, disabled and in review mode.
pub async fn insert_agent(conn: &mut PgConnection, agent: &NewAgent) -> Result<(), DbError> {
    let campaigns: Vec<Uuid> = agent.campaign_ids.iter().map(CampaignId::as_uuid).collect();
    let only: Vec<Uuid> = agent
        .only_trigger_label_ids
        .iter()
        .map(LeadLabelId::as_uuid)
        .collect();
    let never: Vec<Uuid> = agent
        .never_trigger_label_ids
        .iter()
        .map(LeadLabelId::as_uuid)
        .collect();
    sqlx::query(
        "insert into agent \
             (id, workspace_id, type, name, campaign_ids, only_trigger_label_ids, \
              never_trigger_label_ids, business_days_only, handle_follow_ups, \
              confidence_threshold, monthly_token_cap, monthly_spend_cap_micros, \
              model_provider, model_id, brief_id, knowledge, config_hash, created_by_user_id) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
    )
    .bind(agent.id.as_uuid())
    .bind(agent.workspace_id.as_uuid())
    .bind(&agent.agent_type)
    .bind(&agent.name)
    .bind(&campaigns)
    .bind(&only)
    .bind(&never)
    .bind(agent.business_days_only)
    .bind(agent.handle_follow_ups)
    .bind(agent.confidence_threshold)
    .bind(agent.monthly_token_cap)
    .bind(agent.monthly_spend_cap_micros)
    .bind(agent.model_provider.as_deref())
    .bind(agent.model_id.as_deref())
    .bind(agent.brief_id.map(|id| id.as_uuid()))
    .bind(&agent.knowledge)
    .bind(&agent.config_hash)
    .bind(agent.created_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// One agent.
pub async fn find_agent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentId,
) -> Result<Option<AgentRow>, DbError> {
    sqlx::query_as::<_, AgentRow>(concat!(
        "select ",
        agent_columns!(),
        " from agent where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Every agent in the workspace, optionally of one type.
pub async fn list_agents(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent_type: Option<&str>,
) -> Result<Vec<AgentRow>, DbError> {
    sqlx::query_as::<_, AgentRow>(concat!(
        "select ",
        agent_columns!(),
        " from agent where workspace_id = $1 and ($2::text is null or type = $2) \
          order by created_at"
    ))
    .bind(workspace.as_uuid())
    .bind(agent_type)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The enabled reply agents that could act on a campaign.
///
/// The campaign filter is `campaign_ids = '{}'` (all campaigns) **or** contains
/// this campaign, which is the GIN index `agent_campaigns_idx`.
pub async fn agents_for_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: Option<CampaignId>,
) -> Result<Vec<AgentRow>, DbError> {
    sqlx::query_as::<_, AgentRow>(concat!(
        "select ",
        agent_columns!(),
        " from agent \
          where workspace_id = $1 and enabled and type = 'reply' and mode <> 'paused' \
            and (cardinality(campaign_ids) = 0 \
                 or ($2::uuid is not null and $2 = any(campaign_ids))) \
          order by created_at"
    ))
    .bind(workspace.as_uuid())
    .bind(campaign.map(|id| id.as_uuid()))
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Change an agent's mode.
///
/// `autonomous_scoped` requires an acknowledgement: the `agent_autonomy_ack_shape`
/// check refuses the update without one, so there is no code path that turns
/// autonomy on quietly.
pub async fn set_mode(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentId,
    mode: AgentMode,
    acknowledged_by: Option<UserId>,
    at: DateTime<Utc>,
    config_hash: &str,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update agent set mode = $3, config_hash = $6, \
                acknowledged_autonomy_by = coalesce($4, acknowledged_autonomy_by), \
                acknowledged_autonomy_at = case when $4 is null \
                                                then acknowledged_autonomy_at else $5 end \
          where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(mode.as_str())
    .bind(acknowledged_by.map(|user| user.as_uuid()))
    .bind(at)
    .bind(config_hash)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Enable or disable an agent.
pub async fn set_enabled(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentId,
    enabled: bool,
) -> Result<bool, DbError> {
    let result = sqlx::query("update agent set enabled = $3 where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(enabled)
        .execute(conn)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Delete an agent. Its drafts and its audit log go with it by cascade; the
/// messages it sent do not, because those are mail that exists in the world.
pub async fn delete_agent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentId,
) -> Result<bool, DbError> {
    let result = sqlx::query("delete from agent where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .execute(conn)
        .await?;
    Ok(result.rows_affected() == 1)
}

// ── Kill switch ─────────────────────────────────────────────────────────────

/// A live stop on agent sending.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct KillSwitchRow {
    /// Primary key.
    pub id: AgentKillSwitchId,
    /// `workspace` or `agent`.
    pub scope: String,
    /// The agent, for an agent-scoped switch.
    pub agent_id: Option<AgentId>,
    /// Why it was engaged.
    pub trigger: String,
    /// Who engaged it, when a human did.
    pub engaged_by_user_id: Option<UserId>,
    /// When.
    pub engaged_at: DateTime<Utc>,
    /// Free text.
    pub reason: Option<String>,
    /// Sends cancelled because they had not entered an SMTP transaction. The
    /// banner names this number, and a number nobody can produce is a number
    /// nobody believes — so it is counted, never estimated.
    pub held_count: i32,
    /// What the circuit breaker measured, when one tripped it.
    pub evidence: serde_json::Value,
}

/// Engage a kill switch.
///
/// The partial unique indexes allow one live workspace-wide switch and one live
/// switch per agent, so a double click is a conflict rather than two rows.
pub async fn engage_kill_switch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: Option<AgentId>,
    trigger: &str,
    by_user: Option<UserId>,
    reason: Option<&str>,
    evidence: &serde_json::Value,
) -> Result<AgentKillSwitchId, DbError> {
    let id = AgentKillSwitchId::new();
    sqlx::query(
        "insert into agent_kill_switch \
             (id, workspace_id, scope, agent_id, trigger, engaged_by_user_id, reason, evidence) \
         values ($1, $2, case when $3::uuid is null then 'workspace' else 'agent' end, $3, \
                 $4, $5, $6, $7)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(agent.map(|value| value.as_uuid()))
    .bind(trigger)
    .bind(by_user.map(|value| value.as_uuid()))
    .bind(reason)
    .bind(evidence)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Record how many queued sends the switch actually held.
pub async fn record_held_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentKillSwitchId,
    held: i32,
) -> Result<(), DbError> {
    sqlx::query("update agent_kill_switch set held_count = $3 where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(id.as_uuid())
        .bind(held.max(0))
        .execute(conn)
        .await?;
    Ok(())
}

/// Release a kill switch.
pub async fn release_kill_switch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentKillSwitchId,
    by_user: Option<UserId>,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update agent_kill_switch set active = false, released_by_user_id = $3, released_at = $4 \
          where workspace_id = $1 and id = $2 and active",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(by_user.map(|user| user.as_uuid()))
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Is agent sending stopped, for this agent or workspace-wide?
///
/// One index probe. The send path calls this immediately before handing a body
/// to the mail layer, not at the top of the job: the operator hits the switch
/// while work is already in flight, and that is exactly when it has to bite.
pub async fn kill_switch_active(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
) -> Result<bool, DbError> {
    let found: Option<(bool,)> = sqlx::query_as(
        "select true from agent_kill_switch \
          where workspace_id = $1 and active \
            and (scope = 'workspace' or agent_id = $2) limit 1",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some())
}

/// The live switches, for the banner.
pub async fn live_kill_switches(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<KillSwitchRow>, DbError> {
    sqlx::query_as::<_, KillSwitchRow>(
        "select id, scope, agent_id, trigger, engaged_by_user_id, engaged_at, reason, \
                held_count, evidence \
           from agent_kill_switch \
          where workspace_id = $1 and active order by engaged_at desc",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── Drafts ──────────────────────────────────────────────────────────────────

/// Where a draft is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    /// Waiting for a reviewer.
    Pending,
    /// A human said yes; the send is queued.
    Approved,
    /// It went out.
    Sent,
    /// A human said no.
    Rejected,
    /// Handed to a human because the agent would not decide.
    Escalated,
    /// A hard guardrail refused it. It is never sent, and it is kept.
    Blocked,
    /// Nobody reviewed it in time.
    Expired,
    /// A newer draft replaced it.
    Superseded,
}

impl DraftStatus {
    /// The stored value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Sent => "sent",
            Self::Rejected => "rejected",
            Self::Escalated => "escalated",
            Self::Blocked => "blocked",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }
}

/// One reply the agent produced, whether or not it was ever sent.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentDraftRow {
    /// Primary key.
    pub id: AgentDraftId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// Which agent.
    pub agent_id: AgentId,
    /// Which thread.
    pub thread_id: ThreadId,
    /// The inbound message it answers.
    pub inbound_message_id: Option<MessageId>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The classification it acted on.
    pub classification_id: Option<ClassificationId>,
    /// Lifecycle.
    pub status: String,
    /// The draft exactly as generated, before any human edit. Immutable.
    pub generated_body_html: String,
    /// Plain-text rendering of the same.
    pub generated_body_text: Option<String>,
    /// What was actually sent. `NULL` on every non-sent outcome.
    pub final_body_html: Option<String>,
    /// How far the human moved it.
    pub edit_distance: Option<i32>,
    /// Whether that counts as a heavy edit — one of the autonomy gates.
    pub heavily_edited: bool,
    /// Model confidence.
    pub confidence: Option<f64>,
    /// Why it escalated, when it did.
    pub escalation_reason: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
    /// The agent's configuration at generation time.
    pub agent_config_hash: String,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
    /// Who reviewed it.
    pub reviewer_user_id: Option<UserId>,
    /// When.
    pub reviewed_at: Option<DateTime<Utc>>,
    /// Why it was rejected.
    pub reject_reason: Option<String>,
    /// The undo window an approve-and-send carries.
    pub undo_until: Option<DateTime<Utc>>,
    /// The queued send, once there is one.
    pub scheduled_send_id: Option<ScheduledSendId>,
    /// When it was drafted.
    pub created_at: DateTime<Utc>,
}

/// The columns every draft read selects.
macro_rules! draft_columns {
    () => {
        "id, workspace_id, agent_id, thread_id, inbound_message_id, lead_id, classification_id, \
         status, generated_body_html, generated_body_text, final_body_html, edit_distance, \
         heavily_edited, confidence, escalation_reason, model_id, agent_config_hash, tokens_in, \
         tokens_out, cost_micros, reviewer_user_id, reviewed_at, reject_reason, undo_until, \
         scheduled_send_id, created_at"
    };
}

/// A draft to store.
#[derive(Debug, Clone)]
pub struct NewDraft {
    /// Minted before the insert.
    pub id: AgentDraftId,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The agent.
    pub agent_id: AgentId,
    /// The thread.
    pub thread_id: ThreadId,
    /// The inbound message and its partition key.
    pub inbound: Option<(MessageId, DateTime<Utc>)>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// The classification it acted on.
    pub classification_id: Option<ClassificationId>,
    /// Where it starts: `pending`, `escalated` or `blocked`.
    pub status: DraftStatus,
    /// The body as generated. Immutable from here on.
    pub generated_body_html: String,
    /// Plain-text rendering.
    pub generated_body_text: Option<String>,
    /// Model confidence.
    pub confidence: Option<f64>,
    /// Why it escalated.
    pub escalation_reason: Option<String>,
    /// Provider.
    pub model_provider: Option<String>,
    /// Model.
    pub model_id: Option<String>,
    /// Prompt version.
    pub prompt_version: Option<String>,
    /// SHA-256 of the exact prompt, so a bad draft is reproducible.
    pub prompt_sha256: Option<Vec<u8>>,
    /// The agent's configuration hash at generation time.
    pub agent_config_hash: String,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
}

/// Store a draft.
///
/// `agent_draft_live_uidx` allows one live draft per (agent, thread), so a
/// re-run must supersede first — [`supersede_live_draft`] does that.
pub async fn insert_draft(conn: &mut PgConnection, draft: &NewDraft) -> Result<(), DbError> {
    sqlx::query(
        "insert into agent_draft \
             (id, workspace_id, agent_id, thread_id, inbound_message_id, inbound_occurred_at, \
              lead_id, classification_id, status, generated_body_html, generated_body_text, \
              confidence, escalation_reason, model_provider, model_id, prompt_version, \
              prompt_sha256, agent_config_hash, tokens_in, tokens_out, cost_micros) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                 $18, $19, $20, $21)",
    )
    .bind(draft.id.as_uuid())
    .bind(draft.workspace_id.as_uuid())
    .bind(draft.agent_id.as_uuid())
    .bind(draft.thread_id.as_uuid())
    .bind(draft.inbound.map(|(id, _)| id.as_uuid()))
    .bind(draft.inbound.map(|(_, at)| at))
    .bind(draft.lead_id.map(|id| id.as_uuid()))
    .bind(draft.classification_id.map(|id| id.as_uuid()))
    .bind(draft.status.as_str())
    .bind(&draft.generated_body_html)
    .bind(draft.generated_body_text.as_deref())
    .bind(draft.confidence)
    .bind(draft.escalation_reason.as_deref())
    .bind(draft.model_provider.as_deref())
    .bind(draft.model_id.as_deref())
    .bind(draft.prompt_version.as_deref())
    .bind(draft.prompt_sha256.as_deref())
    .bind(&draft.agent_config_hash)
    .bind(draft.tokens_in)
    .bind(draft.tokens_out)
    .bind(draft.cost_micros)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mark any live draft for this (agent, thread) superseded.
pub async fn supersede_live_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    thread: ThreadId,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update agent_draft set status = 'superseded' \
          where workspace_id = $1 and agent_id = $2 and thread_id = $3 \
            and status in ('pending', 'escalated')",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(thread.as_uuid())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// One draft.
pub async fn find_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentDraftId,
) -> Result<Option<AgentDraftRow>, DbError> {
    sqlx::query_as::<_, AgentDraftRow>(concat!(
        "select ",
        draft_columns!(),
        " from agent_draft where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The review queue: oldest first, because an ageing draft is the problem.
pub async fn list_drafts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    status: Option<&str>,
    agent: Option<AgentId>,
    limit: i64,
) -> Result<Vec<AgentDraftRow>, DbError> {
    sqlx::query_as::<_, AgentDraftRow>(concat!(
        "select ",
        draft_columns!(),
        " from agent_draft \
          where workspace_id = $1 \
            and ($2::text is null or status = $2) \
            and ($3::uuid is null or agent_id = $3) \
          order by created_at limit $4"
    ))
    .bind(workspace.as_uuid())
    .bind(status)
    .bind(agent.map(|id| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Approve a draft and record what the human actually sent.
///
/// The transition is conditional on the current status, so two reviewers
/// clearing the queue at speed cannot both approve the same draft: the second
/// update matches zero rows and the caller renders `409`.
#[allow(
    clippy::too_many_arguments,
    reason = "approval records the final body, the edit distance, the heavy-edit \
              verdict, the reviewer, the undo deadline and the send it produced; \
              each is separately auditable and none may be inferred"
)]
pub async fn approve_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentDraftId,
    reviewer: UserId,
    final_body_html: &str,
    human_diff: Option<&str>,
    edit_distance: i32,
    heavily_edited: bool,
    undo_until: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update agent_draft set \
             status = 'approved', final_body_html = $4, human_diff = $5, edit_distance = $6, \
             heavily_edited = $7, reviewer_user_id = $3, reviewed_at = $9, undo_until = $8 \
          where workspace_id = $1 and id = $2 and status in ('pending', 'escalated')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reviewer.as_uuid())
    .bind(final_body_html)
    .bind(human_diff)
    .bind(edit_distance.max(0))
    .bind(heavily_edited)
    .bind(undo_until)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Attach the queued send to an approved draft and mark it sent.
///
/// `agent_draft_sent_shape` refuses `sent` without both a final body and a
/// send, so a draft cannot claim to have been sent without the row that proves
/// it.
pub async fn mark_draft_sent(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentDraftId,
    scheduled_message: Option<ScheduledMessageId>,
    scheduled_send: ScheduledSendId,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update agent_draft set status = 'sent', scheduled_message_id = $3, \
                scheduled_send_id = $4 \
          where workspace_id = $1 and id = $2 and status = 'approved'",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(scheduled_message.map(|value| value.as_uuid()))
    .bind(scheduled_send.as_uuid())
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Reject a draft, with a reason.
pub async fn reject_draft(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: AgentDraftId,
    reviewer: UserId,
    reason: Option<&str>,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update agent_draft set status = 'rejected', reviewer_user_id = $3, reject_reason = $4, \
                reviewed_at = $5 \
          where workspace_id = $1 and id = $2 and status in ('pending', 'escalated')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reviewer.as_uuid())
    .bind(reason)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// How many times this agent has already replied to this thread.
///
/// The cap exists because an agent that answers its own answers is the failure
/// everyone imagines when they hear "AI replies to my prospects".
pub async fn replies_on_thread(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    thread: ThreadId,
) -> Result<i32, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from agent_draft \
          where workspace_id = $1 and agent_id = $2 and thread_id = $3 and status = 'sent'",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(thread.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(i32::try_from(count).unwrap_or(i32::MAX))
}

// ── Guardrails ──────────────────────────────────────────────────────────────

/// One validator run against one draft.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GuardrailCheckRow {
    /// Primary key.
    pub id: AgentGuardrailCheckId,
    /// Which validator.
    pub validator: String,
    /// `hard_block` or `soft_flag`.
    pub class: String,
    /// Whether the draft passed it.
    pub passed: bool,
    /// The text that tripped it.
    pub evidence_span: Option<String>,
    /// Structured detail.
    pub detail: serde_json::Value,
}

/// Store every guardrail result for one draft.
///
/// Every check is recorded, passed or failed. The failed ones are why the draft
/// was stopped; the passed ones are what makes "the guardrails ran" checkable
/// rather than assertable.
pub async fn record_guardrail_checks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    draft: AgentDraftId,
    agent: AgentId,
    checks: &[(String, String, bool, Option<String>, serde_json::Value)],
) -> Result<(), DbError> {
    for (validator, class, passed, evidence, detail) in checks {
        sqlx::query(
            "insert into agent_guardrail_check \
                 (id, workspace_id, agent_draft_id, agent_id, validator, class, passed, \
                  evidence_span, detail) \
             values ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(AgentGuardrailCheckId::new().as_uuid())
        .bind(workspace.as_uuid())
        .bind(draft.as_uuid())
        .bind(agent.as_uuid())
        .bind(validator)
        .bind(class)
        .bind(*passed)
        .bind(evidence.as_deref())
        .bind(detail)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// The checks for one draft, for the review pane.
pub async fn guardrail_checks(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    draft: AgentDraftId,
) -> Result<Vec<GuardrailCheckRow>, DbError> {
    sqlx::query_as::<_, GuardrailCheckRow>(
        "select id, validator, class, passed, evidence_span, detail \
           from agent_guardrail_check \
          where workspace_id = $1 and agent_draft_id = $2 order by validator",
    )
    .bind(workspace.as_uuid())
    .bind(draft.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How often each validator fires, so an operator can see which one is noise.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct ValidatorFailureRate {
    /// The validator.
    pub validator: String,
    /// How many drafts it stopped or flagged in the window.
    pub failures: i64,
}

/// Validator failure counts over a window.
pub async fn validator_failure_rates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<ValidatorFailureRate>, DbError> {
    sqlx::query_as::<_, ValidatorFailureRate>(
        "select validator, count(*) as failures from agent_guardrail_check \
          where workspace_id = $1 and checked_at >= $2 and not passed \
          group by validator order by failures desc",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── The audit log ───────────────────────────────────────────────────────────

/// One line of the agent's audit log.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AgentActionRow {
    /// Primary key.
    pub id: AgentActionId,
    /// Which agent.
    pub agent_id: AgentId,
    /// The draft it concerns.
    pub agent_draft_id: Option<AgentDraftId>,
    /// The thread.
    pub thread_id: Option<ThreadId>,
    /// What happened.
    pub action: String,
    /// How it ended.
    pub outcome: String,
    /// The human involved, when there was one.
    pub actor_user_id: Option<UserId>,
    /// The agent's configuration at the time.
    pub agent_config_hash: Option<String>,
    /// Which model.
    pub model_id: Option<String>,
    /// Structured detail.
    pub detail: serde_json::Value,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// What to append to the log.
#[derive(Debug, Clone)]
pub struct NewAction {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The agent.
    pub agent_id: AgentId,
    /// The draft.
    pub draft_id: Option<AgentDraftId>,
    /// The thread.
    pub thread_id: Option<ThreadId>,
    /// The lead.
    pub lead_id: Option<LeadId>,
    /// `triggered`, `drafted`, `sent`, `edited`, `approved`, `rejected`,
    /// `escalated`, `blocked`, `skipped`, `disabled_self`, `budget_exhausted`,
    /// `error`.
    pub action: String,
    /// `ok`, `blocked`, `error`, `no_op`.
    pub outcome: String,
    /// The human, when one acted.
    pub actor_user_id: Option<UserId>,
    /// Configuration hash.
    pub agent_config_hash: Option<String>,
    /// Model.
    pub model_id: Option<String>,
    /// Tokens in.
    pub tokens_in: Option<i32>,
    /// Tokens out.
    pub tokens_out: Option<i32>,
    /// Reported cost.
    pub cost_micros: Option<i64>,
    /// Structured detail.
    pub detail: serde_json::Value,
}

/// Append one line to the audit log.
pub async fn record_action(
    conn: &mut PgConnection,
    action: &NewAction,
) -> Result<AgentActionId, DbError> {
    let id = AgentActionId::new();
    sqlx::query(
        "insert into agent_action \
             (id, workspace_id, agent_id, agent_draft_id, thread_id, lead_id, action, outcome, \
              actor_user_id, agent_config_hash, model_id, tokens_in, tokens_out, cost_micros, \
              detail) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(id.as_uuid())
    .bind(action.workspace_id.as_uuid())
    .bind(action.agent_id.as_uuid())
    .bind(action.draft_id.map(|value| value.as_uuid()))
    .bind(action.thread_id.map(|value| value.as_uuid()))
    .bind(action.lead_id.map(|value| value.as_uuid()))
    .bind(&action.action)
    .bind(&action.outcome)
    .bind(action.actor_user_id.map(|value| value.as_uuid()))
    .bind(action.agent_config_hash.as_deref())
    .bind(action.model_id.as_deref())
    .bind(action.tokens_in)
    .bind(action.tokens_out)
    .bind(action.cost_micros)
    .bind(&action.detail)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The activity feed for one agent, newest first.
pub async fn list_actions(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    outcome: Option<&str>,
    limit: i64,
) -> Result<Vec<AgentActionRow>, DbError> {
    sqlx::query_as::<_, AgentActionRow>(
        "select id, agent_id, agent_draft_id, thread_id, action, outcome, actor_user_id, \
                agent_config_hash, model_id, detail, occurred_at \
           from agent_action \
          where workspace_id = $1 and agent_id = $2 and ($3::text is null or outcome = $3) \
          order by occurred_at desc limit $4",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(outcome)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What the agent actually did over a window. Counted from the log, never
/// estimated — every number here is one the operator can reproduce.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow, serde::Serialize)]
pub struct AgentMetrics {
    /// Threads it was handed.
    pub triggered: i64,
    /// Drafts it produced.
    pub drafted: i64,
    /// Drafts a human approved.
    pub approved: i64,
    /// Drafts that went out.
    pub sent: i64,
    /// Drafts a human rejected.
    pub rejected: i64,
    /// Times it handed the thread back.
    pub escalated: i64,
    /// Times a hard guardrail refused it.
    pub blocked: i64,
    /// Tokens consumed.
    pub tokens: i64,
    /// Reported spend.
    pub cost_micros: i64,
}

/// Count the log over a window.
pub async fn agent_metrics(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    since: DateTime<Utc>,
) -> Result<AgentMetrics, DbError> {
    sqlx::query_as::<_, AgentMetrics>(
        "select \
             count(*) filter (where action = 'triggered') as triggered, \
             count(*) filter (where action = 'drafted')   as drafted, \
             count(*) filter (where action = 'approved')  as approved, \
             count(*) filter (where action = 'sent')      as sent, \
             count(*) filter (where action = 'rejected')  as rejected, \
             count(*) filter (where action = 'escalated') as escalated, \
             count(*) filter (where action = 'blocked')   as blocked, \
             coalesce(sum(coalesce(tokens_in, 0) + coalesce(tokens_out, 0)), 0) as tokens, \
             coalesce(sum(coalesce(cost_micros, 0)), 0)   as cost_micros \
           from agent_action \
          where workspace_id = $1 and agent_id = $2 and occurred_at >= $3",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(since)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Tokens and reported spend this calendar month, for the budget stop.
pub async fn spend_since(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    since: DateTime<Utc>,
) -> Result<(i64, i64), DbError> {
    let row: (i64, i64) = sqlx::query_as(
        "select coalesce(sum(coalesce(tokens_in, 0) + coalesce(tokens_out, 0)), 0), \
                coalesce(sum(cost_micros), 0)::bigint \
           from agent_draft \
          where workspace_id = $1 and agent_id = $2 and created_at >= $3",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(since)
    .fetch_one(conn)
    .await?;
    Ok(row)
}

// ── Autonomy grants ─────────────────────────────────────────────────────────

/// Autonomy for one agent on one label.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AutonomyGrantRow {
    /// Primary key.
    pub id: AgentAutonomyGrantId,
    /// The agent.
    pub agent_id: AgentId,
    /// The label it may act on unsupervised.
    pub label_id: LeadLabelId,
    /// `earned` (the measured gate) or `override` (an admin decision).
    pub basis: String,
    /// How many approvals were counted when it was granted.
    pub approvals_counted: i32,
    /// The heavy-edit share in the window.
    pub heavy_edit_rate: Option<f64>,
    /// Guardrail hits in the window. The gate requires zero.
    pub guardrail_hits: i32,
    /// When it was granted.
    pub granted_at: DateTime<Utc>,
    /// When it lapses. Autonomy expires and has to be re-earned.
    pub expires_at: DateTime<Utc>,
}

/// Grant autonomy.
#[allow(
    clippy::too_many_arguments,
    reason = "the grant stores the three measured gate inputs alongside the \
              decision; dropping any of them would make 'earned' unverifiable"
)]
pub async fn grant_autonomy(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    label: LeadLabelId,
    basis: &str,
    approvals_counted: i32,
    heavy_edit_rate: Option<f64>,
    guardrail_hits: i32,
    granted_by: Option<UserId>,
    expires_at: DateTime<Utc>,
) -> Result<AgentAutonomyGrantId, DbError> {
    let id = AgentAutonomyGrantId::new();
    sqlx::query(
        "insert into agent_autonomy_grant \
             (id, workspace_id, agent_id, label_id, basis, approvals_counted, heavy_edit_rate, \
              guardrail_hits, granted_by_user_id, expires_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(label.as_uuid())
    .bind(basis)
    .bind(approvals_counted.max(0))
    .bind(heavy_edit_rate)
    .bind(guardrail_hits.max(0))
    .bind(granted_by.map(|user| user.as_uuid()))
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The live, unexpired grant for one agent and label, if there is one.
///
/// The **only** thing that authorises an autonomous send. An expired grant is
/// not a grant: the query filters on `expires_at`, so autonomy lapses on its
/// own rather than needing a sweep to notice.
pub async fn live_grant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    label: LeadLabelId,
    now: DateTime<Utc>,
) -> Result<Option<AutonomyGrantRow>, DbError> {
    sqlx::query_as::<_, AutonomyGrantRow>(
        "select id, agent_id, label_id, basis, approvals_counted, heavy_edit_rate, \
                guardrail_hits, granted_at, expires_at \
           from agent_autonomy_grant \
          where workspace_id = $1 and agent_id = $2 and label_id = $3 \
            and revoked_at is null and expires_at > $4",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(label.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Revoke a grant — what a circuit-breaker trip does.
pub async fn revoke_grants(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    reason: &str,
    at: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update agent_autonomy_grant set revoked_at = $4, revoked_reason = $3 \
          where workspace_id = $1 and agent_id = $2 and revoked_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(reason)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// The three measured inputs to the autonomy gate, over a window.
///
/// Counting approvals alone measures keystrokes, not judgement: a reviewer can
/// clear 25 approvals in under a minute. So the gate also reads how many of
/// those approvals moved the text a lot, and whether any guardrail fired.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct AutonomyEvidence {
    /// Drafts a human approved on this label.
    pub approvals: i64,
    /// How many of those were heavily edited.
    pub heavy_edits: i64,
    /// Guardrail failures in the window. The gate requires zero.
    pub guardrail_hits: i64,
}

/// Measure the gate for one agent and label.
pub async fn autonomy_evidence(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    agent: AgentId,
    label: LeadLabelId,
    since: DateTime<Utc>,
) -> Result<AutonomyEvidence, DbError> {
    sqlx::query_as::<_, AutonomyEvidence>(
        "select \
             count(*) filter (where d.status in ('approved', 'sent'))      as approvals, \
             count(*) filter (where d.status in ('approved', 'sent') \
                                and d.heavily_edited)                      as heavy_edits, \
             coalesce(( select count(*) from agent_guardrail_check g \
                         where g.workspace_id = $1 and g.agent_id = $2 \
                           and g.checked_at >= $4 and not g.passed), 0)    as guardrail_hits \
           from agent_draft d \
           join thread t on t.id = d.thread_id \
          where d.workspace_id = $1 and d.agent_id = $2 and t.label_id = $3 \
            and d.created_at >= $4",
    )
    .bind(workspace.as_uuid())
    .bind(agent.as_uuid())
    .bind(label.as_uuid())
    .bind(since)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_match_the_schema_and_round_trip() {
        for mode in [
            AgentMode::Review,
            AgentMode::AutonomousScoped,
            AgentMode::Paused,
        ] {
            assert_eq!(AgentMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(AgentMode::parse("autopilot"), None);
    }

    #[test]
    fn draft_statuses_match_the_schema() {
        assert_eq!(DraftStatus::Pending.as_str(), "pending");
        assert_eq!(DraftStatus::Escalated.as_str(), "escalated");
        assert_eq!(DraftStatus::Blocked.as_str(), "blocked");
        assert_eq!(DraftStatus::Superseded.as_str(), "superseded");
    }

    #[test]
    fn the_default_metrics_are_zero_rather_than_absent() {
        // The activity header renders these on a workspace that has never run
        // an agent. Zero is a true statement; a blank is not.
        let metrics = AgentMetrics::default();
        assert_eq!(metrics.drafted, 0);
        assert_eq!(metrics.sent, 0);
        assert_eq!(metrics.cost_micros, 0);
    }
}
