//! The provider layer: batches, their units, and the operator's provider
//! registry.
//!
//! # What a provider batch is
//!
//! One approved run of one capability over a pinned set of leads. The plan the
//! operator approved is stored on the row (`plan`, `projected_*`) so the run
//! that happens is the run that was agreed to, and the per-status totals are
//! materialised onto the batch on completion so the summary card survives the
//! unit rows being dropped by retention.
//!
//! # Units are the double-charge control
//!
//! `provider_batch_unit` is unique on `(provider_batch_id, lead_id)`. Resuming a
//! batch re-runs only the units that are not `ok`, so a resumed run can never
//! pay twice for the same lead. That uniqueness is only expressible because the
//! table is hash-partitioned **by batch** rather than by time.
//!
//! # INTEGRATION NOTE — the provider registry queries below
//!
//! [`list_providers`], [`upsert_provider`], [`set_provider_secret`] and their
//! neighbours operate on the `provider` table, and the paged tenant read
//! operates on `provider_tenant`. Both belong in
//! `tp-db/src/repo/provider.rs` beside the rest of those aggregates; they live
//! here only because that file is on another package's file list in this build,
//! and the same note already appears on the three queries
//! `tp_app::jobs::lead_verify` had to keep for the same reason. They are
//! ordinary repository functions and should move there unchanged.
//!
//! # A secret never leaves this module as plaintext
//!
//! [`ProviderRow`] carries no ciphertext, no nonce and no key material at all —
//! only [`ProviderRow::has_secret`] and the key version, so the settings screen
//! can say "a key is configured, sealed under v2" without the key ever reaching
//! a serializer. The one function that reads the sealed columns is
//! [`provider_secret`], and its only caller is the adapter factory.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use sqlx::PgConnection;
use tp_domain::ids::{ImportBatchId, LeadId, LeadListId, ProviderTenantId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::crypto::envelope::Envelope;
use crate::error::DbError;
use crate::sub_id;

sub_id!(
    /// One approved run of one capability over a pinned lead set.
    ProviderBatchId
);
sub_id!(
    /// One lead inside one batch.
    ProviderBatchUnitId
);

/// The largest page any listing here returns.
pub const MAX_PAGE: i64 = 500;

/// The most leads one batch may be created with in a single request.
///
/// Not a licence limit: it is the point past which the request should be a
/// segment or a list rather than an array of ids in a JSON body.
pub const MAX_UNITS_PER_REQUEST: usize = 50_000;

/// Unit states that have not reached a terminal answer yet.
pub const PENDING_UNIT_STATES: &[&str] = &["queued", "claimed", "running"];

// ─────────────────────────────────────────────────────────────────────────────
// provider_batch
// ─────────────────────────────────────────────────────────────────────────────

/// One row of `provider_batch`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderBatchRow {
    /// Primary key.
    pub id: ProviderBatchId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `verify` | `enrich` | `find_email` | `ai_generate` | `formula`.
    pub kind: String,
    /// The capability the run exercises, e.g. `verify.email`.
    pub capability: Option<String>,
    /// The list it ran over, when it ran over one.
    pub lead_list_id: Option<LeadListId>,
    /// The import it ran over, when it ran over one.
    pub import_batch_id: Option<ImportBatchId>,
    /// `all_in_filter` | `missing_field` | `selected_rows` | `stale_or_missing`.
    pub scope_mode: String,
    /// The preflight, retained so the plan the operator approved is the plan
    /// that ran.
    pub plan: serde_json::Value,
    /// Lower bound of the projected call count.
    pub projected_calls_min: Option<i64>,
    /// Upper bound of the projected call count.
    pub projected_calls_max: Option<i64>,
    /// Lower bound of the projected spend.
    pub projected_cost_min: Option<Decimal>,
    /// Upper bound of the projected spend.
    pub projected_cost_max: Option<Decimal>,
    /// Where the projection's price came from. `none` means unit counts only.
    pub projected_cost_source: String,
    /// How many units were expected to be answered from cache, and so free.
    pub cached_units: i64,
    /// Whether previously-cached misses are retried at the operator's expense.
    pub retry_cached_misses: bool,
    /// The spend ceiling for this run.
    pub budget_cap_amount: Option<Decimal>,
    /// Its currency.
    pub budget_cap_currency: Option<String>,
    /// `warn` | `pause` | `stop`.
    pub on_budget_cap: String,
    /// `planned` | `awaiting_confirmation` | `queued` | `running` | `paused` |
    /// `completed` | `failed` | `cancelled`.
    pub state: String,
    /// How many units the run holds.
    pub units_total: i64,
    /// How many answered.
    pub units_ok: i64,
    /// How many were a definitive negative.
    pub units_not_found: i64,
    /// How many failed.
    pub units_failed: i64,
    /// How many were skipped.
    pub units_skipped: i64,
    /// How many were deferred.
    pub units_deferred: i64,
    /// Per-provider attribution, materialised on completion.
    pub counts_by_provider: serde_json::Value,
    /// What the run actually spent. Measured, never projected.
    pub actual_cost_amount: Decimal,
    /// Its currency.
    pub actual_cost_currency: Option<String>,
    /// Rows that newly matched during execution, reported as their own line
    /// rather than silently included or silently dropped.
    pub appeared_after_confirmation: i64,
    /// When the unit rows stop being kept. The summary above is kept forever.
    pub units_retained_until: Option<DateTime<Utc>>,
    /// Who asked for the run.
    pub created_by_user_id: Option<UserId>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// When the operator confirmed the plan.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// When execution began.
    pub started_at: Option<DateTime<Utc>>,
    /// When it ended.
    pub finished_at: Option<DateTime<Utc>>,
    /// When it was paused.
    pub paused_at: Option<DateTime<Utc>>,
    /// Why.
    pub pause_reason: Option<String>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// The column list every batch read selects.
macro_rules! batch_columns {
    () => {
        "id, workspace_id, kind, capability, lead_list_id, import_batch_id, scope_mode, plan, \
         projected_calls_min, projected_calls_max, projected_cost_min, projected_cost_max, \
         projected_cost_source, cached_units, retry_cached_misses, budget_cap_amount, \
         budget_cap_currency, on_budget_cap, state, units_total, units_ok, units_not_found, \
         units_failed, units_skipped, units_deferred, counts_by_provider, actual_cost_amount, \
         actual_cost_currency, appeared_after_confirmation, units_retained_until, \
         created_by_user_id, created_at, confirmed_at, started_at, finished_at, paused_at, \
         pause_reason, updated_at"
    };
}

/// What [`insert_batch`] writes.
#[derive(Debug, Clone)]
pub struct NewProviderBatch {
    /// The id, minted in Rust so the batch and its queue job commit together.
    pub id: ProviderBatchId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `verify` for everything this module's callers create today.
    pub kind: String,
    /// The capability string.
    pub capability: Option<String>,
    /// The list it runs over, when it runs over one.
    pub lead_list_id: Option<LeadListId>,
    /// The import it runs over, when it runs over one.
    pub import_batch_id: Option<ImportBatchId>,
    /// How the set was chosen.
    pub scope_mode: String,
    /// The preflight the operator approved.
    pub plan: serde_json::Value,
    /// Lower bound of the projected call count.
    pub projected_calls_min: Option<i64>,
    /// Upper bound of the projected call count.
    pub projected_calls_max: Option<i64>,
    /// Lower bound of the projected spend.
    pub projected_cost_min: Option<Decimal>,
    /// Upper bound of the projected spend.
    pub projected_cost_max: Option<Decimal>,
    /// Where the projection's price came from.
    pub projected_cost_source: String,
    /// The spend ceiling.
    pub budget_cap_amount: Option<Decimal>,
    /// Its currency.
    pub budget_cap_currency: Option<String>,
    /// What happens when the ceiling is reached.
    pub on_budget_cap: String,
    /// The state it starts in.
    pub state: String,
    /// When the plan was confirmed. Required by
    /// `provider_batch_confirmed_chk` for any state past `awaiting_confirmation`.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// Who asked.
    pub created_by_user_id: Option<UserId>,
    /// When the unit rows stop being kept.
    pub units_retained_until: Option<DateTime<Utc>>,
}

/// Create a batch.
pub async fn insert_batch(
    conn: &mut PgConnection,
    new: &NewProviderBatch,
    now: DateTime<Utc>,
) -> Result<ProviderBatchRow, DbError> {
    sqlx::query_as::<_, ProviderBatchRow>(concat!(
        "insert into provider_batch \
           (id, workspace_id, kind, capability, lead_list_id, import_batch_id, scope_mode, plan, \
            projected_calls_min, projected_calls_max, projected_cost_min, projected_cost_max, \
            projected_cost_source, budget_cap_amount, budget_cap_currency, on_budget_cap, state, \
            confirmed_at, created_by_user_id, units_retained_until, created_at, updated_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$21) \
         returning ",
        batch_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(&new.kind)
    .bind(new.capability.as_deref())
    .bind(new.lead_list_id.map(|id| id.as_uuid()))
    .bind(new.import_batch_id.map(|id| id.as_uuid()))
    .bind(&new.scope_mode)
    .bind(&new.plan)
    .bind(new.projected_calls_min)
    .bind(new.projected_calls_max)
    .bind(new.projected_cost_min)
    .bind(new.projected_cost_max)
    .bind(&new.projected_cost_source)
    .bind(new.budget_cap_amount)
    .bind(new.budget_cap_currency.as_deref())
    .bind(&new.on_budget_cap)
    .bind(&new.state)
    .bind(new.confirmed_at)
    .bind(new.created_by_user_id.map(|id| id.as_uuid()))
    .bind(new.units_retained_until)
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One batch by id.
pub async fn find_batch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderBatchId,
) -> Result<Option<ProviderBatchRow>, DbError> {
    sqlx::query_as::<_, ProviderBatchRow>(concat!(
        "select ",
        batch_columns!(),
        " from provider_batch where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// A page of batches, keyset-paginated on `(created_at, id)`.
///
/// Served by `provider_batch_workspace_idx`, which is `(workspace_id,
/// created_at desc, id desc)` — the descending arm is the indexed one, and the
/// ascending arm reads the same index backwards.
pub async fn list_batches(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: Option<&str>,
    state: Option<&str>,
    after: Option<(DateTime<Utc>, ProviderBatchId)>,
    ascending: bool,
    limit: i64,
) -> Result<Vec<ProviderBatchRow>, DbError> {
    const DESC: &str = concat!(
        "select ",
        batch_columns!(),
        " from provider_batch",
        " where workspace_id = $1 \
          and ($2::text is null or kind = $2) \
          and ($3::text is null or state = $3) \
          and ($4::timestamptz is null or (created_at, id) < ($4, $5)) \
          order by created_at desc, id desc limit $6"
    );
    const ASC: &str = concat!(
        "select ",
        batch_columns!(),
        " from provider_batch",
        " where workspace_id = $1 \
          and ($2::text is null or kind = $2) \
          and ($3::text is null or state = $3) \
          and ($4::timestamptz is null or (created_at, id) > ($4, $5)) \
          order by created_at asc, id asc limit $6"
    );
    sqlx::query_as::<_, ProviderBatchRow>(if ascending { ASC } else { DESC })
        .bind(workspace.as_uuid())
        .bind(kind)
        .bind(state)
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id.as_uuid()))
        .bind(limit.clamp(1, MAX_PAGE))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// Move a batch to a new state.
///
/// Returns the updated row, or `None` when the batch is not here or the
/// transition was refused by `from_states`. A refused transition is a `409` and
/// not a silent no-op: "cancel" on an already-finished batch must say so.
pub async fn set_batch_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderBatchId,
    to_state: &str,
    from_states: &[&str],
    reason: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<ProviderBatchRow>, DbError> {
    let allowed: Vec<String> = from_states
        .iter()
        .map(|state| (*state).to_owned())
        .collect();
    sqlx::query_as::<_, ProviderBatchRow>(concat!(
        "update provider_batch \
            set state = $3, \
                pause_reason = case when $3 in ('paused','cancelled','failed') \
                                    then coalesce($4, pause_reason) else pause_reason end, \
                paused_at = case when $3 = 'paused' then $5 else paused_at end, \
                started_at = case when $3 = 'running' and started_at is null then $5 \
                                  else started_at end, \
                finished_at = case when $3 in ('completed','failed','cancelled') then $5 \
                                   else finished_at end, \
                updated_at = $5 \
          where workspace_id = $1 and id = $2 and state = any($6::text[]) \
         returning ",
        batch_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(to_state)
    .bind(reason)
    .bind(now)
    .bind(&allowed)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// provider_batch_unit
// ─────────────────────────────────────────────────────────────────────────────

/// One row of `provider_batch_unit`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderBatchUnitRow {
    /// Primary key, within the batch.
    pub id: ProviderBatchUnitId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// The batch.
    pub provider_batch_id: ProviderBatchId,
    /// The lead.
    pub lead_id: LeadId,
    /// `queued` | `claimed` | `running` | `ok` | `not_found` | `failed` |
    /// `skipped` | `deferred` | `cancelled`.
    pub state: String,
    /// How many times it has been attempted.
    pub attempts: i16,
    /// Which provider actually answered.
    pub answered_by_provider_id: Option<Uuid>,
    /// The ledger row.
    pub provider_call_id: Option<Uuid>,
    /// The named reason, from `drop_reason`.
    pub outcome_reason_code: Option<String>,
    /// The last failure, verbatim.
    pub last_error: Option<serde_json::Value>,
    /// What this unit cost. Zero unless it reached `ok` or `not_found`.
    pub cost_amount: Decimal,
    /// Whether the answer was already paid for.
    pub cache_hit: bool,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// The column list every unit read selects.
macro_rules! unit_columns {
    () => {
        "id, workspace_id, provider_batch_id, lead_id, state, attempts, \
         answered_by_provider_id, provider_call_id, outcome_reason_code, last_error, \
         cost_amount, cache_hit, created_at, updated_at"
    };
}

/// Materialise the units of a batch.
///
/// Ids are minted in Rust (SPEC.md §7.26) and inserted with `unnest`, so a
/// fifty-thousand-lead batch is one statement and one plan. `on conflict do
/// nothing` on `(provider_batch_id, lead_id)` makes a retried submission
/// idempotent at the row level rather than at the API surface alone.
///
/// Returns how many rows were actually inserted, which is what
/// `appeared_after_confirmation` is measured against.
pub async fn insert_units(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ProviderBatchId,
    lead_ids: &[LeadId],
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    if lead_ids.is_empty() {
        return Ok(0);
    }
    let ids: Vec<Uuid> = lead_ids
        .iter()
        .map(|_| ProviderBatchUnitId::new().as_uuid())
        .collect();
    let leads: Vec<Uuid> = lead_ids.iter().map(LeadId::as_uuid).collect();

    let inserted = sqlx::query(
        "insert into provider_batch_unit \
           (id, workspace_id, provider_batch_id, lead_id, state, created_at, updated_at) \
         select u.id, $1, $2, u.lead_id, 'queued', $5, $5 \
           from unnest($3::uuid[], $4::uuid[]) as u(id, lead_id) \
         on conflict (provider_batch_id, lead_id) do nothing",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(&ids)
    .bind(&leads)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(inserted.rows_affected())
}

/// A page of units, keyset-paginated on `id` within the batch.
///
/// `id` alone is a complete key here: the primary key leads with
/// `provider_batch_id`, so a batch-scoped walk on `id` is one index range.
pub async fn list_units(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ProviderBatchId,
    state: Option<&str>,
    after: Option<ProviderBatchUnitId>,
    ascending: bool,
    limit: i64,
) -> Result<Vec<ProviderBatchUnitRow>, DbError> {
    const DESC: &str = concat!(
        "select ",
        unit_columns!(),
        " from provider_batch_unit \
          where workspace_id = $1 and provider_batch_id = $2 \
            and ($3::text is null or state = $3) \
            and ($4::uuid is null or id < $4) \
          order by id desc limit $5"
    );
    const ASC: &str = concat!(
        "select ",
        unit_columns!(),
        " from provider_batch_unit \
          where workspace_id = $1 and provider_batch_id = $2 \
            and ($3::text is null or state = $3) \
            and ($4::uuid is null or id > $4) \
          order by id asc limit $5"
    );

    sqlx::query_as::<_, ProviderBatchUnitRow>(if ascending { ASC } else { DESC })
        .bind(workspace.as_uuid())
        .bind(batch.as_uuid())
        .bind(state)
        .bind(after.map(|id| id.as_uuid()))
        .bind(limit.clamp(1, MAX_PAGE))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// Per-state unit counts for one batch.
pub async fn unit_counts(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ProviderBatchId,
) -> Result<Vec<(String, i64)>, DbError> {
    sqlx::query_as::<_, (String, i64)>(
        "select state, count(*) from provider_batch_unit \
          where workspace_id = $1 and provider_batch_id = $2 \
          group by state order by state",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Cancel every unit that has not reached an answer.
pub async fn cancel_pending_units(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ProviderBatchId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update provider_batch_unit set state = 'cancelled', updated_at = $3 \
          where workspace_id = $1 and provider_batch_id = $2 \
            and state in ('queued','claimed','running')",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(affected.rows_affected())
}

/// Bring a batch's units and totals up to date from the evidence.
///
/// # Why this is a projection and not a bookkeeping side effect
///
/// A unit's outcome is **derived from `verification_result`**, the row the
/// verification path writes for every attempt. Nothing else is trusted to keep
/// the two in step, which means a worker that died between calling a provider
/// and updating its unit cannot leave a batch claiming an answer that never
/// happened, nor a cost that was never paid. The batch is a view over the
/// evidence, and the evidence is what the operator is billed against.
///
/// A unit is `ok` when the latest result for its lead was checked at or after
/// the batch started; `failed` when that result is `verification_failed`. Cost
/// is copied from the result, so `provider_batch_unit_no_cost_on_failure_chk`
/// holds by construction — a failed check always recorded zero.
///
/// Returns the refreshed batch row, or `None` when the batch is not here.
pub async fn reconcile(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    batch: ProviderBatchId,
    now: DateTime<Utc>,
) -> Result<Option<ProviderBatchRow>, DbError> {
    let Some(existing) = find_batch(conn, workspace, batch).await? else {
        return Ok(None);
    };
    let since = existing
        .started_at
        .or(existing.confirmed_at)
        .unwrap_or(existing.created_at);

    sqlx::query(
        "update provider_batch_unit u \
            set state = case when v.status = 'verification_failed' then 'failed' else 'ok' end, \
                attempts = greatest(u.attempts, 1), \
                cost_amount = case when v.status = 'verification_failed' then 0 \
                                   else v.cost_amount end, \
                cache_hit = v.cache_hit, \
                answered_by_provider_id = v.provider_id, \
                updated_at = $4 \
           from (select distinct on (lead_id) \
                        lead_id, status, cost_amount, cache_hit, provider_id \
                   from verification_result \
                  where workspace_id = $1 and lead_id is not null and checked_at >= $3 \
                  order by lead_id, checked_at desc) as v \
          where u.workspace_id = $1 and u.provider_batch_id = $2 \
            and u.lead_id = v.lead_id \
            and u.state in ('queued','claimed','running')",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(since)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    let refreshed = sqlx::query_as::<_, ProviderBatchRow>(concat!(
        "update provider_batch b \
            set units_total = c.total, \
                units_ok = c.ok, \
                units_not_found = c.not_found, \
                units_failed = c.failed, \
                units_skipped = c.skipped, \
                units_deferred = c.deferred, \
                actual_cost_amount = c.cost, \
                state = case when b.state in ('completed','failed','cancelled') then b.state \
                             when c.total > 0 and c.pending = 0 then 'completed' \
                             else b.state end, \
                finished_at = case when b.state not in ('completed','failed','cancelled') \
                                    and c.total > 0 and c.pending = 0 then $3 \
                                   else b.finished_at end, \
                updated_at = $3 \
           from (select count(*) as total, \
                        count(*) filter (where state = 'ok') as ok, \
                        count(*) filter (where state = 'not_found') as not_found, \
                        count(*) filter (where state = 'failed') as failed, \
                        count(*) filter (where state = 'skipped') as skipped, \
                        count(*) filter (where state = 'deferred') as deferred, \
                        count(*) filter (where state in ('queued','claimed','running')) as pending, \
                        coalesce(sum(cost_amount), 0) as cost \
                   from provider_batch_unit \
                  where workspace_id = $1 and provider_batch_id = $2) as c \
          where b.workspace_id = $1 and b.id = $2 \
         returning ",
        batch_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    // The budget ceiling, applied from the measured spend rather than the
    // projection. `warn` deliberately changes nothing here: the caller renders
    // the warning by comparing the two numbers, and a state the operator did
    // not ask for is worse than a warning they can see.
    sqlx::query(
        "update provider_batch \
            set state = case on_budget_cap when 'stop' then 'cancelled' \
                                           when 'pause' then 'paused' else state end, \
                paused_at = case when on_budget_cap = 'pause' then $3 else paused_at end, \
                finished_at = case when on_budget_cap = 'stop' then $3 else finished_at end, \
                pause_reason = coalesce(pause_reason, 'budget_cap_reached'), \
                updated_at = $3 \
          where workspace_id = $1 and id = $2 \
            and budget_cap_amount is not null \
            and actual_cost_amount >= budget_cap_amount \
            and on_budget_cap in ('pause','stop') \
            and state in ('queued','running')",
    )
    .bind(workspace.as_uuid())
    .bind(batch.as_uuid())
    .bind(now)
    .execute(&mut *conn)
    .await?;

    find_batch(conn, workspace, batch)
        .await
        .map(|row| row.or(refreshed))
}

/// The lead ids on a list, bounded.
///
/// INTEGRATION NOTE: belongs in `repo/lead_list.rs`; see the module header.
pub async fn lead_ids_on_list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    list_id: LeadListId,
    limit: i64,
) -> Result<Vec<LeadId>, DbError> {
    let rows: Vec<(LeadId,)> = sqlx::query_as(
        "select m.lead_id from lead_list_member m \
           join lead l on l.id = m.lead_id and l.deleted_at is null \
          where m.workspace_id = $1 and m.lead_list_id = $2 \
          order by m.lead_id limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(list_id.as_uuid())
    .bind(limit.clamp(1, 1_000_000))
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Resolve normalised addresses to the leads that hold them.
///
/// Addresses with no lead in this workspace are simply absent from the result,
/// and the caller reports them as unmatched rather than inventing a lead.
///
/// INTEGRATION NOTE: belongs in `repo/lead.rs`; see the module header.
pub async fn lead_ids_for_emails(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    normalized: &[String],
) -> Result<Vec<(String, LeadId)>, DbError> {
    if normalized.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as::<_, (String, LeadId)>(
        "select l.email_normalized, l.id from lead l \
          where l.workspace_id = $1 and l.deleted_at is null \
            and l.email_normalized = any($2::text[]) \
          order by l.email_normalized",
    )
    .bind(workspace.as_uuid())
    .bind(normalized)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The addresses of a set of leads, for the per-lead job payloads.
///
/// The address travels in the payload so a lead deleted mid-flight still
/// resolves its own result — the verification is of an address, and the lead is
/// only where the answer is filed.
///
/// INTEGRATION NOTE: belongs in `repo/lead.rs`; see the module header.
pub async fn lead_emails_for_ids(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    lead_ids: &[LeadId],
) -> Result<Vec<(LeadId, String)>, DbError> {
    if lead_ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = lead_ids.iter().map(LeadId::as_uuid).collect();
    sqlx::query_as::<_, (LeadId, String)>(
        "select id, email_normalized from lead \
          where workspace_id = $1 and deleted_at is null and id = any($2::uuid[]) \
            and email_normalized is not null \
          order by id",
    )
    .bind(workspace.as_uuid())
    .bind(&ids)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ─────────────────────────────────────────────────────────────────────────────
// The provider registry — see the INTEGRATION NOTE in the module header
// ─────────────────────────────────────────────────────────────────────────────

/// One configured provider, **with no key material of any kind**.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderRow {
    /// Primary key.
    pub id: Uuid,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `verification` | `enrichment` | `search` | `llm` | `telephony` |
    /// `identity`.
    pub kind: String,
    /// The adapter identifier.
    pub slug: String,
    /// What the operator called it.
    pub display_name: String,
    /// Whether it takes part in the waterfall.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// The endpoint, when the adapter takes one.
    pub base_url: Option<String>,
    /// Adapter options.
    pub options: serde_json::Value,
    /// Bumped on any change to the key, the base URL or the options. Part of
    /// the cache key, so a configuration change invalidates cached answers.
    pub config_version: i32,
    /// The operator's own rate card. Never a resold credit, never a markup.
    pub rate_card: serde_json::Value,
    /// Its currency.
    pub rate_card_currency: Option<String>,
    /// When it was last set — rendered as a staleness marker beside any
    /// estimate derived from it.
    pub rate_card_set_at: Option<DateTime<Utc>>,
    /// The declared request ceiling.
    pub max_rps: Option<Decimal>,
    /// The declared concurrency ceiling.
    pub max_concurrency: Option<i32>,
    /// The operator's monthly ceiling for this provider.
    pub monthly_spend_cap: Option<Decimal>,
    /// `unknown` | `ok` | `degraded` | `failing` | `quarantined`.
    pub health_state: String,
    /// When health was last established.
    pub health_checked_at: Option<DateTime<Utc>>,
    /// What the health check saw.
    pub health_detail: Option<serde_json::Value>,
    /// Consecutive refused keys.
    pub consecutive_auth_failures: i32,
    /// Time-boxed quarantine.
    pub quarantined_until: Option<DateTime<Utc>>,
    /// Why.
    pub quarantine_reason: Option<String>,
    /// Measured, not claimed.
    pub calls_total: i64,
    /// Measured, not claimed.
    pub calls_succeeded: i64,
    /// Whether a key is configured at all.
    pub has_secret: bool,
    /// Which master key version sealed it. Not the key.
    pub secret_key_id: Option<String>,
    /// When the key was last replaced.
    pub secret_last_rotated_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// The column list every provider read selects. **No ciphertext, ever.**
macro_rules! provider_columns {
    () => {
        "id, workspace_id, kind, slug, display_name, enabled, priority, base_url, options, \
         config_version, rate_card, rate_card_currency, rate_card_set_at, max_rps, \
         max_concurrency, monthly_spend_cap, health_state, health_checked_at, health_detail, \
         consecutive_auth_failures, quarantined_until, quarantine_reason, calls_total, \
         calls_succeeded, (secret_ciphertext is not null) as has_secret, secret_key_id, \
         secret_last_rotated_at, created_at, updated_at"
    };
}

/// A page of providers, keyset-paginated on `(slug, id)` within a kind.
///
/// Sorted by slug rather than by creation time because the settings screen is a
/// list of names, and `provider_slug_uidx` is `(workspace_id, kind, slug)`.
pub async fn list_providers(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: Option<&str>,
    after: Option<(String, Uuid)>,
    ascending: bool,
    limit: i64,
) -> Result<Vec<ProviderRow>, DbError> {
    const ASC: &str = concat!(
        "select ",
        provider_columns!(),
        " from provider \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or kind = $2) \
            and ($3::text is null or (slug, id) > ($3, $4)) \
          order by slug asc, id asc limit $5"
    );
    const DESC: &str = concat!(
        "select ",
        provider_columns!(),
        " from provider \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or kind = $2) \
            and ($3::text is null or (slug, id) < ($3, $4)) \
          order by slug desc, id desc limit $5"
    );

    sqlx::query_as::<_, ProviderRow>(if ascending { ASC } else { DESC })
        .bind(workspace.as_uuid())
        .bind(kind)
        .bind(after.as_ref().map(|(slug, _)| slug.as_str()))
        .bind(after.as_ref().map(|(_, id)| *id))
        .bind(limit.clamp(1, MAX_PAGE))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// One provider by its `(kind, slug)` pair, which is how the API addresses it.
pub async fn find_provider(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    slug: &str,
) -> Result<Option<ProviderRow>, DbError> {
    sqlx::query_as::<_, ProviderRow>(concat!(
        "select ",
        provider_columns!(),
        " from provider \
          where workspace_id = $1 and kind = $2 and slug = $3 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(slug)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The configuration half of `PUT /providers/{kind}/{provider}`.
#[derive(Debug, Clone)]
pub struct ProviderConfigInput {
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// The kind.
    pub kind: String,
    /// The adapter slug.
    pub slug: String,
    /// What to call it.
    pub display_name: String,
    /// Whether it takes part in the waterfall.
    pub enabled: bool,
    /// Lower wins.
    pub priority: i32,
    /// The endpoint.
    pub base_url: Option<String>,
    /// Adapter options.
    pub options: serde_json::Value,
    /// The operator's own price list, keyed by capability.
    pub rate_card: serde_json::Value,
    /// Its currency.
    pub rate_card_currency: Option<String>,
    /// The declared request ceiling.
    pub max_rps: Option<Decimal>,
    /// The declared concurrency ceiling.
    pub max_concurrency: Option<i32>,
    /// The monthly ceiling.
    pub monthly_spend_cap: Option<Decimal>,
    /// Who configured it.
    pub created_by_user_id: Option<UserId>,
}

/// Create or update a provider, without touching its key.
///
/// The row id is stable across updates on purpose: the AAD that seals the key
/// binds it to `workspace_id || 'provider' || 'secret' || id`, so a re-created
/// row would orphan a key that is still perfectly good.
///
/// `config_version` advances only when the *behaviour* changes — the base URL
/// or the options. Renaming a provider does not invalidate a cache; pointing it
/// at a different host does.
pub async fn upsert_provider(
    conn: &mut PgConnection,
    input: &ProviderConfigInput,
    now: DateTime<Utc>,
) -> Result<ProviderRow, DbError> {
    sqlx::query_as::<_, ProviderRow>(concat!(
        "insert into provider \
           (id, workspace_id, kind, slug, display_name, enabled, priority, base_url, options, \
            rate_card, rate_card_currency, rate_card_set_at, max_rps, max_concurrency, \
            monthly_spend_cap, created_by_user_id, created_at, updated_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$16,$12,$13,$14,$15,$16,$16) \
         on conflict (workspace_id, kind, slug) where deleted_at is null \
         do update set \
            display_name = excluded.display_name, \
            enabled = excluded.enabled, \
            priority = excluded.priority, \
            base_url = excluded.base_url, \
            options = excluded.options, \
            rate_card = excluded.rate_card, \
            rate_card_currency = excluded.rate_card_currency, \
            rate_card_set_at = case when provider.rate_card is distinct from excluded.rate_card \
                                      or provider.rate_card_currency \
                                          is distinct from excluded.rate_card_currency \
                                    then excluded.rate_card_set_at \
                                    else provider.rate_card_set_at end, \
            max_rps = excluded.max_rps, \
            max_concurrency = excluded.max_concurrency, \
            monthly_spend_cap = excluded.monthly_spend_cap, \
            config_version = provider.config_version \
               + case when provider.base_url is distinct from excluded.base_url \
                        or provider.options is distinct from excluded.options \
                      then 1 else 0 end, \
            updated_at = excluded.updated_at \
         returning ",
        provider_columns!()
    ))
    .bind(Uuid::now_v7())
    .bind(input.workspace_id.as_uuid())
    .bind(&input.kind)
    .bind(&input.slug)
    .bind(&input.display_name)
    .bind(input.enabled)
    .bind(input.priority)
    .bind(input.base_url.as_deref())
    .bind(&input.options)
    .bind(&input.rate_card)
    .bind(input.rate_card_currency.as_deref())
    .bind(input.max_rps)
    .bind(input.max_concurrency)
    .bind(input.monthly_spend_cap)
    .bind(input.created_by_user_id.map(|id| id.as_uuid()))
    .bind(now)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Seal a new key onto a provider.
///
/// Bumps `config_version`, which is part of the `provider_cache` key: rotating
/// a key invalidates cached answers rather than silently serving results the
/// old key bought. Clears the quarantine counters too — a new key deserves a
/// fresh attempt, and leaving `consecutive_auth_failures` at three would keep a
/// working provider out of the waterfall.
pub async fn set_provider_secret(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    envelope: &Envelope,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update provider \
            set secret_ciphertext = $3, secret_nonce = $4, secret_key_id = $5, secret_alg = $6, \
                secret_last_rotated_at = $7, config_version = config_version + 1, \
                consecutive_auth_failures = 0, quarantined_until = null, quarantine_reason = null, \
                health_state = 'unknown', health_checked_at = null, health_detail = null, \
                updated_at = $7 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .bind(&envelope.ciphertext)
    .bind(envelope.nonce.as_slice())
    .bind(&envelope.key_id)
    .bind(envelope.alg)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(affected.rows_affected() > 0)
}

/// The sealed key columns for one provider.
///
/// **The only reader of `provider.secret_ciphertext`.** Its result must never
/// reach a response body; the adapter factory opens it, uses it, and drops it.
pub async fn provider_secret(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<Option<(Vec<u8>, Vec<u8>, String, String)>, DbError> {
    sqlx::query_as::<_, (Vec<u8>, Vec<u8>, String, String)>(
        "select secret_ciphertext, secret_nonce, secret_key_id, secret_alg from provider \
          where workspace_id = $1 and id = $2 and deleted_at is null \
            and secret_ciphertext is not null",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Retire a provider.
///
/// A soft delete, because `verification_result.provider_id` and every
/// `provider_call` row point at it and the spend ledger is evidence. The row
/// leaves the waterfall immediately (`enabled = false`) and stops matching the
/// partial unique index, so the same slug can be configured again.
pub async fn soft_delete_provider(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    slug: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update provider set deleted_at = $4, enabled = false, updated_at = $4 \
          where workspace_id = $1 and kind = $2 and slug = $3 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(slug)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(affected.rows_affected() > 0)
}

/// Record what a health probe saw.
pub async fn record_provider_health(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
    health_state: &str,
    detail: Option<&serde_json::Value>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider set health_state = $3, health_detail = $4, health_checked_at = $5, \
                updated_at = $5 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .bind(health_state)
    .bind(detail)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// What one provider has actually been billed for, from the spend ledger.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderSpendRow {
    /// The provider, or `None` for calls made before one was attributed.
    pub provider_id: Option<Uuid>,
    /// The currency the amount is in. `None` means the cost source was `none`.
    pub cost_currency: Option<String>,
    /// The summed amount.
    pub amount: Decimal,
    /// How many calls.
    pub calls: i64,
    /// How many of those were free because the answer was cached.
    pub cached_calls: i64,
}

/// Provider spend over a window, split by provider and currency.
///
/// Reads `provider_call`, which has `select, insert` and nothing else: a spend
/// ledger is evidence, and correcting one is a migration.
pub async fn spend_by_provider(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    capability: Option<&str>,
    since: DateTime<Utc>,
) -> Result<Vec<ProviderSpendRow>, DbError> {
    sqlx::query_as::<_, ProviderSpendRow>(
        "select provider_id, cost_currency, coalesce(sum(cost_amount), 0) as amount, \
                count(*) as calls, count(*) filter (where cache_hit) as cached_calls \
           from provider_call \
          where workspace_id = $1 and created_at >= $2 \
            and ($3::text is null or capability = $3) \
          group by provider_id, cost_currency \
          order by provider_id nulls last, cost_currency nulls last",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .bind(capability)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// A page of provider tenants, keyset-paginated on `(created_at, id)`.
///
/// INTEGRATION NOTE: belongs in `repo/provider.rs` beside the rest of the
/// `provider_tenant` aggregate; see the module header. The existing `list`
/// there returns every tenant in one shot, which is fine for a handful and
/// wrong for the agency case the schema explicitly supports.
pub async fn list_tenants_page(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    connect_state: Option<&str>,
    after: Option<(DateTime<Utc>, ProviderTenantId)>,
    ascending: bool,
    limit: i64,
) -> Result<Vec<TenantPageRow>, DbError> {
    const DESC: &str = "select id, workspace_id, kind, display_name, primary_domain, \
                external_tenant_id, mechanism, connect_state, connect_state_reason, \
                requested_scopes, granted_scopes, user_count, last_directory_sync_at, \
                access_policy_mechanism, access_policy_group, detected_traps, \
                smtp_client_auth_state, blast_radius_ack_at, last_verified_at, \
                created_at, updated_at \
           from provider_tenant \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or connect_state = $2) \
            and ($3::timestamptz is null or (created_at, id) < ($3, $4)) \
          order by created_at desc, id desc limit $5";
    const ASC: &str = "select id, workspace_id, kind, display_name, primary_domain, \
                external_tenant_id, mechanism, connect_state, connect_state_reason, \
                requested_scopes, granted_scopes, user_count, last_directory_sync_at, \
                access_policy_mechanism, access_policy_group, detected_traps, \
                smtp_client_auth_state, blast_radius_ack_at, last_verified_at, \
                created_at, updated_at \
           from provider_tenant \
          where workspace_id = $1 and deleted_at is null \
            and ($2::text is null or connect_state = $2) \
            and ($3::timestamptz is null or (created_at, id) > ($3, $4)) \
          order by created_at asc, id asc limit $5";

    sqlx::query_as::<_, TenantPageRow>(if ascending { ASC } else { DESC })
        .bind(workspace.as_uuid())
        .bind(connect_state)
        .bind(after.map(|(at, _)| at))
        .bind(after.map(|(_, id)| id.as_uuid()))
        .bind(limit.clamp(1, MAX_PAGE))
        .fetch_all(conn)
        .await
        .map_err(DbError::from)
}

/// One provider tenant as the paged listing sees it.
///
/// A narrower projection than `repo::provider::ProviderTenantRow`: the OAuth
/// client ids and the service-account fields are settings, not list columns,
/// and a listing that carries them makes an agency's tenant page needlessly
/// large.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TenantPageRow {
    /// Primary key.
    pub id: ProviderTenantId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `google_workspace` | `microsoft_365`.
    pub kind: String,
    /// Operator-chosen name.
    pub display_name: String,
    /// The tenant's primary domain.
    pub primary_domain: Option<String>,
    /// Azure tenant GUID or Google customer id.
    pub external_tenant_id: Option<String>,
    /// How mailboxes are authorised.
    pub mechanism: String,
    /// Where the connect flow got to.
    pub connect_state: String,
    /// Why it is in that state.
    pub connect_state_reason: Option<String>,
    /// What was asked for.
    pub requested_scopes: Vec<String>,
    /// What was actually granted. The difference is the diagnostic.
    pub granted_scopes: Vec<String>,
    /// How many users the directory reported.
    pub user_count: Option<i32>,
    /// When the directory was last enumerated.
    pub last_directory_sync_at: Option<DateTime<Utc>>,
    /// Which access-policy mechanism this tenant actually supports.
    pub access_policy_mechanism: Option<String>,
    /// The mail-enabled security group the policy scopes to.
    pub access_policy_group: Option<String>,
    /// Named tenant traps, recorded rather than collapsed into "auth failed".
    pub detected_traps: Vec<String>,
    /// Whether SMTP client submission is switched on.
    pub smtp_client_auth_state: Option<String>,
    /// When a human acknowledged what the credential can reach.
    pub blast_radius_ack_at: Option<DateTime<Utc>>,
    /// When the connection was last proved.
    pub last_verified_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

/// Retire a provider tenant.
///
/// Soft, because mailboxes reference it and the estate table's tenant column
/// must keep resolving for rows that are already connected.
///
/// INTEGRATION NOTE: belongs in `repo/provider.rs`; see the module header.
pub async fn soft_delete_tenant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update provider_tenant set deleted_at = $3, updated_at = $3 \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(affected.rows_affected() > 0)
}

/// How many mailboxes still point at a tenant.
///
/// Retiring a tenant that still has connected mailboxes would leave them
/// authenticating against a credential nobody can see any more, so the caller
/// refuses with `409 resource_in_use` and names the count.
///
/// INTEGRATION NOTE: belongs in `repo/provider.rs`; see the module header.
pub async fn mailboxes_on_tenant(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from mailbox \
          where workspace_id = $1 and provider_tenant_id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// Match only active contacts. A suppression must also prevent disclosure to a CRM.
pub async fn enrichment_targets(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    emails: &[String],
) -> Result<Vec<LeadId>, DbError> {
    sqlx::query_scalar(
        "select id from lead where workspace_id = $1 and deleted_at is null
         and suppressed_at is null and email_normalized = any($2::text[]) order by id",
    )
    .bind(workspace.as_uuid())
    .bind(emails)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Changes and outcome of a CRM lookup.
#[derive(Debug, sqlx::FromRow)]
pub struct EnrichmentActivity {
    /// Current lead address.
    pub email: String,
    /// Provider outcome.
    pub outcome: String,
    /// A cached answer was used.
    pub cache_hit: bool,
    /// Columns filled by this attempt.
    pub fields: Vec<String>,
    /// Time recorded by the worker.
    pub created_at: DateTime<Utc>,
}

/// The provider ledger and the field evidence share the worker timestamp.
pub async fn recent_enrichment(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<EnrichmentActivity>, DbError> {
    sqlx::query_as(
        "select l.email, c.outcome, c.cache_hit, c.created_at,
            array(select p.field_key from field_provenance p
                  where p.workspace_id = c.workspace_id and p.lead_id = c.lead_id
                  and p.provider_id = c.provider_id and p.observed_at = c.created_at
                  order by p.field_key) as fields
           from provider_call c join lead l on l.workspace_id = c.workspace_id and l.id = c.lead_id
          where c.workspace_id = $1 and c.capability = 'enrich.person'
            and l.deleted_at is null and l.email is not null
          order by c.created_at desc, c.id desc limit 30",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_unit_is_one_that_has_not_answered() {
        // The three states the reconcile pass may overwrite. `cancelled`,
        // `skipped` and `deferred` are decisions somebody made, and a later
        // verification result must not silently undo one.
        assert_eq!(PENDING_UNIT_STATES, &["queued", "claimed", "running"]);
        for terminal in [
            "ok",
            "not_found",
            "failed",
            "cancelled",
            "skipped",
            "deferred",
        ] {
            assert!(
                !PENDING_UNIT_STATES.contains(&terminal),
                "{terminal} is an answer and must not be reconciled over"
            );
        }
    }

    #[test]
    fn the_request_ceiling_is_a_shape_limit_and_not_a_licence_limit() {
        assert_eq!(MAX_UNITS_PER_REQUEST, 50_000);
        assert!(
            MAX_UNITS_PER_REQUEST > usize::try_from(MAX_PAGE).unwrap_or(usize::MAX),
            "a batch may hold far more leads than one page shows"
        );
    }
}
