//! Queries and row structs for the `analytics` aggregate.
//!
//! Three things live here, and they are deliberately not three modules:
//!
//! 1. **Reads** over the rollup tables (`fact_daily`, `fact_daily_campaign`,
//!    `fact_daily_mailbox`, `fact_daily_mailbox_campaign`,
//!    `fact_daily_workspace`) that every dashboard panel is served from.
//! 2. **The rollup itself** — the additive upsert under a per-workspace
//!    advisory lock, the queue of events it has not counted yet, and the days
//!    whose lead measures need a new count.
//! 3. **The evidence reads** — per-message timeline, verbatim SMTP transcript,
//!    mailbox health signals and the rotation-weight ladder — because a number
//!    you cannot click into is a number you cannot argue with, and arguing with
//!    the number is the whole point of this surface.
//!
//! # Why the reads never touch `message_event`
//!
//! `message_event` is partitioned, append-only and large. A dashboard that
//! scanned it would be fast on a demo instance and unusable at a million rows.
//! Every aggregate read in this module reads a `fact_daily*` table whose primary
//! key *is* the grain being asked for, so the planner does an index range scan
//! over one or two yearly partitions. The only readers of `message_event` are
//! [`rollup_batch`] (the queued events, by primary key), [`rebuild_days`] (once
//! for each time zone), [`message_timeline`] (one
//! send, on `message_event_send_idx`) and [`measure_rule_window`] (one scope,
//! bounded by `limit`).
//!
//! # Partitioning, stated where it matters
//!
//! `fact_daily` and `fact_daily_mailbox_campaign` are `partition by range (day)`
//! with **yearly** partitions (`partition_registry` in
//! `0141_analytics_facts.sql`), so a 12-month dashboard range touches one or two
//! children and a retention drop is a detach rather than a `DELETE`.
//! `fact_daily_campaign`, `fact_daily_mailbox` and `fact_daily_workspace` are
//! unpartitioned on purpose: their cardinality is bounded by campaigns and
//! mailboxes, not by messages, and partitioning a table with ten thousand rows
//! buys nothing and costs planning time on every dashboard load. All five carry
//! `fillfactor = 70` because the rollup's upserts are HOT updates.
//!
//! Two writes are not additive. [`recompute_lead_measures`] restates days in
//! place, and [`rebuild_days`] deletes the days that it then counts again.
//!
//! # A day is a day in the time zone of the workspace
//!
//! Every writer and every reader takes the zone from `workspace.timezone`.
//! `analytics_rollup_state.timezone` is the zone that the stored days have, so a
//! changed setting shows itself and [`rebuild_days`] runs.
//!
//! # The event → measure contract
//!
//! The rollup reads `message_event.kind`, `classified_as`, `provider_bucket`
//! and, for a `bounced` event, the authoritative class from the `bounce` row it
//! correlates to. Two failure sub-classes are carried on `message_event.meta`
//! because no other table holds them at event granularity:
//!
//! | measure | source |
//! | --- | --- |
//! | `accepted` | A `sent` event with an accepted `send_attempt`. The fenced send confirms acceptance while the attempt is still open. |
//! | `throttle` | `kind = 'deferred'` and `meta->>'failure_class' = 'throttle'` |
//! | `tls_fail` | `kind = 'failed'` and `meta->>'failure_class' = 'tls'` |
//! | `block` | a `bounce` classed `policy`/`reputation`/`content`, or `kind = 'failed'` with `meta->>'failure_class' = 'block'` |
//!
//! An event whose `meta` omits `failure_class` still counts in `deferred` or in
//! the bounce taxonomy; it simply does not refine into the sub-measure.
//! Under-counting a sub-class is recoverable. Guessing one is not.
//!
//! # The `AssertSqlSafe` audit, written once
//!
//! Six reads and one delete in this module build their SQL with [`format!`]. The audit
//! `sqlx::AssertSqlSafe` asks for: **every** interpolated fragment is a
//! compile-time constant of this module — [`summed_columns`] and
//! [`widened_columns`] map over the `MEASURE_COLUMNS` literal, and the scope
//! predicates in [`measure_rule_window`] and [`segment_totals`] are `match` arms
//! over a Rust enum. [`rebuild_days`] names tables from a literal list. No caller-supplied value ever reaches the string; every
//! caller-supplied value is a `.bind()`. The reason the columns are generated at
//! all is that twenty-three measure names repeated across six projections is
//! twenty-three chances to drop one silently.
//!
//! Warmup traffic never enters `message_event`. [`recompute_lead_measures`]
//! counts `warmup_attempted` and `warmup_accepted` from `warmup_delivery`.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use sqlx::types::JsonValue;
use tp_domain::ids::{
    CampaignId, DomainId, IncidentId, LeadId, MailboxId, ProtectionRuleId, ScheduledSendId,
    WorkspaceId,
};
use uuid::Uuid;

use crate::error::DbError;

/// The sentinel the fact tables use for "no campaign" / "no variant".
///
/// `fact_daily`'s primary key includes `campaign_id` and `variant_id`, and a
/// nullable column cannot carry a useful primary key, so the schema defaults
/// both to the nil uuid. Reads must use the same sentinel or they silently miss
/// every non-campaign row.
pub const NIL_UUID: Uuid = Uuid::nil();

/// The `step_index` sentinel for "not a campaign step".
pub const NO_STEP: i16 = -1;

// ── measures ────────────────────────────────────────────────────────────────

/// Every additive counter a fact row carries, summed over some window.
///
/// One struct for all five grains: the columns are identical by construction
/// (`0141_analytics_facts.sql`), and a per-grain struct would be five places to
/// forget a column.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct Measures {
    /// Transmissions handed to a transport.
    pub attempted: i64,
    /// Transmissions a receiver accepted.
    pub accepted: i64,
    /// 4.x.x soft failures.
    pub deferred: i64,
    /// Warmup transmissions. Owned by the warmup package, never by the rollup.
    pub warmup_attempted: i64,
    /// Warmup acceptances. Likewise.
    pub warmup_accepted: i64,
    /// Permanent recipient failures.
    pub hard_bounce: i64,
    /// Transient recipient failures.
    pub soft_bounce: i64,
    /// Policy, reputation and content rejections.
    pub block: i64,
    /// Rate-limit responses. A capacity signal, not a bounce.
    pub throttle: i64,
    /// TLS negotiation failures.
    pub tls_fail: i64,
    /// Spam complaints, where a feedback loop exists.
    pub complaint: i64,
    /// Unsubscribes.
    pub unsub: i64,
    /// Opens attributed to a proxy, a scanner or Apple MPP.
    pub opens_proxy: i64,
    /// Opens we could not classify either way.
    pub opens_unclassified: i64,
    /// Opens that survived classification.
    pub opens_human: i64,
    /// Clicks that survived classification.
    pub clicks: i64,
    /// Clicks attributed to a scanner.
    pub clicks_scanner: i64,
    /// Leads whose first contact fell in the window.
    pub leads_contacted: i64,
    /// Leads whose first reply fell in the window.
    pub leads_replied: i64,
    /// Leads whose first reply was an auto-response.
    pub leads_auto_replied: i64,
    /// Leads whose first positive reply fell in the window.
    pub leads_positive: i64,
    /// Deals created in the window.
    pub opportunities: i64,
    /// Their value, in minor units.
    pub opportunity_value_cents: i64,
}

impl Measures {
    /// Add another window's counters to this one.
    ///
    /// `saturating_add` rather than `+`: `overflow-checks` is on in release, and
    /// a dashboard that panics on an absurd counter is worse than one that pins.
    #[must_use]
    pub const fn plus(mut self, other: &Self) -> Self {
        self.attempted = self.attempted.saturating_add(other.attempted);
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.deferred = self.deferred.saturating_add(other.deferred);
        self.warmup_attempted = self.warmup_attempted.saturating_add(other.warmup_attempted);
        self.warmup_accepted = self.warmup_accepted.saturating_add(other.warmup_accepted);
        self.hard_bounce = self.hard_bounce.saturating_add(other.hard_bounce);
        self.soft_bounce = self.soft_bounce.saturating_add(other.soft_bounce);
        self.block = self.block.saturating_add(other.block);
        self.throttle = self.throttle.saturating_add(other.throttle);
        self.tls_fail = self.tls_fail.saturating_add(other.tls_fail);
        self.complaint = self.complaint.saturating_add(other.complaint);
        self.unsub = self.unsub.saturating_add(other.unsub);
        self.opens_proxy = self.opens_proxy.saturating_add(other.opens_proxy);
        self.opens_unclassified = self
            .opens_unclassified
            .saturating_add(other.opens_unclassified);
        self.opens_human = self.opens_human.saturating_add(other.opens_human);
        self.clicks = self.clicks.saturating_add(other.clicks);
        self.clicks_scanner = self.clicks_scanner.saturating_add(other.clicks_scanner);
        self.leads_contacted = self.leads_contacted.saturating_add(other.leads_contacted);
        self.leads_replied = self.leads_replied.saturating_add(other.leads_replied);
        self.leads_auto_replied = self
            .leads_auto_replied
            .saturating_add(other.leads_auto_replied);
        self.leads_positive = self.leads_positive.saturating_add(other.leads_positive);
        self.opportunities = self.opportunities.saturating_add(other.opportunities);
        self.opportunity_value_cents = self
            .opportunity_value_cents
            .saturating_add(other.opportunity_value_cents);
        self
    }

    /// Total opens, however classified. Never a rate on its own.
    #[must_use]
    pub const fn opens_total(&self) -> i64 {
        self.opens_proxy
            .saturating_add(self.opens_unclassified)
            .saturating_add(self.opens_human)
    }

    /// Hard bounces plus policy/reputation/content blocks.
    ///
    /// Soft bounces are **not** here: design-api.md §4.20 defines bounce rate as
    /// hard + policy over sends, and a soft bounce that later delivers would
    /// otherwise be counted as a failure forever.
    #[must_use]
    pub const fn bounces_counted(&self) -> i64 {
        self.hard_bounce.saturating_add(self.block)
    }
}

/// The measure columns, in the order [`Measures`] declares them.
const MEASURE_COLUMNS: &str = "attempted, accepted, deferred, warmup_attempted, warmup_accepted, \
     hard_bounce, soft_bounce, block, throttle, tls_fail, complaint, unsub, \
     opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner, \
     leads_contacted, leads_replied, leads_auto_replied, leads_positive, \
     opportunities, opportunity_value_cents";

/// The measure columns wrapped in `coalesce(sum(…), 0)::bigint`, aliased back to
/// their own names so [`Measures`]'s `FromRow` keeps working.
fn summed_columns() -> String {
    MEASURE_COLUMNS
        .split(',')
        .map(str::trim)
        .map(|column| format!("coalesce(sum({column}), 0)::bigint as {column}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The measure columns widened to `bigint`, for a row-per-day read.
fn widened_columns() -> String {
    MEASURE_COLUMNS
        .split(',')
        .map(str::trim)
        .map(|column| format!("{column}::bigint as {column}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// One day of a series.
#[derive(Debug, Clone, Copy, sqlx::FromRow, serde::Serialize)]
pub struct DailyMeasures {
    /// The local day the counters were bucketed into.
    pub day: NaiveDate,
    /// The counters.
    #[sqlx(flatten)]
    pub measures: Measures,
}

/// One segment of a decomposition: a campaign, a mailbox, or a step/variant.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SegmentMeasures {
    /// The segment's identity, as a uuid where the dimension has one.
    pub segment_id: Uuid,
    /// A secondary key: `step_index` for the step dimension, else `-1`.
    pub segment_index: i16,
    /// The counters.
    #[sqlx(flatten)]
    pub measures: Measures,
}

/// Which dimension a decomposition is computed over.
///
/// One at a time, never mixed: the rate/mix identity only balances within a
/// single partition of the volume (design-ux-flows.md §2.10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dimension {
    /// By campaign.
    Campaign,
    /// By sending mailbox.
    Mailbox,
    /// By sequence step and variant.
    StepVariant,
}

impl Dimension {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Campaign => "campaign",
            Self::Mailbox => "mailbox",
            Self::StepVariant => "step_variant",
        }
    }

    /// Parse a wire name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "campaign" => Some(Self::Campaign),
            "mailbox" => Some(Self::Mailbox),
            "step_variant" => Some(Self::StepVariant),
            _ => None,
        }
    }
}

// ── aggregate reads ─────────────────────────────────────────────────────────

/// Workspace totals for `[from, to]` inclusive.
pub async fn workspace_totals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Measures, DbError> {
    let sql = format!(
        "select {sums} from fact_daily_workspace \
         where workspace_id = $1 and day >= $2 and day <= $3",
        sums = summed_columns()
    );
    let row = sqlx::query_as::<_, Measures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_one(conn)
        .await?;
    Ok(row)
}

/// The workspace's daily series, ascending.
pub async fn workspace_daily(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<DailyMeasures>, DbError> {
    let sql = format!(
        "select day, {columns} from fact_daily_workspace \
         where workspace_id = $1 and day >= $2 and day <= $3 order by day",
        columns = widened_columns()
    );
    let rows = sqlx::query_as::<_, DailyMeasures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// One campaign's totals.
pub async fn campaign_totals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Measures, DbError> {
    let sql = format!(
        "select {sums} from fact_daily_campaign \
         where workspace_id = $1 and campaign_id = $2 and day >= $3 and day <= $4",
        sums = summed_columns()
    );
    let row = sqlx::query_as::<_, Measures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_one(conn)
        .await?;
    Ok(row)
}

/// One campaign's daily series, ascending.
pub async fn campaign_daily(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<DailyMeasures>, DbError> {
    let sql = format!(
        "select day, {columns} from fact_daily_campaign \
         where workspace_id = $1 and campaign_id = $2 and day >= $3 and day <= $4 order by day",
        columns = widened_columns()
    );
    let rows = sqlx::query_as::<_, DailyMeasures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// One mailbox's totals.
pub async fn mailbox_totals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Measures, DbError> {
    let sql = format!(
        "select {sums} from fact_daily_mailbox \
         where workspace_id = $1 and mailbox_id = $2 and day >= $3 and day <= $4",
        sums = summed_columns()
    );
    let row = sqlx::query_as::<_, Measures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_one(conn)
        .await?;
    Ok(row)
}

/// One mailbox's daily series, ascending.
pub async fn mailbox_daily(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<DailyMeasures>, DbError> {
    let sql = format!(
        "select day, {columns} from fact_daily_mailbox \
         where workspace_id = $1 and mailbox_id = $2 and day >= $3 and day <= $4 order by day",
        columns = widened_columns()
    );
    let rows = sqlx::query_as::<_, DailyMeasures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(mailbox.as_uuid())
        .bind(from)
        .bind(to)
        .fetch_all(conn)
        .await?;
    Ok(rows)
}

/// Totals broken down by one dimension, for the movers table.
///
/// `campaign` narrows the step/variant dimension to one campaign; the other two
/// dimensions ignore it.
pub async fn segment_totals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    dimension: Dimension,
    campaign: Option<CampaignId>,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<SegmentMeasures>, DbError> {
    let sums = summed_columns();
    let sql = match dimension {
        Dimension::Campaign => format!(
            "select campaign_id as segment_id, (-1)::smallint as segment_index, {sums} \
             from fact_daily_campaign \
             where workspace_id = $1 and day >= $2 and day <= $3 \
             group by campaign_id"
        ),
        Dimension::Mailbox => format!(
            "select mailbox_id as segment_id, (-1)::smallint as segment_index, {sums} \
             from fact_daily_mailbox \
             where workspace_id = $1 and day >= $2 and day <= $3 \
             group by mailbox_id"
        ),
        Dimension::StepVariant => format!(
            "select variant_id as segment_id, step_index as segment_index, {sums} \
             from fact_daily \
             where workspace_id = $1 and day >= $2 and day <= $3 \
               and ($4::uuid is null or campaign_id = $4) \
             group by variant_id, step_index"
        ),
    };

    let mut query = sqlx::query_as::<_, SegmentMeasures>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(from)
        .bind(to);
    if matches!(dimension, Dimension::StepVariant) {
        query = query.bind(campaign.map(|id| id.as_uuid()));
    }
    let rows = query.fetch_all(conn).await?;
    Ok(rows)
}

// ── the rollup ──────────────────────────────────────────────────────────────

/// The health of the rollup for one workspace.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RollupState {
    /// Events counted since the row was created.
    pub rows_processed: i64,
    /// Batches run.
    pub batches: i64,
    /// The last successful batch.
    pub last_success_at: Option<DateTime<Utc>>,
    /// How long the oldest event of the last batch waited, in seconds.
    pub last_lag_seconds: Option<i32>,
}

/// The time zone of a workspace, and the zone that its stored days have.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ReportingZone {
    /// The setting of the workspace.
    pub wanted: String,
    /// The zone of the stored days. `None` before the first count.
    pub built: Option<String>,
}

impl ReportingZone {
    /// Do the stored days need a new count?
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.built.as_ref() != Some(&self.wanted)
    }
}

/// What one rollup batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchReport {
    /// Events consumed.
    pub rows: i64,
    /// Distinct local days touched.
    pub days: i64,
    /// How long the oldest event of the batch waited, in seconds.
    pub lag_seconds: Option<i64>,
}

impl BatchReport {
    /// Did the batch find anything?
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rows == 0
    }
}

/// Take the per-workspace rollup lock for the rest of this transaction.
///
/// `false` means another worker is already rolling this workspace up. That is a
/// normal outcome, not an error: the rollup tick runs on every node. The lock is
/// transaction-scoped, so a worker that dies releases it at `ROLLBACK` without
/// anybody having to notice.
pub async fn try_rollup_lock(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<bool, DbError> {
    let got: (bool,) = sqlx::query_as(
        "select pg_try_advisory_xact_lock(hashtext('tp_analytics_rollup'), hashtext($1::text))",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(got.0)
}

/// Read the rollup state **without creating it**.
///
/// [`rollup_state`] below is an upsert, which is right for the rollup and for an
/// authenticated dashboard read but wrong for `public::share`: that path is a
/// read-only report served to an anonymous caller, and an `INSERT … ON CONFLICT`
/// per request turns a scanner into a stream of row locks on a table the caller
/// has no business writing to.
///
/// `None` means the rollup has never run for this workspace. The caller must
/// say so rather than substituting a lag of zero — "we have not measured the
/// freshness" and "the data is fresh" are different claims and only one of them
/// is true.
pub async fn rollup_state_if_present(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<RollupState>, DbError> {
    sqlx::query_as::<_, RollupState>(
        "select rows_processed, batches, last_success_at, last_lag_seconds \
           from analytics_rollup_state \
          where workspace_id = $1 and source = 'message_event'",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Read the rollup state, creating it if there is none.
///
/// Writes. See [`rollup_state_if_present`] for the read-only variant and why the
/// public share reader needs it.
pub async fn rollup_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<RollupState, DbError> {
    let row = sqlx::query_as::<_, RollupState>(
        "insert into analytics_rollup_state (workspace_id, source) values ($1, 'message_event') \
         on conflict (workspace_id, source) do update set workspace_id = excluded.workspace_id \
         returning rows_processed, batches, last_success_at, last_lag_seconds",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(row)
}

/// The zone that the days of this workspace must have, and the zone they have.
///
/// `None` when the workspace does not exist.
pub async fn reporting_zone(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<ReportingZone>, DbError> {
    sqlx::query_as::<_, ReportingZone>(
        "select w.timezone as wanted, s.timezone as built \
           from workspace w \
           left join analytics_rollup_state s \
             on s.workspace_id = w.id and s.source = 'message_event' \
          where w.id = $1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The next page of workspace ids for an instance-wide sweep, keyset-ordered.
///
/// Deliberately **not** "workspaces with pending events". A predicate over
/// `message_event` would have to read another tenant's partitioned event table
/// from an unscoped connection, and the schema's tenant policies have no
/// `tp_is_system()` escape — so such a query is either empty or a hole. This
/// returns identifiers only; the caller re-enters each one under
/// `WorkspaceScope::system_for(workspace)` and decides there, with the
/// workspace's own queue in view, whether there is anything to do. A
/// workspace with nothing pending costs one index probe.
///
/// # This is the door every sweep has to come through
///
/// `workspace` carries a `tp_is_system()` policy arm (`workspace_system_read`,
/// 0001). Almost nothing else does: a table whose only policy is
/// `workspace_id = tp_current_workspace()` matches **nothing** under a bare
/// `WorkspaceScope::system()`, because that scope leaves `app.workspace_id`
/// empty and `<not null> = null` is `null`, never true. So a sweep cannot read
/// tenant rows instance-wide at all as `outhey_app` — it enumerates here and
/// descends. Callers, all of which used to read their table instance-wide and
/// silently got zero rows:
///
/// * `jobs::usage_rollup` — the metering rollup (the original caller) and the
///   credit-reservation sweep;
/// * `jobs::campaign_plan` — `campaign::active_ids` and `draining_ids`;
/// * `jobs::warmup_send` — `warmup::enabled_mailboxes`;
/// * `scheduler::mailbox_sync` — the due-folder claim.
///
/// The alternative — giving each of those tables its own `tp_is_system()` arm —
/// was considered and rejected: it would let any system-scope connection read
/// every tenant's campaigns, mailboxes and files, which is the isolation the
/// scope exists to keep.
///
/// # `after` is not optional in practice — call [`crate::repo::sweep::next_page`]
///
/// This is the raw keyset read: it returns "the `limit` live workspaces after
/// `after`", and every one of its callers passed `after = None`. Because
/// workspace ids are UUIDv7 and sort oldest-first, that is the same page on
/// every tick for the life of the instance, and the estate past `limit` was
/// never swept by anything. `repo::sweep` owns the cursor that makes successive
/// pages advance and wrap; this function stays as the single statement both it
/// and the schema tests can point at. `limit` is clamped to
/// [`crate::repo::sweep::WORKSPACES_PER_SWEEP`], so a caller that invents its
/// own larger ceiling gets the shared one rather than a page it cannot detect
/// the end of.
///
/// # `deleted_at is null` is load-bearing for the callers, not for the sweep
///
/// A deleted workspace is skipped. The four sweeps listed above previously had
/// no workspace-level predicate at all — they could not have one, being
/// instance-wide — so this is a real change in what they visit and not only an
/// RLS repair: a soft-deleted workspace's campaigns stop being ticked, its
/// folders stop being polled and its warmup stops being planned. That is the
/// intended behaviour and matches every descent already in the tree, but it is
/// a change, and a reader comparing before and after should see it stated.
///
// outhey:cross-tenant-ok scheduler sweep: identifiers only. `workspace` is
// the one table a bare system scope may read, and every subsequent read runs
// inside a scoped transaction for one workspace.
pub async fn workspace_ids_after(
    conn: &mut PgConnection,
    after: Option<WorkspaceId>,
    limit: i64,
) -> Result<Vec<WorkspaceId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "select id from workspace \
          where deleted_at is null and ($1::uuid is null or id > $1) \
          order by id limit $2",
    )
    .bind(after.map(|id| id.as_uuid()))
    .bind(limit.clamp(1, crate::repo::sweep::WORKSPACES_PER_SWEEP))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| WorkspaceId::from_uuid(id))
        .collect())
}

/// Whether this workspace has events that the rollup has not counted.
pub async fn has_pending_events(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<bool, DbError> {
    let row: (bool,) = sqlx::query_as(
        "select exists (select 1 from rollup_pending_event where workspace_id = $1)",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(row.0)
}

/// One additive batch of the fine rollup.
///
/// Takes at most `batch_size` events from `rollup_pending_event`, aggregates
/// them at four grains and applies them with additive `ON CONFLICT DO UPDATE`.
/// The days it touched are enqueued in `rollup_dirty_day` so the per-day pass can
/// restate the once-only lead measures.
///
/// The trigger on `message_event` queues each event in the transaction that
/// writes it. An event that commits late is therefore late here and never lost,
/// and its `occurred_at` may lie in the past.
///
/// **Must be called inside a transaction that already holds
/// [`try_rollup_lock`]**, or two workers wait for each other. `timezone` is the
/// IANA zone the local day is computed in.
///
/// It is one statement on purpose. Five separate upserts would be five chances
/// for a partial batch to commit, and a fact table that is half a batch ahead of
/// its queue cannot be repaired without recomputing from zero.
pub async fn rollup_batch(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    timezone: &str,
    batch_size: i64,
    now: DateTime<Utc>,
) -> Result<BatchReport, DbError> {
    let row: (i64, i64, Option<i64>) = sqlx::query_as(ROLLUP_BATCH_SQL)
        .bind(workspace.as_uuid())
        .bind(timezone)
        .bind(batch_size)
        .bind(now)
        .fetch_one(conn)
        .await?;

    Ok(BatchReport {
        rows: row.0,
        days: row.1,
        lag_seconds: row.2,
    })
}

/// The one statement the fine pass runs.
///
/// `$1` workspace · `$2` IANA zone · `$3` batch size · `$4` the batch clock.
///
/// The queue is empty most of the time, so its statistics say nothing about a
/// burst. Rows are deleted by `ctid`, because a join would then compare each
/// taken row with the whole queue. Only the holder of the lock deletes here, so
/// no `ctid` changes in between.
const ROLLUP_BATCH_SQL: &str = "
with taken as (
    delete from rollup_pending_event
     where ctid = any (array(select ctid
                               from rollup_pending_event
                              where workspace_id = $1
                              order by occurred_at, event_id
                              limit $3))
    returning occurred_at, event_id, queued_at, days_only
),
batch as materialized (
    select e.occurred_at,
           t.days_only,
           e.kind,
           e.lead_id,
           case when e.kind = 'sent' then tp_analytics_transmission(
               e.workspace_id, e.send_attempt_id, e.scheduled_send_id, e.occurred_at, e.id
           ) end as transmission,
           e.classified_as,
           e.scheduled_send_id,
           coalesce(e.campaign_id, '00000000-0000-0000-0000-000000000000'::uuid) as campaign_id,
           coalesce(e.step_index, -1)::smallint                                  as step_index,
           coalesce(e.variant_id, '00000000-0000-0000-0000-000000000000'::uuid)  as variant_id,
           coalesce(e.mailbox_id, '00000000-0000-0000-0000-000000000000'::uuid)  as mailbox_id,
           e.provider_bucket,
           (e.occurred_at at time zone $2)::date                                 as day,
           e.meta->>'failure_class'                                              as failure_class,
           case when e.kind = 'bounced' then coalesce((
                select b.class::text
                  from bounce b
                 where b.workspace_id = $1
                   and b.scheduled_send_id = e.scheduled_send_id
                   and b.dsn_action is distinct from 'delayed'
                 order by b.occurred_at desc
                 limit 1), 'unknown') end                                        as bounce_class
      from taken t
      join message_event e
        on e.workspace_id = $1 and e.occurred_at = t.occurred_at and e.id = t.event_id
),
first_contacts as (
    update campaign_lead cl set first_contacted_at = sent.first_at
      from (select campaign_id, lead_id, min(occurred_at) as first_at
              from batch where transmission = 'accepted' and lead_id is not null
             group by campaign_id, lead_id) sent
     where cl.workspace_id = $1 and cl.campaign_id = sent.campaign_id
       and cl.lead_id = sent.lead_id and cl.first_contacted_at is null
),
lead_activity as (
    update lead l
       set sent_count         = l.sent_count + a.sent,
           bounce_count       = l.bounce_count + a.bounced,
           open_count         = l.open_count + a.opened,
           click_count        = l.click_count + a.clicked,
           first_contacted_at = least(l.first_contacted_at, a.first_sent),
           last_contacted_at  = greatest(l.last_contacted_at, a.last_sent),
           last_engaged_at    = greatest(l.last_engaged_at, a.last_seen)
      from (select lead_id,
                   count(*) filter (where transmission = 'accepted')::int as sent,
                   count(*) filter (where kind = 'bounced')::int          as bounced,
                   count(*) filter (where kind = 'opened' and person)::int  as opened,
                   count(*) filter (where kind = 'clicked' and person)::int as clicked,
                   min(occurred_at) filter (where transmission = 'accepted') as first_sent,
                   max(occurred_at) filter (where transmission = 'accepted') as last_sent,
                   max(occurred_at) filter (where kind in ('opened','clicked') and person) as last_seen
              from (select *, classified_as is null or classified_as in ('human','unknown') as person
                      from batch where lead_id is not null and not days_only) e
             group by lead_id) a
     where l.workspace_id = $1 and l.id = a.lead_id
       and a.sent + a.bounced + a.opened + a.clicked > 0
),
measured as (
    select day, campaign_id, step_index, variant_id, provider_bucket, mailbox_id,
           count(*) filter (where kind = 'sent')::int      as attempted,
           count(*) filter (where transmission = 'accepted')::int as accepted,
           count(*) filter (where kind = 'deferred')::int  as deferred,
           count(*) filter (where bounce_class = 'hard')::int as hard_bounce,
           count(*) filter (where bounce_class = 'soft')::int as soft_bounce,
           count(*) filter (where bounce_class in ('policy','reputation','content')
                               or (kind = 'failed' and failure_class = 'block'))::int as block,
           count(*) filter (where kind = 'deferred'
                              and failure_class = 'throttle')::int as throttle,
           count(*) filter (where kind = 'failed'
                              and failure_class = 'tls')::int      as tls_fail,
           count(*) filter (where kind = 'complained')::int   as complaint,
           count(*) filter (where kind = 'unsubscribed')::int as unsub,
           count(*) filter (where kind = 'opened'
                              and classified_as in ('mpp','machine'))::int as opens_proxy,
           count(*) filter (where kind = 'opened'
                              and (classified_as is null
                                   or classified_as = 'unknown'))::int     as opens_unclassified,
           count(*) filter (where kind = 'opened'
                              and classified_as = 'human')::int            as opens_human,
           count(*) filter (where kind = 'clicked'
                              and (classified_as is null
                                   or classified_as in ('human','unknown')))::int as clicks,
           count(*) filter (where kind = 'clicked'
                              and classified_as in ('mpp','machine'))::int  as clicks_scanner
      from batch
     where transmission is distinct from 'duplicate'
     group by day, campaign_id, step_index, variant_id, provider_bucket, mailbox_id
),
fine as (
    insert into fact_daily as f
        (workspace_id, day, campaign_id, step_index, variant_id, provider_bucket,
         attempted, accepted, deferred, hard_bounce, soft_bounce, block, throttle, tls_fail,
         complaint, unsub, opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner,
         updated_at)
    select $1, day, campaign_id, step_index, variant_id, provider_bucket,
           sum(attempted), sum(accepted), sum(deferred), sum(hard_bounce), sum(soft_bounce),
           sum(block), sum(throttle), sum(tls_fail), sum(complaint), sum(unsub),
           sum(opens_proxy), sum(opens_unclassified), sum(opens_human),
           sum(clicks), sum(clicks_scanner), $4
      from measured
     group by day, campaign_id, step_index, variant_id, provider_bucket
    on conflict (workspace_id, day, campaign_id, step_index, variant_id, provider_bucket)
    do update set attempted = f.attempted + excluded.attempted,
                  accepted = f.accepted + excluded.accepted,
                  deferred = f.deferred + excluded.deferred,
                  hard_bounce = f.hard_bounce + excluded.hard_bounce,
                  soft_bounce = f.soft_bounce + excluded.soft_bounce,
                  block = f.block + excluded.block,
                  throttle = f.throttle + excluded.throttle,
                  tls_fail = f.tls_fail + excluded.tls_fail,
                  complaint = f.complaint + excluded.complaint,
                  unsub = f.unsub + excluded.unsub,
                  opens_proxy = f.opens_proxy + excluded.opens_proxy,
                  opens_unclassified = f.opens_unclassified + excluded.opens_unclassified,
                  opens_human = f.opens_human + excluded.opens_human,
                  clicks = f.clicks + excluded.clicks,
                  clicks_scanner = f.clicks_scanner + excluded.clicks_scanner,
                  updated_at = excluded.updated_at
    returning 1
),
by_campaign as (
    insert into fact_daily_campaign as f
        (workspace_id, day, campaign_id,
         attempted, accepted, deferred, hard_bounce, soft_bounce, block, throttle, tls_fail,
         complaint, unsub, opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner,
         updated_at)
    select $1, day, campaign_id,
           sum(attempted), sum(accepted), sum(deferred), sum(hard_bounce), sum(soft_bounce),
           sum(block), sum(throttle), sum(tls_fail), sum(complaint), sum(unsub),
           sum(opens_proxy), sum(opens_unclassified), sum(opens_human),
           sum(clicks), sum(clicks_scanner), $4
      from measured
     group by day, campaign_id
    on conflict (workspace_id, day, campaign_id)
    do update set attempted = f.attempted + excluded.attempted,
                  accepted = f.accepted + excluded.accepted,
                  deferred = f.deferred + excluded.deferred,
                  hard_bounce = f.hard_bounce + excluded.hard_bounce,
                  soft_bounce = f.soft_bounce + excluded.soft_bounce,
                  block = f.block + excluded.block,
                  throttle = f.throttle + excluded.throttle,
                  tls_fail = f.tls_fail + excluded.tls_fail,
                  complaint = f.complaint + excluded.complaint,
                  unsub = f.unsub + excluded.unsub,
                  opens_proxy = f.opens_proxy + excluded.opens_proxy,
                  opens_unclassified = f.opens_unclassified + excluded.opens_unclassified,
                  opens_human = f.opens_human + excluded.opens_human,
                  clicks = f.clicks + excluded.clicks,
                  clicks_scanner = f.clicks_scanner + excluded.clicks_scanner,
                  updated_at = excluded.updated_at
    returning 1
),
by_mailbox as (
    insert into fact_daily_mailbox as f
        (workspace_id, day, mailbox_id,
         attempted, accepted, deferred, hard_bounce, soft_bounce, block, throttle, tls_fail,
         complaint, unsub, opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner,
         updated_at)
    select $1, day, mailbox_id,
           sum(attempted), sum(accepted), sum(deferred), sum(hard_bounce), sum(soft_bounce),
           sum(block), sum(throttle), sum(tls_fail), sum(complaint), sum(unsub),
           sum(opens_proxy), sum(opens_unclassified), sum(opens_human),
           sum(clicks), sum(clicks_scanner), $4
      from measured
     where mailbox_id <> '00000000-0000-0000-0000-000000000000'::uuid
     group by day, mailbox_id
    on conflict (workspace_id, day, mailbox_id)
    do update set attempted = f.attempted + excluded.attempted,
                  accepted = f.accepted + excluded.accepted,
                  deferred = f.deferred + excluded.deferred,
                  hard_bounce = f.hard_bounce + excluded.hard_bounce,
                  soft_bounce = f.soft_bounce + excluded.soft_bounce,
                  block = f.block + excluded.block,
                  throttle = f.throttle + excluded.throttle,
                  tls_fail = f.tls_fail + excluded.tls_fail,
                  complaint = f.complaint + excluded.complaint,
                  unsub = f.unsub + excluded.unsub,
                  opens_proxy = f.opens_proxy + excluded.opens_proxy,
                  opens_unclassified = f.opens_unclassified + excluded.opens_unclassified,
                  opens_human = f.opens_human + excluded.opens_human,
                  clicks = f.clicks + excluded.clicks,
                  clicks_scanner = f.clicks_scanner + excluded.clicks_scanner,
                  updated_at = excluded.updated_at
    returning 1
),
by_mailbox_campaign as (
    insert into fact_daily_mailbox_campaign as f
        (workspace_id, day, mailbox_id, campaign_id, provider_bucket,
         attempted, accepted, deferred, hard_bounce, soft_bounce, block, throttle, tls_fail,
         complaint, unsub, opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner,
         updated_at)
    select $1, day, mailbox_id, campaign_id, provider_bucket,
           sum(attempted), sum(accepted), sum(deferred), sum(hard_bounce), sum(soft_bounce),
           sum(block), sum(throttle), sum(tls_fail), sum(complaint), sum(unsub),
           sum(opens_proxy), sum(opens_unclassified), sum(opens_human),
           sum(clicks), sum(clicks_scanner), $4
      from measured
     where mailbox_id <> '00000000-0000-0000-0000-000000000000'::uuid
     group by day, mailbox_id, campaign_id, provider_bucket
    on conflict (workspace_id, day, mailbox_id, campaign_id, provider_bucket)
    do update set attempted = f.attempted + excluded.attempted,
                  accepted = f.accepted + excluded.accepted,
                  deferred = f.deferred + excluded.deferred,
                  hard_bounce = f.hard_bounce + excluded.hard_bounce,
                  soft_bounce = f.soft_bounce + excluded.soft_bounce,
                  block = f.block + excluded.block,
                  throttle = f.throttle + excluded.throttle,
                  tls_fail = f.tls_fail + excluded.tls_fail,
                  complaint = f.complaint + excluded.complaint,
                  unsub = f.unsub + excluded.unsub,
                  opens_proxy = f.opens_proxy + excluded.opens_proxy,
                  opens_unclassified = f.opens_unclassified + excluded.opens_unclassified,
                  opens_human = f.opens_human + excluded.opens_human,
                  clicks = f.clicks + excluded.clicks,
                  clicks_scanner = f.clicks_scanner + excluded.clicks_scanner,
                  updated_at = excluded.updated_at
    returning 1
),
by_workspace as (
    insert into fact_daily_workspace as f
        (workspace_id, day,
         attempted, accepted, deferred, hard_bounce, soft_bounce, block, throttle, tls_fail,
         complaint, unsub, opens_proxy, opens_unclassified, opens_human, clicks, clicks_scanner,
         updated_at)
    select $1, day,
           sum(attempted), sum(accepted), sum(deferred), sum(hard_bounce), sum(soft_bounce),
           sum(block), sum(throttle), sum(tls_fail), sum(complaint), sum(unsub),
           sum(opens_proxy), sum(opens_unclassified), sum(opens_human),
           sum(clicks), sum(clicks_scanner), $4
      from measured
     group by day
    on conflict (workspace_id, day)
    do update set attempted = f.attempted + excluded.attempted,
                  accepted = f.accepted + excluded.accepted,
                  deferred = f.deferred + excluded.deferred,
                  hard_bounce = f.hard_bounce + excluded.hard_bounce,
                  soft_bounce = f.soft_bounce + excluded.soft_bounce,
                  block = f.block + excluded.block,
                  throttle = f.throttle + excluded.throttle,
                  tls_fail = f.tls_fail + excluded.tls_fail,
                  complaint = f.complaint + excluded.complaint,
                  unsub = f.unsub + excluded.unsub,
                  opens_proxy = f.opens_proxy + excluded.opens_proxy,
                  opens_unclassified = f.opens_unclassified + excluded.opens_unclassified,
                  opens_human = f.opens_human + excluded.opens_human,
                  clicks = f.clicks + excluded.clicks,
                  clicks_scanner = f.clicks_scanner + excluded.clicks_scanner,
                  updated_at = excluded.updated_at
    returning 1
),
dirty as (
    insert into rollup_dirty_day (workspace_id, day, marked_at, reason)
    select distinct $1, day, $4, 'late_event' from measured
    on conflict (workspace_id, day)
    do update set processed_at = null, marked_at = excluded.marked_at
    returning 1
),
progress as (
    select count(*)::bigint                                            as rows,
           (count(*) filter (where not days_only))::bigint             as fresh,
           greatest(0, extract(epoch from ($4 - min(queued_at))))::bigint as lag_seconds
      from taken
),
advanced as (
    update analytics_rollup_state s
       set last_success_at  = $4,
           last_lag_seconds = coalesce(p.lag_seconds::int, s.last_lag_seconds),
           batches          = s.batches + 1,
           rows_processed   = s.rows_processed + p.fresh,
           last_error       = null,
           updated_at       = $4
      from progress p
     where s.workspace_id = $1 and s.source = 'message_event'
    returning 1
)
select p.rows,
       (select count(distinct day)::bigint from measured) as days,
       p.lag_seconds
  from progress p
";

/// Record a failed batch.
pub async fn record_rollup_error(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    error: &JsonValue,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update analytics_rollup_state set last_error = $2, updated_at = $3 \
         where workspace_id = $1 and source = 'message_event'",
    )
    .bind(workspace.as_uuid())
    .bind(error)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Take the oldest days that need [`recompute_lead_measures`].
///
/// The flag goes down before the count starts. A change that commits in between
/// puts it up again, so the count that missed the change is not the last one. A
/// day whose writer has not committed yet waits for the next pass.
pub async fn take_dirty_days(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    limit: i64,
    now: DateTime<Utc>,
) -> Result<Vec<NaiveDate>, DbError> {
    let rows: Vec<(NaiveDate,)> = sqlx::query_as(
        "update rollup_dirty_day d set processed_at = $3 \
           from (select day from rollup_dirty_day \
                  where workspace_id = $1 and processed_at is null \
                  order by day limit $2 for update skip locked) next \
          where d.workspace_id = $1 and d.day = next.day \
         returning d.day",
    )
    .bind(workspace.as_uuid())
    .bind(limit)
    .bind(now)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(day,)| day).collect())
}

/// Mark a day dirty so the next pass restates it.
pub async fn mark_dirty_day(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    day: NaiveDate,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into rollup_dirty_day (workspace_id, day, marked_at, reason) \
         values ($1, $2, $3, $4) \
         on conflict (workspace_id, day) do update \
            set processed_at = null, marked_at = excluded.marked_at, reason = excluded.reason",
    )
    .bind(workspace.as_uuid())
    .bind(day)
    .bind(now)
    .bind(reason)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mark the day of an instant dirty, in the time zone of the workspace.
///
/// Replies, positive labels, deals and warmup emails write no `message_event`, so
/// the additive pass cannot see them. Each of their writers calls this or
/// [`mark_today_dirty`].
pub async fn mark_dirty_at(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into rollup_dirty_day (workspace_id, day, marked_at, reason) \
         select w.id, ($2 at time zone w.timezone)::date, now(), 'late_event' \
           from workspace w where w.id = $1 \
         on conflict (workspace_id, day) do update \
            set processed_at = null, marked_at = excluded.marked_at, reason = excluded.reason",
    )
    .bind(workspace.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Mark today dirty, by the clock of the database that stamps new rows.
pub async fn mark_today_dirty(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<(), DbError> {
    let (now,): (DateTime<Utc>,) = sqlx::query_as("select now()").fetch_one(&mut *conn).await?;
    mark_dirty_at(conn, workspace, now).await
}

/// Restate the measures of these days that no `message_event` carries.
///
/// This pass is idempotent and **not** additive, which is the whole reason it is
/// separate from [`rollup_batch`]. `leads_contacted`, `leads_replied` and
/// `leads_positive` come from `campaign_lead`'s once-only stamps,
/// `opportunities` from `deal` and the two warmup measures from
/// `warmup_delivery`. Each is a `SET`, not a `+=`, so running it twice is a no-op
/// rather than a doubling. The two passes touch disjoint column sets, which is
/// what lets them share a row without a lock protocol between them.
///
/// `leads_auto_replied` is deliberately left alone: `campaign_lead` carries no
/// once-only stamp for an auto-response, and inventing one here would produce a
/// number nobody could reconcile against the inbox.
pub async fn recompute_lead_measures(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    days: &[NaiveDate],
    timezone: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(LEAD_MEASURES_SQL)
        .bind(workspace.as_uuid())
        .bind(days)
        .bind(timezone)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// The one statement of [`recompute_lead_measures`].
///
/// `$1` workspace · `$2` days · `$3` IANA zone · `$4` the clock.
///
/// The rows that exist come in as zeros, so a count that falls to zero is written
/// too.
const LEAD_MEASURES_SQL: &str = "
with stamps as (
    select cl.campaign_id, (s.at at time zone $3)::date as day,
           count(*) filter (where s.kind = 'contacted') as contacted,
           count(*) filter (where s.kind = 'replied')   as replied,
           count(*) filter (where s.kind = 'positive')  as positive
      from campaign_lead cl
     cross join lateral (values ('contacted', cl.first_contacted_at),
                                ('replied',   cl.first_replied_at),
                                ('positive',  cl.first_positive_at)) s (kind, at)
     where cl.workspace_id = $1
       and (s.at at time zone $3)::date = any ($2)
     group by 1, 2
),
deals as (
    select coalesce(d.source_campaign_id,
                    '00000000-0000-0000-0000-000000000000'::uuid) as campaign_id,
           (d.created_at at time zone $3)::date     as day,
           count(*)                                 as opportunities,
           coalesce(sum(d.value_amount), 0)::bigint as cents
      from deal d
     where d.workspace_id = $1
       and (d.created_at at time zone $3)::date = any ($2)
     group by 1, 2
),
campaigns as (
    select campaign_id, day,
           sum(contacted)::int     as contacted,
           sum(replied)::int       as replied,
           sum(positive)::int      as positive,
           sum(opportunities)::int as opportunities,
           sum(cents)::bigint      as cents
      from (select campaign_id, day, contacted, replied, positive, 0 as opportunities, 0 as cents
              from stamps
             union all
            select campaign_id, day, 0, 0, 0, opportunities, cents from deals
             union all
            select campaign_id, day, 0, 0, 0, 0, 0
              from fact_daily_campaign where workspace_id = $1 and day = any ($2)) parts
     group by campaign_id, day
),
warmup as (
    select sender_id as mailbox_id, (sent_at at time zone $3)::date as day,
           count(*)::int                                as attempted,
           (count(*) filter (where status = 'sent'))::int as accepted
      from warmup_delivery
     where workspace_id = $1 and purpose in ('pair','reply')
       and status in ('sent','failed','unknown')
       and (sent_at at time zone $3)::date = any ($2)
     group by 1, 2
),
totals as (
    select day,
           sum(contacted)::int     as contacted,
           sum(replied)::int       as replied,
           sum(positive)::int      as positive,
           sum(opportunities)::int as opportunities,
           sum(cents)::bigint      as cents,
           sum(attempted)::int     as attempted,
           sum(accepted)::int      as accepted
      from (select day, contacted, replied, positive, opportunities, cents,
                   0 as attempted, 0 as accepted
              from campaigns
             union all
            select day, 0, 0, 0, 0, 0, attempted, accepted from warmup
             union all
            select day, 0, 0, 0, 0, 0, 0, 0
              from fact_daily_workspace where workspace_id = $1 and day = any ($2)) parts
     group by day
),
per_campaign as (
    insert into fact_daily_campaign
        (workspace_id, day, campaign_id, leads_contacted, leads_replied, leads_positive,
         opportunities, opportunity_value_cents, updated_at)
    select $1, day, campaign_id, contacted, replied, positive, opportunities, cents, $4
      from campaigns
    on conflict (workspace_id, day, campaign_id)
    do update set leads_contacted = excluded.leads_contacted,
                  leads_replied = excluded.leads_replied,
                  leads_positive = excluded.leads_positive,
                  opportunities = excluded.opportunities,
                  opportunity_value_cents = excluded.opportunity_value_cents,
                  updated_at = excluded.updated_at
),
per_mailbox as (
    insert into fact_daily_mailbox
        (workspace_id, day, mailbox_id, warmup_attempted, warmup_accepted, updated_at)
    select $1, day, mailbox_id, attempted, accepted, $4 from warmup
    on conflict (workspace_id, day, mailbox_id)
    do update set warmup_attempted = excluded.warmup_attempted,
                  warmup_accepted = excluded.warmup_accepted,
                  updated_at = excluded.updated_at
)
insert into fact_daily_workspace
    (workspace_id, day, leads_contacted, leads_replied, leads_positive, opportunities,
     opportunity_value_cents, warmup_attempted, warmup_accepted, updated_at)
select $1, day, contacted, replied, positive, opportunities, cents, attempted, accepted, $4
  from totals
on conflict (workspace_id, day)
do update set leads_contacted = excluded.leads_contacted,
              leads_replied = excluded.leads_replied,
              leads_positive = excluded.leads_positive,
              opportunities = excluded.opportunities,
              opportunity_value_cents = excluded.opportunity_value_cents,
              warmup_attempted = excluded.warmup_attempted,
              warmup_accepted = excluded.warmup_accepted,
              updated_at = excluded.updated_at";

/// Count all days of a workspace again, in its time zone.
///
/// Runs when [`ReportingZone::is_stale`], under [`try_rollup_lock`] and in one
/// transaction, so a reader sees the old days or the new days and never a part.
///
/// Retention deletes old events and keeps their daily numbers. Those days keep
/// the zone they have, because nothing is left to count. The first day with
/// events may be incomplete in that case, and stays too. In the new zone the
/// first counted event can fall on that day, so the state row remembers what the
/// next count must leave alone.
///
/// Returns how many days it counted.
pub async fn rebuild_days(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    timezone: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    rollup_state(conn, workspace).await?;
    // One pass over every retained event takes longer than a request may.
    sqlx::query("select set_config('statement_timeout', '20min', true)")
        .execute(&mut *conn)
        .await?;

    let (first_day, counted_from) = first_day_to_count(conn, workspace).await?;
    let mut counted = 0;
    if let Some(first_day) = first_day {
        for table in [
            "fact_daily",
            "fact_daily_campaign",
            "fact_daily_mailbox",
            "fact_daily_mailbox_campaign",
            "fact_daily_workspace",
        ] {
            let sql = format!("delete from {table} where workspace_id = $1 and day >= $2");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(workspace.as_uuid())
                .bind(first_day)
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query(
            "insert into rollup_pending_event (workspace_id, occurred_at, event_id, days_only) \
             select $1, occurred_at, id, true from message_event \
              where workspace_id = $1 and occurred_at >= $2 \
             on conflict do nothing",
        )
        .bind(workspace.as_uuid())
        .bind(counted_from)
        .execute(&mut *conn)
        .await?;
        rollup_batch(conn, workspace, timezone, i64::MAX, now).await?;
        mark_stamped_days(conn, workspace, first_day, timezone, now).await?;
        let days = take_dirty_days(conn, workspace, i64::MAX, now).await?;
        recompute_lead_measures(conn, workspace, &days, timezone, now).await?;
        counted = u64::try_from(days.len()).unwrap_or(u64::MAX);
    }

    sqlx::query(
        "update analytics_rollup_state \
            set timezone = $2, updated_at = $3, \
                kept_through = coalesce(nullif($4, date '0001-01-01') - 1, kept_through), \
                counted_from = $5 \
          where workspace_id = $1 and source = 'message_event'",
    )
    .bind(workspace.as_uuid())
    .bind(timezone)
    .bind(now)
    .bind(first_day)
    .bind(counted_from)
    .execute(conn)
    .await?;
    Ok(counted)
}

/// The first day that [`rebuild_days`] can count, and the first moment whose
/// events it counts. There is no day when retention has deleted every event.
///
/// The moment is not always the start of that day. Events before the stored
/// `counted_from` are in the kept days, and another zone can put them on this one.
async fn first_day_to_count(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<(Option<NaiveDate>, Option<DateTime<Utc>>), DbError> {
    sqlx::query_as(
        "with state as ( \
             select coalesce(timezone, 'UTC') as zone, kept_through, counted_from \
               from analytics_rollup_state \
              where workspace_id = $1 and source = 'message_event' \
         ), events as ( \
             select (min(occurred_at) at time zone (select zone from state))::date as first_day \
               from message_event where workspace_id = $1 \
         ), deleted as ( \
             select exists ( \
                    select 1 from fact_daily_workspace f, events \
                     where f.workspace_id = $1 \
                       and (events.first_day is null or f.day < events.first_day) \
                       and f.attempted + f.deferred + f.hard_bounce + f.soft_bounce + f.block \
                           + f.tls_fail + f.complaint + f.unsub + f.opens_proxy \
                           + f.opens_unclassified + f.opens_human + f.clicks \
                           + f.clicks_scanner > 0) as found \
         ), chosen as ( \
             select case when deleted.found and events.first_day is null then null \
                         when deleted.found or state.kept_through is not null \
                             then greatest(events.first_day, state.kept_through) + 1 \
                         else date '0001-01-01' end as day \
               from state, events, deleted \
         ) \
         select chosen.day, \
                greatest(chosen.day::timestamp at time zone state.zone, state.counted_from) \
           from chosen, state",
    )
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Mark each day on which a lead, a deal or a warmup email has a time stamp.
async fn mark_stamped_days(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    first_day: NaiveDate,
    timezone: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into rollup_dirty_day (workspace_id, day, marked_at, reason) \
         select distinct $1, (at at time zone $3)::date, $4, 'repair' \
           from (select s.at from campaign_lead cl \
                  cross join lateral (values (cl.first_contacted_at), (cl.first_replied_at), \
                                             (cl.first_positive_at)) s (at) \
                  where cl.workspace_id = $1 \
                  union all \
                 select created_at from deal where workspace_id = $1 \
                  union all \
                 select sent_at from warmup_delivery where workspace_id = $1) stamps \
          where (at at time zone $3)::date >= $2 \
         on conflict (workspace_id, day) do update \
            set processed_at = null, marked_at = excluded.marked_at",
    )
    .bind(workspace.as_uuid())
    .bind(first_day)
    .bind(timezone)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

// ── the metric registry ─────────────────────────────────────────────────────

/// One published metric definition.
///
/// `definition_hash` is what makes two screens comparable: a saved view, a
/// scheduled report and an export all embed it, so "we are looking at different
/// numbers" becomes a hash mismatch rather than an argument.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct MetricRow {
    /// Stable key, `^[a-z][a-z0-9_]*$`.
    pub key: String,
    /// Human title.
    pub title: String,
    /// `count`, `rate`, `currency_cents` or `seconds`.
    pub unit: String,
    /// What the numerator counts, in words.
    pub numerator: String,
    /// What the denominator counts. `None` for a count metric.
    pub denominator: Option<String>,
    /// How the window is applied, in words.
    pub window_rule: String,
    /// Below this denominator the value is reported as not yet readable.
    pub sample_floor: i32,
    /// Rendered inline wherever the metric appears.
    pub caveat: Option<String>,
    /// `high`, `medium` or `low`.
    pub reliability: String,
    /// Whether the metric may be a headline. Open rate may not.
    pub headline_allowed: bool,
    /// Bumped when a definition changes in a way that breaks comparability.
    pub registry_version: i32,
    /// sha256 over the definition.
    pub definition_hash: Vec<u8>,
}

/// A metric definition on its way into the registry.
#[derive(Debug, Clone)]
pub struct MetricDefinition<'a> {
    /// Stable key.
    pub key: &'a str,
    /// Human title.
    pub title: &'a str,
    /// Unit.
    pub unit: &'a str,
    /// Numerator, in words.
    pub numerator: &'a str,
    /// Denominator, in words.
    pub denominator: Option<&'a str>,
    /// Window rule, in words.
    pub window_rule: &'a str,
    /// Sample floor.
    pub sample_floor: i32,
    /// Inline caveat.
    pub caveat: Option<&'a str>,
    /// Reliability.
    pub reliability: &'a str,
    /// Headline eligibility.
    pub headline_allowed: bool,
    /// Registry version.
    pub registry_version: i32,
}

impl MetricDefinition<'_> {
    /// sha256 over `(key, numerator, denominator, window_rule, sample_floor,
    /// unit)` — the fields `0142_analytics_state.sql` names — each
    /// length-prefixed so `("ab","c")` and `("a","bc")` cannot collide.
    ///
    /// `title`, `caveat` and `reliability` are deliberately outside the hash: a
    /// copy edit does not change what the number counts, and a hash that churned
    /// on wording would teach operators to ignore it.
    #[must_use]
    pub fn hash(&self) -> Vec<u8> {
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        for field in [
            self.key,
            self.numerator,
            self.denominator.unwrap_or(""),
            self.window_rule,
            self.unit,
        ] {
            hasher.update(u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.update(self.sample_floor.to_be_bytes());
        hasher.finalize().to_vec()
    }
}

/// Publish a definition, computing its hash.
///
/// The registry is instance-wide and identical for every tenant, which is why
/// `metric` is a registered `rls_exempt_table`. Called at startup, so a binary
/// upgrade republishes definitions without needing a migration.
pub async fn upsert_metric(
    conn: &mut PgConnection,
    definition: &MetricDefinition<'_>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into metric (key, title, unit, numerator, denominator, window_rule, \
                             sample_floor, caveat, reliability, headline_allowed, \
                             registry_version, definition_hash, updated_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         on conflict (key) do update \
            set title = excluded.title, unit = excluded.unit, numerator = excluded.numerator, \
                denominator = excluded.denominator, window_rule = excluded.window_rule, \
                sample_floor = excluded.sample_floor, caveat = excluded.caveat, \
                reliability = excluded.reliability, \
                headline_allowed = excluded.headline_allowed, \
                registry_version = excluded.registry_version, \
                definition_hash = excluded.definition_hash, updated_at = excluded.updated_at",
    )
    .bind(definition.key)
    .bind(definition.title)
    .bind(definition.unit)
    .bind(definition.numerator)
    .bind(definition.denominator)
    .bind(definition.window_rule)
    .bind(definition.sample_floor)
    .bind(definition.caveat)
    .bind(definition.reliability)
    .bind(definition.headline_allowed)
    .bind(definition.registry_version)
    .bind(definition.hash())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// The published registry, ordered by key.
pub async fn list_metrics(conn: &mut PgConnection) -> Result<Vec<MetricRow>, DbError> {
    let rows = sqlx::query_as::<_, MetricRow>(
        "select key, title, unit, numerator, denominator, window_rule, sample_floor, caveat, \
                reliability, headline_allowed, registry_version, definition_hash \
           from metric order by key",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

// ── evidence: the per-message timeline ──────────────────────────────────────

/// One row of a message's life.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct TimelineEvent {
    /// The event's own id.
    pub id: Uuid,
    /// When.
    pub occurred_at: DateTime<Utc>,
    /// `sent`, `delivered`, `deferred`, `failed`, `bounced`, …
    pub kind: String,
    /// `human`, `machine`, `mpp` or `unknown`, for engagement events.
    pub classified_as: Option<String>,
    /// Why the classifier decided that.
    pub bot_reason: Option<String>,
    /// 0 other · 1 google · 2 microsoft · 3 yahoo · 4 self-hosted.
    pub provider_bucket: i16,
    /// The event's own payload.
    pub meta: JsonValue,
}

/// One transmission attempt, with the SMTP facts WP-05 captured.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct AttemptRow {
    /// The attempt row.
    pub id: Uuid,
    /// 1 on the first try.
    pub attempt_no: i32,
    /// The mailbox that sent it.
    pub mailbox_id: Uuid,
    /// The Message-ID minted for this attempt.
    pub mime_message_id: String,
    /// The provider's rewritten id, where it rewrote ours.
    pub provider_message_id: Option<String>,
    /// `smtp`, `oauth_smtp`, `gmail_api`, `graph_api` or `relay`.
    pub transport: String,
    /// Whether we signed it.
    pub dkim_signed: bool,
    /// Start of the attempt.
    pub started_at: DateTime<Utc>,
    /// End of the attempt.
    pub finished_at: Option<DateTime<Utc>>,
    /// `accepted`, `rejected`, `deferred`, `indeterminate` or `aborted`.
    pub outcome: Option<String>,
    /// The whitelist result: we know for certain nothing was delivered.
    pub definitely_not_delivered: bool,
    /// Where in the conversation it failed.
    pub failure_stage: Option<String>,
    /// The primary SMTP code.
    pub smtp_code: Option<i32>,
    /// The RFC 3463 enhanced status code.
    pub smtp_enhanced: Option<String>,
    /// The receiver's verbatim text.
    pub smtp_response: Option<String>,
    /// The transcript, when one was captured.
    pub transcript_id: Option<Uuid>,
}

/// A classified delivery failure with its DSN evidence.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct BounceRow {
    /// The bounce row.
    pub id: Uuid,
    /// `hard`, `soft`, `policy`, `reputation`, `content` or `unknown`.
    pub class: String,
    /// True when the classifier fell through to "5xx = hard".
    pub unconfirmed: bool,
    /// RFC 3464 action. `delayed` is not a bounce.
    pub dsn_action: Option<String>,
    /// Which side the block applies to. A sender block never suppresses a lead.
    pub block_scope: Option<String>,
    /// The primary code.
    pub smtp_code: Option<i32>,
    /// The enhanced code.
    pub enhanced_code: Option<String>,
    /// The DSN's diagnostic text, verbatim.
    pub diagnostic_text: Option<String>,
    /// The remote MTA that reported it.
    pub remote_mta: Option<String>,
    /// Which classifier arm fired.
    pub classified_by: String,
    /// How the DSN was matched back to a send.
    pub correlation_method: String,
    /// How sure that match is.
    pub correlation_confidence: String,
    /// Whether the lead was suppressed as a result.
    pub suppressed: bool,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// Everything known about one planned transmission.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MessageTimeline {
    /// The outbox row this is about.
    pub scheduled_send_id: ScheduledSendId,
    /// Its current status.
    pub status: String,
    /// The campaign, when it is a campaign step.
    pub campaign_id: Option<CampaignId>,
    /// The recipient.
    pub lead_id: Option<LeadId>,
    /// The mailbox it was planned from.
    pub mailbox_id: MailboxId,
    /// The step, when it is a campaign step.
    pub step_index: Option<i32>,
    /// When it was planned for.
    pub scheduled_for: DateTime<Utc>,
    /// Attempts, oldest first.
    pub attempts: Vec<AttemptRow>,
    /// Events, oldest first.
    pub events: Vec<TimelineEvent>,
    /// Bounces correlated to it.
    pub bounces: Vec<BounceRow>,
}

/// The head of a timeline: the outbox row itself.
#[derive(Debug, Clone, sqlx::FromRow)]
struct SendHeadRow {
    status: String,
    campaign_id: Option<Uuid>,
    lead_id: Option<Uuid>,
    mailbox_id: Uuid,
    step_index: Option<i32>,
    scheduled_for: DateTime<Utc>,
}

/// The full life of one message: queued → attempted → delivered / bounced.
///
/// Four indexed reads rather than one join, because a join across
/// `send_attempt`, `message_event` and `bounce` multiplies rows and the caller
/// then has to un-multiply them.
pub async fn message_timeline(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    send: ScheduledSendId,
) -> Result<MessageTimeline, DbError> {
    let head = sqlx::query_as::<_, SendHeadRow>(
        "select status::text as status, campaign_id, lead_id, mailbox_id, step_index, \
                scheduled_for \
           from scheduled_send where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(send.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(DbError::NotFound {
        entity: "scheduled_send",
    })?;

    let attempts = sqlx::query_as::<_, AttemptRow>(
        "select id, attempt_no, mailbox_id, mime_message_id, provider_message_id, transport, \
                dkim_signed, started_at, finished_at, outcome, definitely_not_delivered, \
                failure_stage, smtp_code, smtp_enhanced, smtp_response, transcript_id \
           from send_attempt \
          where workspace_id = $1 and scheduled_send_id = $2 order by attempt_no",
    )
    .bind(workspace.as_uuid())
    .bind(send.as_uuid())
    .fetch_all(&mut *conn)
    .await?;

    let events = sqlx::query_as::<_, TimelineEvent>(
        "select id, occurred_at, kind, classified_as, bot_reason, provider_bucket, meta \
           from message_event \
          where workspace_id = $1 and scheduled_send_id = $2 order by occurred_at, id",
    )
    .bind(workspace.as_uuid())
    .bind(send.as_uuid())
    .fetch_all(&mut *conn)
    .await?;

    let bounces = sqlx::query_as::<_, BounceRow>(
        "select id, class::text as class, unconfirmed, dsn_action, block_scope, smtp_code, \
                enhanced_code, diagnostic_text, remote_mta, classified_by, correlation_method, \
                correlation_confidence, suppressed, occurred_at \
           from bounce where workspace_id = $1 and scheduled_send_id = $2 order by occurred_at",
    )
    .bind(workspace.as_uuid())
    .bind(send.as_uuid())
    .fetch_all(&mut *conn)
    .await?;

    Ok(MessageTimeline {
        scheduled_send_id: send,
        status: head.status,
        campaign_id: head.campaign_id.map(CampaignId::from_uuid),
        lead_id: head.lead_id.map(LeadId::from_uuid),
        mailbox_id: MailboxId::from_uuid(head.mailbox_id),
        step_index: head.step_index,
        scheduled_for: head.scheduled_for,
        attempts,
        events,
        bounces,
    })
}

/// The verbatim SMTP conversation for one attempt.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct TranscriptRow {
    /// The transcript row.
    pub id: Uuid,
    /// The attempt it belongs to.
    pub send_attempt_id: Option<Uuid>,
    /// When the connection opened.
    pub started_at: DateTime<Utc>,
    /// When it closed.
    pub finished_at: Option<DateTime<Utc>>,
    /// The receiver's hostname.
    pub remote_host: Option<String>,
    /// Negotiated TLS: version, cipher, peer subject, SANs.
    pub tls: Option<JsonValue>,
    /// What the receiver advertised.
    pub esmtp_capabilities: Vec<String>,
    /// The conversation. `AUTH` arguments were redacted at construction.
    pub exchanges: JsonValue,
    /// The final primary code.
    pub final_code: Option<i32>,
    /// The final enhanced code.
    pub final_enhanced: Option<String>,
    /// The final response lines, verbatim.
    pub final_lines: Vec<String>,
    /// `failure`, `deferral`, `sample`, `full` or `pinned`.
    pub capture_class: String,
    /// Whether the capture was cut short.
    pub truncated: bool,
    /// Why.
    pub truncation_reason: Option<String>,
    /// When the retention pass may drop it. `None` means keep forever.
    pub retain_until: Option<DateTime<Utc>>,
}

/// Read a transcript by the attempt it belongs to.
///
/// `Ok(None)` means the attempt exists but its transcript was never captured or
/// has been purged — which the caller must render as *"artefacts purged on …"*,
/// never as an empty tab.
pub async fn transcript_for_attempt(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    attempt: Uuid,
) -> Result<Option<TranscriptRow>, DbError> {
    let row = sqlx::query_as::<_, TranscriptRow>(
        "select id, send_attempt_id, started_at, finished_at, remote_host, tls, \
                esmtp_capabilities, exchanges, final_code, final_enhanced, final_lines, \
                capture_class, truncated, truncation_reason, retain_until \
           from smtp_transcript where workspace_id = $1 and send_attempt_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(attempt)
    .fetch_optional(conn)
    .await?;
    Ok(row)
}

// ── evidence: mailbox health, auditable ─────────────────────────────────────

/// One named health signal's current value, with everything that produced it.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct HealthSignalRow {
    /// The signal.
    pub signal_key: String,
    /// Its label.
    pub label: String,
    /// The sentence rendered verbatim in the audit panel.
    pub source_description: String,
    /// `lower_is_better`, `higher_is_better` or `binary_clear`.
    pub direction: String,
    /// `ratio`, `count`, `boolean` or `seconds`.
    pub unit: String,
    /// `measured`, `no_data` or `not_applicable`.
    pub state: String,
    /// Why there is no number.
    pub no_data_reason: Option<String>,
    /// The number, when there is one.
    pub value: Option<rust_decimal::Decimal>,
    /// Its numerator.
    pub numerator: Option<i64>,
    /// Its denominator.
    pub denominator: Option<i64>,
    /// Share of the window's volume this measurement covers.
    pub coverage_rate: Option<rust_decimal::Decimal>,
    /// Window start.
    pub window_start: Option<DateTime<Utc>>,
    /// Window end.
    pub window_end: Option<DateTime<Utc>>,
    /// The warn threshold as it read at evaluation time.
    pub threshold_warn: Option<rust_decimal::Decimal>,
    /// The action threshold as it read at evaluation time.
    pub threshold_action: Option<rust_decimal::Decimal>,
    /// `ok`, `warn`, `critical`, `gate` or `unmeasured`.
    pub severity: String,
    /// What the evidence link points at.
    pub evidence_kind: Option<String>,
    /// How many rows the evidence query returns.
    pub evidence_count: Option<i64>,
    /// The evidence query itself.
    pub evidence_query: JsonValue,
    /// The honest limit, printed on the ladder rather than in a footnote.
    pub stated_limit: Option<String>,
    /// What this signal cannot see at all.
    pub unmeasurable_note: Option<String>,
    /// Free-text detail.
    pub detail: Option<String>,
    /// When it was computed.
    pub computed_at: DateTime<Utc>,
}

/// Every signal for one mailbox, in the catalogue's display order.
pub async fn mailbox_health_signals(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Vec<HealthSignalRow>, DbError> {
    let rows = sqlx::query_as::<_, HealthSignalRow>(
        "select s.signal_key, c.label, c.source_description, c.direction, c.unit, \
                s.state, s.no_data_reason, s.value, s.numerator, s.denominator, s.coverage_rate, \
                s.window_start, s.window_end, s.threshold_warn, s.threshold_action, s.severity, \
                s.evidence_kind, s.evidence_count, s.evidence_query, \
                c.stated_limit, c.unmeasurable_note, s.detail, s.computed_at \
           from mailbox_health_signal s \
           join health_signal c on c.key = s.signal_key \
          where s.workspace_id = $1 and s.mailbox_id = $2 \
          order by c.display_order, s.signal_key",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

/// The current rotation weight, with the coverage facts that qualify it.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct RotationWeightRow {
    /// The computation.
    pub id: Uuid,
    /// The product of the rungs. Never above 1.0, never renormalised.
    pub weight: rust_decimal::Decimal,
    /// How many signals were actually measured.
    pub measured_signal_count: i16,
    /// Out of how many.
    pub total_signal_count: i16,
    /// Whether too few were measured to trust the product.
    pub coverage_floor_applied: bool,
    /// The conservative allowance used instead, when it was.
    pub fallback_allowance: Option<i32>,
    /// Whether a gate zeroed the weight.
    pub gate_applied: bool,
    /// Which signal gated it.
    pub gate_signal_key: Option<String>,
    /// Why.
    pub gate_reason: Option<String>,
    /// The model that produced it.
    pub model_version: String,
    /// When.
    pub computed_at: DateTime<Utc>,
}

/// One rung of the multiplier ladder.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct RotationRungRow {
    /// Position in the ladder.
    pub rung_index: i16,
    /// Which signal.
    pub signal_key: String,
    /// `None` means UNMEASURED — an em dash, never 1.00.
    pub multiplier: Option<rust_decimal::Decimal>,
    /// Whether this rung is a gate.
    pub is_gate: bool,
    /// Why it gated.
    pub gate_reason: Option<String>,
    /// `measured`, `no_data` or `not_applicable`.
    pub signal_state: String,
    /// The signal's value at computation time.
    pub signal_value: Option<rust_decimal::Decimal>,
    /// The threshold it was compared against.
    pub threshold_applied: Option<rust_decimal::Decimal>,
    /// Rows the evidence query returns.
    pub evidence_count: Option<i64>,
    /// The evidence query.
    pub evidence_query: JsonValue,
    /// Free-text note.
    pub note: Option<String>,
}

/// The current ladder for one mailbox: the header and its rungs.
///
/// `Ok(None)` means rotation has never been computed for this mailbox, which is
/// a different statement from "its weight is zero" and must render differently.
pub async fn rotation_ladder(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<(RotationWeightRow, Vec<RotationRungRow>)>, DbError> {
    let Some(header) = sqlx::query_as::<_, RotationWeightRow>(
        "select id, weight, measured_signal_count, total_signal_count, coverage_floor_applied, \
                fallback_allowance, gate_applied, gate_signal_key, gate_reason, model_version, \
                computed_at \
           from mailbox_rotation_weight \
          where workspace_id = $1 and mailbox_id = $2 and is_current",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };

    let rungs = sqlx::query_as::<_, RotationRungRow>(
        "select rung_index, signal_key, multiplier, is_gate, gate_reason, signal_state, \
                signal_value, threshold_applied, evidence_count, evidence_query, note \
           from mailbox_rotation_rung \
          where workspace_id = $1 and rotation_weight_id = $2 order by rung_index",
    )
    .bind(workspace.as_uuid())
    .bind(header.id)
    .fetch_all(&mut *conn)
    .await?;

    Ok(Some((header, rungs)))
}

// ── alerting ────────────────────────────────────────────────────────────────

/// A protection rule, after the workspace override has been applied.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProtectionRuleRow {
    /// The rule row that will be cited on an incident.
    pub id: Uuid,
    /// Stable code: `BOUNCE-CAMPAIGN`, `COMPLAINT`, …
    pub code: String,
    /// What the rule ranges over.
    pub scope_kind: String,
    /// Which measurement.
    pub signal: String,
    /// `attempts`, `delivered`, `duration_seconds` or `consecutive_checks`.
    pub window_kind: String,
    /// How big the window is.
    pub window_size: i32,
    /// Below this the rule reports insufficient sample and does nothing.
    pub min_sample: i32,
    /// Warn here.
    pub warn_threshold: Option<rust_decimal::Decimal>,
    /// Act here.
    pub act_threshold: Option<rust_decimal::Decimal>,
    /// Clear strictly below here, so nothing flaps.
    pub clear_threshold: Option<rust_decimal::Decimal>,
    /// Consecutive clears required.
    pub clear_sample: Option<i32>,
    /// Or a duration of quiet.
    pub clear_duration_seconds: Option<i32>,
    /// How long after acting before the rule may act again.
    pub cooldown_seconds: i32,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// What happens at `act_threshold`.
    pub action: String,
    /// Whether the action is armed.
    pub auto_action_enabled: bool,
    /// Whether this row is the shipped default or a workspace override.
    pub is_builtin: bool,
}

/// The rules in force for one workspace.
///
/// A workspace row overrides a built-in by `code`. `DISTINCT ON` does the
/// override in the database rather than in a loop that would have to be right in
/// three call sites.
pub async fn effective_protection_rules(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<ProtectionRuleRow>, DbError> {
    let rows = sqlx::query_as::<_, ProtectionRuleRow>(
        "select distinct on (code) \
                id, code, scope_kind, signal, window_kind, window_size, min_sample, \
                warn_threshold, act_threshold, clear_threshold, clear_sample, \
                clear_duration_seconds, cooldown_seconds, severity, action, \
                auto_action_enabled, is_builtin \
           from protection_rule \
          where enabled and (workspace_id = $1 or workspace_id is null) \
          order by code, (workspace_id is null)",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

/// Hysteresis and cooldown state for one `(rule, scope instance)`.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub struct RuleStateRow {
    /// Consecutive evaluations over the act threshold.
    pub consecutive_breaches: i32,
    /// Consecutive evaluations under the clear threshold.
    pub consecutive_clears: i32,
    /// No action until this instant.
    pub cooldown_until: Option<DateTime<Utc>>,
    /// Operator-silenced until this instant.
    pub muted_until: Option<DateTime<Utc>>,
}

/// Read the hysteresis state, defaulting to "never evaluated".
pub async fn rule_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    rule: Uuid,
    scope_kind: &str,
    scope_id: &str,
) -> Result<RuleStateRow, DbError> {
    let row = sqlx::query_as::<_, RuleStateRow>(
        "select consecutive_breaches, consecutive_clears, cooldown_until, muted_until \
           from protection_rule_state \
          where workspace_id = $1 and protection_rule_id = $2 \
            and scope_kind = $3 and scope_id = $4",
    )
    .bind(workspace.as_uuid())
    .bind(rule)
    .bind(scope_kind)
    .bind(scope_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.unwrap_or(RuleStateRow {
        consecutive_breaches: 0,
        consecutive_clears: 0,
        cooldown_until: None,
        muted_until: None,
    }))
}

/// Write the hysteresis state back.
#[allow(
    clippy::too_many_arguments,
    reason = "four columns of composite key and four of state; a struct would hide which half is the key"
)]
pub async fn save_rule_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    rule: Uuid,
    scope_kind: &str,
    scope_id: &str,
    state: &RuleStateRow,
    value: Option<rust_decimal::Decimal>,
    sample: i32,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into protection_rule_state \
             (workspace_id, protection_rule_id, scope_kind, scope_id, last_evaluated_at, \
              last_value, last_sample, consecutive_breaches, consecutive_clears, cooldown_until) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         on conflict (workspace_id, protection_rule_id, scope_kind, scope_id) do update \
            set last_evaluated_at = excluded.last_evaluated_at, \
                last_value = excluded.last_value, \
                last_sample = excluded.last_sample, \
                consecutive_breaches = excluded.consecutive_breaches, \
                consecutive_clears = excluded.consecutive_clears, \
                cooldown_until = excluded.cooldown_until",
    )
    .bind(workspace.as_uuid())
    .bind(rule)
    .bind(scope_kind)
    .bind(scope_id)
    .bind(now)
    .bind(value)
    .bind(sample)
    .bind(state.consecutive_breaches)
    .bind(state.consecutive_clears)
    .bind(state.cooldown_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// A window of transmission outcomes for one scope, for rule evaluation.
///
/// The window is the last `window_size` **sends**, not the last `window_size`
/// minutes: a rule stated in attempts must not become stricter merely because
/// the mailbox got faster.
///
/// # Every count here is a count of transmissions, not of events
///
/// `sample` counts `sent` events — one per transmission. Each numerator counts
/// **how many of those same transmissions** carry at least one event of its
/// kind. That is what makes every numerator a subset of `sample` by
/// construction, so no rate computed from this struct can exceed 1 without a
/// clamp. It also fixes the grain: a `bounce` row is a fact about one
/// *recipient* (`services::send::in_band_refusals` iterates
/// `outcome.rejected`), so a multi-recipient refusal used to add several to a
/// numerator whose denominator moved by one. Collapsing to "this attempt
/// bounced" makes both sides count transmissions.
///
/// A rule threshold therefore reads *"this share of transmissions bounced"*,
/// not *"this many bounce rows per transmission"*.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct RuleWindow {
    /// Transmissions in the window. The denominator, and the sample gate.
    pub sample: i64,
    /// The oldest transmission in the window.
    pub since: Option<DateTime<Utc>>,
    /// Windowed transmissions with at least one hard bounce, excluding
    /// `delayed` DSNs.
    pub hard_bounce: i64,
    /// Windowed transmissions with at least one policy/reputation/content
    /// rejection.
    pub block: i64,
    /// Windowed transmissions with at least one complaint.
    pub complaint: i64,
    /// Windowed transmissions with at least one 4.x.x deferral.
    pub deferred: i64,
    /// Hard bounces reported inside the window's span that could **not** be
    /// attributed to any transmission in it.
    ///
    /// These are the bounces the alignment cannot count as a rate, and they are
    /// carried rather than dropped — see [`measure_rule_window`]. Two things
    /// land here: a bounce whose attempt is older than the widened window's
    /// reach, and a bounce that was never correlated to a send at all
    /// (`correlation_method = 'unmatched'`, which already has its own operator
    /// queue via `bounce_unmatched_idx`). A non-zero value means the rate below
    /// is a floor, not the whole story.
    pub hard_bounce_spill: i64,
    /// The same, for complaints.
    pub complaint_spill: i64,
}

/// Which scope a rule window is measured over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScope {
    /// One campaign.
    Campaign(CampaignId),
    /// One mailbox.
    Mailbox(MailboxId),
    /// One sending domain: every mailbox that sends from it.
    Domain(DomainId),
    /// The whole workspace.
    Workspace,
}

impl RuleScope {
    /// The `scope_kind` this writes on state and incident rows.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Campaign(_) => "campaign",
            Self::Mailbox(_) => "mailbox",
            Self::Domain(_) => "domain",
            Self::Workspace => "workspace",
        }
    }

    /// The `scope_id` this writes.
    #[must_use]
    pub fn id(&self) -> String {
        match self {
            Self::Campaign(id) => id.as_uuid().to_string(),
            Self::Mailbox(id) => id.as_uuid().to_string(),
            Self::Domain(id) => id.as_uuid().to_string(),
            Self::Workspace => "workspace".to_owned(),
        }
    }

    /// The uuid to bind, where the scope has one.
    #[must_use]
    pub const fn uuid(&self) -> Option<Uuid> {
        match self {
            Self::Campaign(id) => Some(id.as_uuid()),
            Self::Mailbox(id) => Some(id.as_uuid()),
            Self::Domain(id) => Some(id.as_uuid()),
            Self::Workspace => None,
        }
    }
}

/// The scope filter for one table alias.
///
/// `alias` is always a literal chosen inside this module — never anything a
/// caller supplies — and the scope's uuid is bound as `$2`, never interpolated.
/// `bounce` and `message_event` both carry `campaign_id` and `mailbox_id`, so
/// one spelling serves both and the two sides of a rate cannot drift apart by
/// being written twice.
fn scope_filter(scope: RuleScope, alias: &str) -> String {
    match scope {
        RuleScope::Campaign(_) => format!("and {alias}.campaign_id = $2"),
        RuleScope::Mailbox(_) => format!("and {alias}.mailbox_id = $2"),
        RuleScope::Domain(_) => format!(
            "and {alias}.mailbox_id in \
             (select m.id from mailbox m where m.workspace_id = $1 and m.domain_id = $2)"
        ),
        RuleScope::Workspace => "and $2::uuid is null".to_owned(),
    }
}

/// "This outcome row belongs to that transmission."
///
/// The attempt is the transmission's identity — one `send_attempt` row, one
/// `mime_message_id`, one `sent` event — so `send_attempt_id` is the join when
/// both sides have it. `bounce.send_attempt_id` is nullable, because
/// research-deliverability §6.5 rung 4 records an uncorrelated bounce rather
/// than guessing one onto a send, so `scheduled_send_id` is the fallback and
/// only when one side has no attempt. Two *different* attempts of the same
/// scheduled send are two transmissions and must not match each other.
fn attempt_match(outcome: &str, attempt: &str) -> String {
    format!(
        "({outcome}.send_attempt_id = {attempt}.send_attempt_id \
          or (({outcome}.send_attempt_id is null or {attempt}.send_attempt_id is null) \
              and {outcome}.scheduled_send_id = {attempt}.scheduled_send_id))"
    )
}

/// Measure the trailing-`window_size`-transmissions window for one scope.
///
/// # The rate is a rate by construction
///
/// The denominator is the last `window_size` `sent` events — one per
/// transmission. Every numerator counts **members of that same set** that carry
/// an outcome, joined on the attempt (see [`attempt_match`]). A numerator is
/// therefore a subset of the denominator and the ratio cannot exceed 1. There
/// is no clamp anywhere in this path, and there must not be: a clamp would hide
/// a disagreement rather than remove one.
///
/// What this replaced disagreed on both axes. The numerator was a *time-range*
/// count of `bounce` rows since the oldest send in a *count*-limited window, at
/// the grain of one **recipient** rather than one transmission. A DSN carries
/// its own arrival time (`jobs::bounce_dsn`, `occurred_at: received`), so a
/// report landing today for a send older than the window entered the numerator
/// while its attempt sat outside the denominator: with a backlog of older sends
/// the ratio was unbounded, and a rail that can report 300% pauses healthy
/// campaigns and teaches operators to distrust every number next to it.
///
/// # Where a late bounce goes
///
/// A DSN for a slightly older send is the normal case, not an edge case, so
/// aligning must not simply drop it — that would make the rail read *low*,
/// which is the direction where it never fires and a sending domain pays.
/// Two mechanisms keep it counted:
///
/// 1. **The window widens to reach it.** Beyond the last `window_size`
///    transmissions, the window also admits any *older* transmission that a
///    bounce or complaint reported inside the window's span points at. The late
///    bounce lands in the numerator *and* brings its own attempt into the
///    denominator, so it is counted, once, with the transmission it is a fact
///    about. The widening is capped at another `window_size` transmissions —
///    and the cap cannot hide a spike, because filling it means at least half
///    of a doubled window bounced, which is far above any seeded threshold.
/// 2. **What still does not reach becomes [`RuleWindow::hard_bounce_spill`]**,
///    reported on the incident's frozen evidence instead of vanishing. A bounce
///    with no correlation at all can never be in any denominator — inventing
///    one for it would be fabricating the very number this function exists to
///    make honest — so it is carried as a count and named.
///
/// # Index shape
///
/// Bounces come from `bounce` and not from `message_event`, because `bounce` is
/// where the classification lives and where `dsn_action <> 'delayed'` — the
/// difference between "this address is dead" and "the receiver is retrying" —
/// is recorded. `reported` is one range scan per scope against
/// `bounce_campaign_rate_idx` / `bounce_mailbox_rate_idx` / `bounce_ws_recent_idx`,
/// materialised once and joined to the window in memory, rather than a
/// correlated lookup per transmission (`bounce` has no index on
/// `scheduled_send_id`).
pub async fn measure_rule_window(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    scope: RuleScope,
    window_size: i32,
) -> Result<RuleWindow, DbError> {
    let events = scope_filter(scope, "e");
    let bounces = scope_filter(scope, "b");
    let complaints = scope_filter(scope, "c");
    let deferrals = scope_filter(scope, "d");
    // `w` is the window of transmissions; `o` is whichever outcome set is being
    // matched against it.
    let matches = attempt_match("o", "w");
    let late = attempt_match("o", "e");

    let sql = format!(
        "with recent as ( \
             select e.scheduled_send_id, e.send_attempt_id, e.occurred_at \
               from message_event e \
              where e.workspace_id = $1 and e.kind = 'sent' {events} \
              order by e.occurred_at desc limit $3), \
         anchor as (select min(occurred_at) as since from recent), \
         reported as ( \
             select b.send_attempt_id, b.scheduled_send_id, b.class, b.dsn_action \
               from bounce b \
              where b.workspace_id = $1 {bounces} \
                and b.occurred_at >= (select since from anchor)), \
         hard as (select * from reported \
                   where class = 'hard' and dsn_action is distinct from 'delayed'), \
         blocked as (select * from reported \
                      where class in ('policy','reputation','content')), \
         complained as ( \
             select c.send_attempt_id, c.scheduled_send_id from message_event c \
              where c.workspace_id = $1 and c.kind = 'complained' {complaints} \
                and c.occurred_at >= (select since from anchor)), \
         delayed as ( \
             select d.send_attempt_id, d.scheduled_send_id from message_event d \
              where d.workspace_id = $1 and d.kind = 'deferred' {deferrals} \
                and d.occurred_at >= (select since from anchor)), \
         late_keys as (select send_attempt_id, scheduled_send_id from hard \
                       union all select send_attempt_id, scheduled_send_id from blocked \
                       union all select send_attempt_id, scheduled_send_id from complained), \
         late as ( \
             select e.scheduled_send_id, e.send_attempt_id, e.occurred_at \
               from message_event e \
              where e.workspace_id = $1 and e.kind = 'sent' {events} \
                and e.occurred_at < (select since from anchor) \
                and exists (select 1 from late_keys o where {late}) \
              order by e.occurred_at desc limit $3), \
         window_sends as (select * from recent union all select * from late) \
         select (select count(*) from window_sends)::bigint as sample, \
                (select min(occurred_at) from window_sends) as since, \
                (select count(*) from window_sends w \
                  where exists (select 1 from hard o where {matches}))::bigint as hard_bounce, \
                (select count(*) from window_sends w \
                  where exists (select 1 from blocked o where {matches}))::bigint as block, \
                (select count(*) from window_sends w \
                  where exists (select 1 from complained o where {matches}))::bigint as complaint, \
                (select count(*) from window_sends w \
                  where exists (select 1 from delayed o where {matches}))::bigint as deferred, \
                (select count(*) from hard o \
                  where not exists (select 1 from window_sends w where {matches}) \
                )::bigint as hard_bounce_spill, \
                (select count(*) from complained o \
                  where not exists (select 1 from window_sends w where {matches}) \
                )::bigint as complaint_spill"
    );

    let row = sqlx::query_as::<_, RuleWindow>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(scope.uuid())
        .bind(i64::from(window_size))
        .fetch_one(conn)
        .await?;
    Ok(row)
}

/// The campaigns and mailboxes that have sent recently enough to be worth
/// evaluating.
///
/// Evaluating every campaign that ever existed on every tick is how an alert
/// evaluator becomes the most expensive query in the product.
pub async fn active_scopes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<(Vec<CampaignId>, Vec<MailboxId>), DbError> {
    let campaigns: Vec<(Uuid,)> = sqlx::query_as(
        "select distinct campaign_id from message_event \
          where workspace_id = $1 and occurred_at >= $2 and campaign_id is not null",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(&mut *conn)
    .await?;
    let mailboxes: Vec<(Uuid,)> = sqlx::query_as(
        "select distinct mailbox_id from message_event \
          where workspace_id = $1 and occurred_at >= $2 and mailbox_id is not null",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(&mut *conn)
    .await?;
    Ok((
        campaigns
            .into_iter()
            .map(|(id,)| CampaignId::from_uuid(id))
            .collect(),
        mailboxes
            .into_iter()
            .map(|(id,)| MailboxId::from_uuid(id))
            .collect(),
    ))
}

/// Sending domains that carried traffic in the window.
pub async fn active_domains(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    since: DateTime<Utc>,
) -> Result<Vec<DomainId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "select distinct m.domain_id \
           from message_event e \
           join mailbox m on m.id = e.mailbox_id and m.workspace_id = $1 \
          where e.workspace_id = $1 and e.occurred_at >= $2 and m.domain_id is not null",
    )
    .bind(workspace.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| DomainId::from_uuid(id))
        .collect())
}

/// Mailboxes whose credentials or connection are currently broken.
///
/// The `MAILBOX-DISCONNECTED` rule's input. A disconnected mailbox is not a
/// reputation problem, but it silently removes capacity, and a campaign that
/// stops sending for a reason nobody was told about is the same defect as a
/// campaign that sends into a wall.
pub async fn mailboxes_in_auth_failure(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<MailboxId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "select id from mailbox \
          where workspace_id = $1 \
            and status in ('needs_reauth','connection_error','disconnected') \
            and retired_at is null \
          order by id",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| MailboxId::from_uuid(id))
        .collect())
}

/// Sending domains whose last DNS check failed.
///
/// The `AUTH-BROKEN` rule's input. `domain.status` is the check runner's own
/// verdict, so this rule agrees with `/domains/{id}` by construction rather than
/// by a second implementation of the same ladder.
pub async fn domains_failing_auth(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<DomainId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "select id from domain \
          where workspace_id = $1 and purpose = 'sending' and status = 'fail' order by id",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| DomainId::from_uuid(id))
        .collect())
}

/// Take every mailbox on one sending domain out of campaign rotation.
///
/// The `halt_domain_provider` and `pause_domain_campaigns` actions. Warmup keeps
/// running: a domain whose authentication broke needs its reputation maintained
/// while the record is fixed, not abandoned.
pub async fn quarantine_domain_mailboxes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    domain: DomainId,
    reason: &str,
    until: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update mailbox \
            set enabled_for_campaigns = false, cooling_until = $4, cooling_reason = $3 \
          where workspace_id = $1 and domain_id = $2 and enabled_for_campaigns",
    )
    .bind(workspace.as_uuid())
    .bind(domain.as_uuid())
    .bind(reason)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// An incident on its way into the ledger.
#[derive(Debug, Clone)]
pub struct NewIncident {
    /// Minted by the caller.
    pub id: IncidentId,
    /// The rule that fired.
    pub protection_rule_id: ProtectionRuleId,
    /// Denormalised so history survives a rule edit.
    pub code: String,
    /// What it ranges over.
    pub scope_kind: String,
    /// Which instance.
    pub scope_id: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// The value that fired it.
    pub triggered_value: Option<rust_decimal::Decimal>,
    /// The threshold it crossed.
    pub threshold_value: Option<rust_decimal::Decimal>,
    /// The denominator.
    pub sample_size: Option<i32>,
    /// Inputs, windows, n, and the rule as it read at fire time. Stored, never
    /// recomputed: the audit must replay what was actually seen.
    pub evidence: JsonValue,
    /// What was done about it.
    pub action_taken: String,
    /// No further action until this instant.
    pub cooldown_until: Option<DateTime<Utc>>,
}

/// Open an incident, or do nothing if one is already live for this scope.
///
/// `incident_open_uk` makes at most one live incident per `(rule, scope)`
/// structurally true, so flapping is impossible rather than merely discouraged.
/// `Ok(None)` means one was already open — the normal outcome on every tick
/// after the first.
pub async fn open_incident(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    incident: &NewIncident,
    now: DateTime<Utc>,
) -> Result<Option<IncidentId>, DbError> {
    let row: Option<(Uuid,)> = sqlx::query_as(
        "insert into incident \
             (id, workspace_id, protection_rule_id, code, scope_kind, scope_id, severity, \
              state, opened_at, triggered_value, threshold_value, sample_size, evidence, \
              action_taken, action_at, cooldown_until) \
         values ($1, $2, $3, $4, $5, $6, $7, 'open', $8, $9, $10, $11, $12, $13, \
                 case when $13 = 'none' then null else $8 end, $14) \
         on conflict do nothing \
         returning id",
    )
    .bind(incident.id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(incident.protection_rule_id.as_uuid())
    .bind(&incident.code)
    .bind(&incident.scope_kind)
    .bind(&incident.scope_id)
    .bind(&incident.severity)
    .bind(now)
    .bind(incident.triggered_value)
    .bind(incident.threshold_value)
    .bind(incident.sample_size)
    .bind(&incident.evidence)
    .bind(&incident.action_taken)
    .bind(incident.cooldown_until)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(id,)| IncidentId::from_uuid(id)))
}

/// Resolve every live incident for one `(rule, scope)`.
pub async fn clear_incidents(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    rule: Uuid,
    scope_kind: &str,
    scope_id: &str,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update incident set state = 'resolved', resolved_at = $5, resolution = 'auto_cleared' \
          where workspace_id = $1 and protection_rule_id = $2 and scope_kind = $3 \
            and scope_id = $4 and state in ('open','acknowledged')",
    )
    .bind(workspace.as_uuid())
    .bind(rule)
    .bind(scope_kind)
    .bind(scope_id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// One incident as the alert feed renders it.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize)]
pub struct IncidentRow {
    /// The incident.
    pub id: Uuid,
    /// The rule's stable code, as it read when it fired.
    pub code: String,
    /// What it ranges over.
    pub scope_kind: String,
    /// Which instance.
    pub scope_id: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// `open`, `acknowledged`, `resolved` or `expired`.
    pub state: String,
    /// When it fired.
    pub opened_at: DateTime<Utc>,
    /// The value that fired it.
    pub triggered_value: Option<rust_decimal::Decimal>,
    /// The threshold it crossed.
    pub threshold_value: Option<rust_decimal::Decimal>,
    /// The denominator.
    pub sample_size: Option<i32>,
    /// The frozen evidence snapshot.
    pub evidence: JsonValue,
    /// What was done, automatically.
    pub action_taken: String,
    /// When.
    pub action_at: Option<DateTime<Utc>>,
    /// Who acknowledged it.
    pub acknowledged_by: Option<Uuid>,
    /// When.
    pub acknowledged_at: Option<DateTime<Utc>>,
    /// When it cleared.
    pub resolved_at: Option<DateTime<Utc>>,
    /// How.
    pub resolution: Option<String>,
}

/// The incident feed, newest first.
pub async fn list_incidents(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    open_only: bool,
    limit: i64,
) -> Result<Vec<IncidentRow>, DbError> {
    let rows = sqlx::query_as::<_, IncidentRow>(
        "select id, code, scope_kind, scope_id, severity, state, opened_at, triggered_value, \
                threshold_value, sample_size, evidence, action_taken, action_at, \
                acknowledged_by, acknowledged_at, resolved_at, resolution \
           from incident \
          where workspace_id = $1 and (not $2 or state in ('open','acknowledged')) \
          order by opened_at desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(open_only)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows)
}

/// One incident by id.
pub async fn incident(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: IncidentId,
) -> Result<IncidentRow, DbError> {
    sqlx::query_as::<_, IncidentRow>(
        "select id, code, scope_kind, scope_id, severity, state, opened_at, triggered_value, \
                threshold_value, sample_size, evidence, action_taken, action_at, \
                acknowledged_by, acknowledged_at, resolved_at, resolution \
           from incident where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(DbError::NotFound { entity: "incident" })
}

// ── the protective actions ──────────────────────────────────────────────────

/// Pause a campaign because a protection rule said so.
///
/// Only `active` campaigns are touched, so a rule cannot resurrect a `draft`
/// into a `paused` and cannot re-pause something an operator already stopped.
/// Returns whether anything changed.
pub async fn pause_campaign(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    campaign: CampaignId,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update campaign set status = 'paused', updated_at = $3 \
          where workspace_id = $1 and id = $2 and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Take a mailbox out of campaign rotation, leaving warmup running.
///
/// `enabled_for_campaigns = false` plus a cooling window, rather than a status
/// change: `mailbox_status` describes whether the *connection* works, and a
/// mailbox that is bouncing is not a mailbox that is disconnected. Conflating
/// the two is how an operator ends up reauthenticating a perfectly healthy
/// mailbox at two in the morning.
pub async fn quarantine_mailbox(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    reason: &str,
    until: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update mailbox \
            set enabled_for_campaigns = false, cooling_until = $4, cooling_reason = $3 \
          where workspace_id = $1 and id = $2 and enabled_for_campaigns",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(reason)
    .bind(until)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Pause every active campaign in the workspace.
///
/// The blast-radius action, for `CORRELATED-FAILURE`: one infrastructure
/// incident instead of two hundred mailbox incidents.
pub async fn pause_workspace_sending(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "update campaign set status = 'paused', updated_at = $2 \
          where workspace_id = $1 and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_summed_projection_names_every_measure_column_exactly_once() {
        let sums = summed_columns();
        for column in MEASURE_COLUMNS.split(',').map(str::trim) {
            // Match the whole generated fragment. The shorter needle `" as
            // clicks"` is a prefix of `" as clicks_scanner"`, so a bare alias
            // count reports two for every measure whose name prefixes another
            // — a property of the assertion, not of the projection.
            let fragment = format!("coalesce(sum({column}), 0)::bigint as {column}");
            assert_eq!(
                sums.matches(&fragment).count(),
                1,
                "{column} must be aliased exactly once, or FromRow silently reads the wrong one"
            );
        }
    }

    #[test]
    fn the_widened_projection_covers_the_same_columns() {
        let widened = widened_columns();
        for column in MEASURE_COLUMNS.split(',').map(str::trim) {
            assert!(
                widened.contains(&format!("{column}::bigint as {column}")),
                "{column}"
            );
        }
    }

    #[test]
    fn measures_add_field_by_field() {
        let a = Measures {
            attempted: 3,
            hard_bounce: 1,
            opens_human: 2,
            ..Measures::default()
        };
        let b = Measures {
            attempted: 4,
            hard_bounce: 2,
            clicks: 5,
            ..Measures::default()
        };
        let sum = a.plus(&b);
        assert_eq!(sum.attempted, 7);
        assert_eq!(sum.hard_bounce, 3);
        assert_eq!(sum.opens_human, 2);
        assert_eq!(sum.clicks, 5);
    }

    #[test]
    fn adding_saturates_rather_than_overflowing() {
        let a = Measures {
            attempted: i64::MAX,
            ..Measures::default()
        };
        let b = Measures {
            attempted: 10,
            ..Measures::default()
        };
        assert_eq!(a.plus(&b).attempted, i64::MAX);
    }

    #[test]
    fn bounce_rate_counts_hard_and_blocks_but_never_soft() {
        let m = Measures {
            hard_bounce: 7,
            soft_bounce: 40,
            block: 3,
            ..Measures::default()
        };
        assert_eq!(m.bounces_counted(), 10);
    }

    #[test]
    fn open_totals_include_every_classification_bucket() {
        let m = Measures {
            opens_proxy: 100,
            opens_unclassified: 20,
            opens_human: 5,
            ..Measures::default()
        };
        assert_eq!(m.opens_total(), 125);
    }

    #[test]
    fn a_definition_hash_is_stable_and_field_sensitive() {
        let base = MetricDefinition {
            key: "reply_rate",
            title: "Reply rate",
            unit: "rate",
            numerator: "leads who replied",
            denominator: Some("leads contacted"),
            window_rule: "event date within the range",
            sample_floor: 30,
            caveat: None,
            reliability: "high",
            headline_allowed: true,
            registry_version: 1,
        };
        assert_eq!(base.hash(), base.hash());
        assert_eq!(base.hash().len(), 32);

        let mut moved = base.clone();
        moved.sample_floor = 31;
        assert_ne!(base.hash(), moved.hash());

        let mut renamed = base.clone();
        renamed.title = "Replies";
        assert_eq!(base.hash(), renamed.hash());
    }

    #[test]
    fn length_prefixing_stops_adjacent_fields_from_colliding() {
        let left = MetricDefinition {
            key: "ab",
            title: "t",
            unit: "rate",
            numerator: "c",
            denominator: Some("d"),
            window_rule: "w",
            sample_floor: 0,
            caveat: None,
            reliability: "high",
            headline_allowed: true,
            registry_version: 1,
        };
        let mut right = left.clone();
        right.key = "a";
        right.numerator = "bc";
        assert_ne!(left.hash(), right.hash());
    }

    #[test]
    fn a_rule_scope_names_itself_the_way_the_state_table_keys_on() {
        let mailbox = MailboxId::new();
        let scope = RuleScope::Mailbox(mailbox);
        assert_eq!(scope.kind(), "mailbox");
        assert_eq!(scope.id(), mailbox.as_uuid().to_string());
        assert_eq!(scope.uuid(), Some(mailbox.as_uuid()));
        assert_eq!(RuleScope::Workspace.id(), "workspace");
        assert_eq!(RuleScope::Workspace.uuid(), None);
    }

    #[test]
    fn dimensions_round_trip_through_their_wire_names() {
        for dimension in [
            Dimension::Campaign,
            Dimension::Mailbox,
            Dimension::StepVariant,
        ] {
            assert_eq!(Dimension::parse(dimension.as_str()), Some(dimension));
        }
        assert_eq!(Dimension::parse("open_rate"), None);
    }
}
