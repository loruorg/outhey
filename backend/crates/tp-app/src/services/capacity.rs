//! The capacity planner: read the real estate, then do the arithmetic the
//! competitor makes the operator do in their head.
//!
//! # What this module is responsible for
//!
//! Exactly one thing: turning the workspace's own rows into
//! [`tp_domain::capacity::PlannedMailbox`] values, and labelling every input so
//! the response can say where each number came from. All of the arithmetic is in
//! [`tp_domain::capacity`], which has no database and no clock, so every edge
//! case — zero mailboxes, a target already inside today's capacity, a target no
//! estate can reach — is a unit test rather than a fixture.
//!
//! # The limits are read, never assumed
//!
//! A connected mailbox is projected on:
//!
//! - its **real** ceiling, `mailbox.daily_campaign_limit`;
//! - its **real** ramp, from the newest `mailbox_allowance` row — `ramp_start`,
//!   `ramp_step`, `ramp_ceiling` and the `penalty_multiplier` in force;
//! - its **real** accrued ramp days, counted from the rows that actually
//!   accrued, because idle days do not accrue (design-ux-flows.md §2.5.2);
//! - its **real** warmup reservation, from the same allowance row, which this
//!   projection subtracts from the campaign figure it quotes;
//! - its **real** sending domain, from `mailbox.domain_id`.
//!
//! # The reservation is subtracted here and nowhere else
//!
//! This block used to claim the warmup reservation was something "the send path
//! takes off the top before campaigns see the number". **It is not.** The send
//! path's only mailbox ceiling is `mailbox.daily_campaign_limit`
//! (`jobs::send_email::mailbox_daily_limit`), spent by
//! `repo::scheduled_send::reserve_mailbox_day` against
//! `mailbox_daily.campaign_sent`; neither reads `mailbox_allowance` at all, and
//! `DeferReason::WarmupReserve` exists in the vocabulary but nothing ever
//! *produces* it — its single occurrence outside the enum is the string that
//! parses a stored value back.
//!
//! So the subtraction below makes this projection **more conservative than the
//! sender**, not consistent with it: the plan quotes a campaign ceiling lower
//! than what the sender will actually allow. That is the safe direction for a
//! planner, and it is the honest description. It stops being a discrepancy when
//! the ramp becomes a limit the send path enforces, which it is not today.
//!
//! The only policy figures that touch a connected mailbox are the ones that
//! genuinely have no row: the ramp *shape* for a mailbox that has never sent and
//! therefore has no allowance row yet, and the sending-day calendar. Both are
//! reported with [`PolicySource::PolicyDefault`].
//!
//! A mailbox that does not exist yet has no row to read, so every number
//! attached to it is policy, and it is labelled that way.
//!
//! # What this module refuses to do
//!
//! It will not solve a shortfall by raising a per-mailbox daily limit, and it
//! states no deliverability figure of any kind. The defaults it ships
//! (`30`/day, `3` mailboxes per domain, a `5` start stepping by `3`) are
//! conventions this project chose because they are cautious. They are
//! unmeasured, they are editable, and presenting them as findings would be worse
//! than shipping no planner at all.

use chrono::{DateTime, NaiveDate, Utc};
use tp_db::DbError;
use tp_domain::capacity::{
    BPS_ONE, CostEstimate, MAILBOXES_PER_DOMAIN_COPY, MAX_HORIZON_DAYS, MailboxOrigin,
    NO_PRICES_COPY, OperatorPrices, OwnedEstate, Plan, PlannedMailbox, PlannerPolicy, PolicySource,
    RampShape, bps_from_multiplier,
};
use tp_domain::error::DomainError;
use tp_domain::ids::MailboxId;
use tp_domain::schedule::window::DaySet;

use crate::AppCtx;
use crate::services::workspace::Tenant;

// ═════════════════════════════════════════════════════════════════════════════
// Errors
// ═════════════════════════════════════════════════════════════════════════════

/// What can go wrong reading an estate or planning against it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CapacityError {
    /// The database refused or was unreachable.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The arithmetic refused the inputs.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

/// This module's result.
pub type Result<T, E = CapacityError> = core::result::Result<T, E>;

// ═════════════════════════════════════════════════════════════════════════════
// Provenance
// ═════════════════════════════════════════════════════════════════════════════

/// One input to the plan, and where it came from.
///
/// This is the honesty contract in structural form: a client cannot render a
/// planner number without also having the sentence that says whether it was
/// measured, chosen by the operator, or assumed by us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyInput {
    /// Stable machine key.
    pub key: &'static str,
    /// The value in force, rendered.
    pub value: String,
    /// Where it came from.
    pub source: PolicySource,
    /// One line the client renders beside it. Never a rate or a benchmark.
    pub note: String,
}

impl PolicyInput {
    /// Build one.
    fn new(
        key: &'static str,
        value: &dyn core::fmt::Display,
        source: PolicySource,
        note: &str,
    ) -> Self {
        Self {
            key,
            value: value.to_string(),
            source,
            note: note.to_owned(),
        }
    }
}

/// What the caller asked to override. Every field is optional; anything left
/// unset falls back to an observed value where one exists, and to a labelled
/// policy default where none does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyOverrides {
    /// Daily sends assumed for a mailbox that does not exist yet.
    pub per_mailbox_daily_ceiling: Option<u32>,
    /// Mailboxes per sending domain.
    pub mailboxes_per_domain: Option<u32>,
    /// A planned mailbox's first-day volume.
    pub ramp_start: Option<u32>,
    /// A planned mailbox's daily increase.
    pub ramp_step: Option<u32>,
    /// A ceiling on one sending domain's daily total.
    pub per_domain_daily_ceiling: Option<u32>,
    /// Which weekdays send.
    pub sending_days: Option<DaySet>,
    /// How far forward to project.
    pub horizon_days: Option<u32>,
    /// Calendar days before a mailbox added today starts sending.
    pub new_mailbox_lead_time_days: Option<u32>,
    /// A hard cap on how many mailboxes the operator will run.
    pub max_mailboxes: Option<u32>,
}

// ═════════════════════════════════════════════════════════════════════════════
// The queries
// ═════════════════════════════════════════════════════════════════════════════
//
// Named constants rather than string literals inline, so `tests/capacity_sql.rs`
// can prepare each one against a live database and catch a column rename here
// the moment it happens. Every one is a runtime `sqlx::query_as` with `.bind()`;
// `query!`/`query_as!` are banned workspace-wide.

/// Every live mailbox, its real ceiling, its sending domain, and whether its
/// state permits campaign sending right now.
///
/// The `sendable` predicate is the same one `mailbox_repo::estate_counts` uses,
/// so the planner's idea of "sendable" and the capacity strip's cannot drift.
pub const SQL_MAILBOXES: &str = "select m.id as id, d.domain as domain_name, \
     m.daily_campaign_limit, m.warmup_state::text as warmup_state, m.status::text as status, \
     (m.status = 'active' and m.enabled_for_campaigns and m.retired_at is null \
      and (m.cooling_until is null or m.cooling_until <= $2) \
      and m.daily_campaign_limit > 0) as sendable \
       from mailbox m \
       left join domain d on d.id = m.domain_id and d.workspace_id = m.workspace_id \
      where m.workspace_id = $1 and m.deleted_at is null \
      order by m.id";

/// The ramp each mailbox is actually on: the newest `mailbox_allowance` row.
pub const SQL_RAMP_SHAPES: &str = "select distinct on (mailbox_id) mailbox_id, ramp_start, \
     ramp_step, ramp_ceiling, penalty_multiplier::float8 as penalty_multiplier, warmup_reserved \
       from mailbox_allowance where workspace_id = $1 \
      order by mailbox_id, on_date desc";

/// Ramp days that actually accrued. Idle days are not in this count, because an
/// idle mailbox does not become more trustworthy by waiting.
pub const SQL_ACCRUED_RAMP_DAYS: &str = "select mailbox_id, count(*) as accrued_days \
       from mailbox_allowance where workspace_id = $1 and accrued group by mailbox_id";

/// The tightest per-sending-domain daily limit any campaign here sets.
///
/// There is no workspace-level setting for this, so the honest answer is the
/// strictest one actually in force, or none at all.
pub const SQL_OBSERVED_PER_DOMAIN_CEILING: &str = "select min(per_domain_daily_limit) \
       from campaign_policy where workspace_id = $1 and per_domain_daily_limit is not null";

/// The workspace's own zone, so "today" is the operator's day.
pub const SQL_WORKSPACE_TIMEZONE: &str = "select timezone from workspace where id = $1";

/// Every query this service runs, for the schema-drift test.
pub const SQL_ALL: [&str; 5] = [
    SQL_MAILBOXES,
    SQL_RAMP_SHAPES,
    SQL_ACCRUED_RAMP_DAYS,
    SQL_OBSERVED_PER_DOMAIN_CEILING,
    SQL_WORKSPACE_TIMEZONE,
];

// ═════════════════════════════════════════════════════════════════════════════
// The snapshot
// ═════════════════════════════════════════════════════════════════════════════

/// One mailbox, as read.
#[derive(Debug, Clone, sqlx::FromRow)]
struct MailboxCapacityRow {
    id: MailboxId,
    domain_name: Option<String>,
    daily_campaign_limit: i32,
    warmup_state: String,
    status: String,
    sendable: bool,
}

/// The newest allowance row for one mailbox.
#[derive(Debug, Clone, sqlx::FromRow)]
struct AllowanceShapeRow {
    mailbox_id: MailboxId,
    ramp_start: i32,
    ramp_step: i32,
    ramp_ceiling: i32,
    penalty_multiplier: f64,
    warmup_reserved: i32,
}

/// How many ramp days one mailbox has actually accrued.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
struct AccrualRow {
    mailbox_id: MailboxId,
    accrued_days: i64,
}

/// The estate, read once.
#[derive(Debug, Clone)]
pub struct EstateSnapshot {
    /// Every sendable mailbox, projected on its own real limits and ramp.
    pub mailboxes: Vec<PlannedMailbox>,
    /// The counts.
    pub estate: OwnedEstate,
    /// The tightest per-sending-domain daily limit any campaign in this
    /// workspace sets, when any does. **Observed**, not assumed.
    pub observed_per_domain_daily_ceiling: Option<u32>,
    /// How many sendable mailboxes have no allowance row yet, and therefore
    /// carry a policy ramp shape rather than an observed one.
    pub mailboxes_on_policy_ramp: u32,
    /// The workspace's own day, in its own zone.
    pub today: NaiveDate,
    /// The zone that day was computed in.
    pub timezone: String,
}

/// Reads the estate and runs the planner against it.
#[derive(Debug, Clone)]
pub struct CapacityService {
    ctx: AppCtx,
}

impl CapacityService {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The clock this service reads. Never `Utc::now()`.
    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    /// Read the workspace's mailboxes, their real limits, and their real ramps.
    ///
    /// Four small reads on one scoped connection. Nothing is written and no
    /// transaction is opened: the planner is a pure read.
    pub async fn snapshot(&self, tenant: &Tenant) -> Result<EstateSnapshot> {
        let now = self.now();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;

        let mailbox_rows = sqlx::query_as::<_, MailboxCapacityRow>(SQL_MAILBOXES)
            .bind(tenant.workspace_id.as_uuid())
            .bind(now)
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)?;

        // The ramp each mailbox is actually on: the newest allowance row.
        let shapes = sqlx::query_as::<_, AllowanceShapeRow>(SQL_RAMP_SHAPES)
            .bind(tenant.workspace_id.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)?;

        // Ramp days that actually accrued. Idle days are not in this count.
        let accruals = sqlx::query_as::<_, AccrualRow>(SQL_ACCRUED_RAMP_DAYS)
            .bind(tenant.workspace_id.as_uuid())
            .fetch_all(&mut *conn)
            .await
            .map_err(DbError::from)?;

        // The tightest per-sending-domain ceiling any campaign here sets. There
        // is no workspace-level setting for this, so the honest answer is the
        // strictest one in force, or none.
        let observed_per_domain: Option<(Option<i32>,)> =
            sqlx::query_as(SQL_OBSERVED_PER_DOMAIN_CEILING)
                .bind(tenant.workspace_id.as_uuid())
                .fetch_optional(&mut *conn)
                .await
                .map_err(DbError::from)?;

        let timezone: Option<(String,)> = sqlx::query_as(SQL_WORKSPACE_TIMEZONE)
            .bind(tenant.workspace_id.as_uuid())
            .fetch_optional(&mut *conn)
            .await
            .map_err(DbError::from)?;
        drop(conn);

        let timezone = timezone.map_or_else(|| "UTC".to_owned(), |(zone,)| zone);
        let today = local_today(now, &timezone);

        let built = build_estate(&mailbox_rows, &shapes, &accruals);

        Ok(EstateSnapshot {
            mailboxes: built.mailboxes,
            estate: built.estate,
            observed_per_domain_daily_ceiling: observed_per_domain
                .and_then(|(value,)| value)
                .and_then(|value| u32::try_from(value).ok()),
            mailboxes_on_policy_ramp: built.on_policy_ramp,
            today,
            timezone,
        })
    }

    /// Plan from a target daily volume.
    pub async fn plan_from_target(
        &self,
        tenant: &Tenant,
        target_daily_sends: u32,
        overrides: &PolicyOverrides,
        prices: &OperatorPrices,
    ) -> Result<PlanOutcome> {
        let snapshot = self.snapshot(tenant).await?;
        let (policy, inputs) = resolve_policy(overrides, &snapshot);
        let mailboxes = apply_policy_ramp(&snapshot, &policy);
        let plan = tp_domain::capacity::plan_from_target(
            &mailboxes,
            snapshot.estate,
            target_daily_sends,
            &policy,
            prices,
            snapshot.today,
        )?;
        Ok(PlanOutcome {
            plan,
            policy,
            inputs,
            snapshot,
            prices: *prices,
        })
    }

    /// Plan from the estate the operator already owns. No target is asserted.
    pub async fn plan_from_estate(
        &self,
        tenant: &Tenant,
        add_mailboxes: Option<u32>,
        target_daily_sends: Option<u32>,
        overrides: &PolicyOverrides,
        prices: &OperatorPrices,
    ) -> Result<PlanOutcome> {
        let snapshot = self.snapshot(tenant).await?;
        let (policy, inputs) = resolve_policy(overrides, &snapshot);
        let mailboxes = apply_policy_ramp(&snapshot, &policy);
        let plan = tp_domain::capacity::plan_from_estate(
            &mailboxes,
            snapshot.estate,
            add_mailboxes,
            target_daily_sends,
            &policy,
            prices,
            snapshot.today,
        )?;
        Ok(PlanOutcome {
            plan,
            policy,
            inputs,
            snapshot,
            prices: *prices,
        })
    }
}

/// A finished plan and everything needed to render it honestly.
#[derive(Debug, Clone)]
pub struct PlanOutcome {
    /// The arithmetic.
    pub plan: Plan,
    /// The policy that produced it.
    pub policy: PlannerPolicy,
    /// Every input, with its provenance.
    pub inputs: Vec<PolicyInput>,
    /// The estate it was computed against.
    pub snapshot: EstateSnapshot,
    /// The prices the operator entered, if any.
    pub prices: OperatorPrices,
}

impl PlanOutcome {
    /// The cost line, or `None` with [`NO_PRICES_COPY`] when nothing was
    /// entered. We state no price we did not receive from the operator.
    #[must_use]
    pub fn cost_or_reason(&self) -> (CostEstimate, Option<&'static str>) {
        if self.prices.is_empty() {
            (self.plan.cost, Some(NO_PRICES_COPY))
        } else {
            (self.plan.cost, None)
        }
    }
}

/// What [`build_estate`] produced.
#[derive(Debug, Clone)]
struct BuiltEstate {
    /// One entry per sendable mailbox.
    mailboxes: Vec<PlannedMailbox>,
    /// The counts.
    estate: OwnedEstate,
    /// Sendable mailboxes with no allowance row to read a ramp from.
    on_policy_ramp: u32,
}

/// Turn the rows into projectable mailboxes, counting as it goes.
///
/// Kept out of [`CapacityService::snapshot`] so the shape of the conversion is
/// readable next to the SQL that feeds it, and so it stays a pure function of
/// three slices.
fn build_estate(
    rows: &[MailboxCapacityRow],
    shapes: &[AllowanceShapeRow],
    accruals: &[AccrualRow],
) -> BuiltEstate {
    let mut mailboxes: Vec<PlannedMailbox> = Vec::new();
    let mut estate = OwnedEstate {
        total_mailboxes: u32::try_from(rows.len()).unwrap_or(u32::MAX),
        ..OwnedEstate::default()
    };
    let mut on_policy_ramp = 0_u32;

    for row in rows {
        if matches!(
            row.status.as_str(),
            "needs_reauth" | "connection_error" | "dns_error" | "disconnected"
        ) {
            estate.mailboxes_needing_attention =
                estate.mailboxes_needing_attention.saturating_add(1);
        }
        if !row.sendable {
            continue;
        }
        estate.sendable_mailboxes = estate.sendable_mailboxes.saturating_add(1);

        // The ceiling is real in both branches: it is the mailbox's own
        // configured `daily_campaign_limit`, never a planner default.
        let ceiling = u32::try_from(row.daily_campaign_limit).unwrap_or(0);
        let (ramp, penalty_bps, warmup_reserved) =
            if let Some(shape) = shapes.iter().find(|shape| shape.mailbox_id == row.id) {
                // Observed: this mailbox is on a ramp we have written down. The
                // stored ramp ceiling and the configured limit are both real, so
                // the binding one is the lower.
                (
                    RampShape {
                        start: u32::try_from(shape.ramp_start).unwrap_or(0),
                        step: u32::try_from(shape.ramp_step).unwrap_or(0),
                        ceiling: u32::try_from(shape.ramp_ceiling)
                            .unwrap_or(ceiling)
                            .min(ceiling),
                    },
                    bps_from_multiplier(shape.penalty_multiplier),
                    // Warmup is reserved off the top at send time, so the plan
                    // subtracts it too rather than quoting a ceiling the sender
                    // will then refuse to honour.
                    u32::try_from(shape.warmup_reserved).unwrap_or(0),
                )
            } else {
                // No allowance row: no day has ever been computed for this mailbox.
                // A zero start and step marks it for `apply_policy_ramp`, and it is
                // counted so the response can say how many are assumed about.
                on_policy_ramp = on_policy_ramp.saturating_add(1);
                (
                    RampShape {
                        start: 0,
                        step: 0,
                        ceiling,
                    },
                    BPS_ONE,
                    0,
                )
            };

        let accrued = accruals
            .iter()
            .find(|accrual| accrual.mailbox_id == row.id)
            .map_or(0, |accrual| {
                u32::try_from(accrual.accrued_days).unwrap_or(0)
            });

        if row.warmup_state.as_str() == "ramping" {
            estate.mailboxes_ramping = estate.mailboxes_ramping.saturating_add(1);
        }
        if row.domain_name.is_none() {
            estate.mailboxes_without_domain = estate.mailboxes_without_domain.saturating_add(1);
        }

        mailboxes.push(PlannedMailbox {
            key: row.id.to_string(),
            domain: row.domain_name.clone(),
            ramp,
            accrued_ramp_days: accrued,
            penalty_bps,
            warmup_reserved_daily: warmup_reserved,
            available_from_day: 0,
            origin: MailboxOrigin::Connected,
        });
    }

    let distinct_domains = mailboxes
        .iter()
        .filter_map(|mailbox| mailbox.domain.as_deref())
        .collect::<std::collections::BTreeSet<&str>>()
        .len();
    estate.domains = u32::try_from(distinct_domains).unwrap_or(u32::MAX);

    BuiltEstate {
        mailboxes,
        estate,
        on_policy_ramp,
    }
}

/// Give a never-sent mailbox the policy ramp shape.
///
/// A mailbox with no allowance row has a real ceiling but no written-down ramp.
/// Rather than pretend it will jump straight to its ceiling, it is projected on
/// the planner's ramp — which is policy, and is counted in
/// [`EstateSnapshot::mailboxes_on_policy_ramp`] so the response can say how many
/// of its mailboxes are being assumed about rather than observed.
fn apply_policy_ramp(snapshot: &EstateSnapshot, policy: &PlannerPolicy) -> Vec<PlannedMailbox> {
    snapshot
        .mailboxes
        .iter()
        .map(|mailbox| {
            if mailbox.ramp.start == 0 && mailbox.ramp.step == 0 {
                PlannedMailbox {
                    ramp: RampShape {
                        start: policy.ramp_start,
                        step: policy.ramp_step,
                        ceiling: mailbox.ramp.ceiling,
                    },
                    ..mailbox.clone()
                }
            } else {
                mailbox.clone()
            }
        })
        .collect()
}

/// Merge the caller's overrides with what was observed and what we default to,
/// and record where every one of them came from.
fn resolve_policy(
    overrides: &PolicyOverrides,
    snapshot: &EstateSnapshot,
) -> (PlannerPolicy, Vec<PolicyInput>) {
    let defaults = PlannerPolicy::default();
    let (per_domain_daily_ceiling, per_domain_input) = per_domain_ceiling(overrides, snapshot);
    let policy = PlannerPolicy {
        per_mailbox_daily_ceiling: overrides
            .per_mailbox_daily_ceiling
            .unwrap_or(defaults.per_mailbox_daily_ceiling),
        mailboxes_per_domain: overrides
            .mailboxes_per_domain
            .unwrap_or(defaults.mailboxes_per_domain),
        ramp_start: overrides.ramp_start.unwrap_or(defaults.ramp_start),
        ramp_step: overrides.ramp_step.unwrap_or(defaults.ramp_step),
        per_domain_daily_ceiling,
        sending_days: overrides.sending_days.unwrap_or(defaults.sending_days),
        horizon_days: overrides
            .horizon_days
            .unwrap_or(defaults.horizon_days)
            .clamp(1, MAX_HORIZON_DAYS),
        new_mailbox_lead_time_days: overrides
            .new_mailbox_lead_time_days
            .unwrap_or(defaults.new_mailbox_lead_time_days),
        max_mailboxes: overrides.max_mailboxes,
    };

    let mut inputs = describe_policy_inputs(&policy, overrides);
    inputs.push(per_domain_input);
    inputs.extend(describe_observed_inputs(snapshot));
    (policy, inputs)
}

/// Which per-sending-domain ceiling is in force, and where it came from.
///
/// An override beats an observation; an observation beats nothing. The
/// *absence* of one is stated as an absence of configuration rather than as a
/// claim that no such limit exists at the operator's provider — we have not
/// measured that and cannot say it.
fn per_domain_ceiling(
    overrides: &PolicyOverrides,
    snapshot: &EstateSnapshot,
) -> (Option<u32>, PolicyInput) {
    let (value, source, note) = match (
        overrides.per_domain_daily_ceiling,
        snapshot.observed_per_domain_daily_ceiling,
    ) {
        (Some(value), _) => (
            Some(value),
            PolicySource::Operator,
            "A per-sending-domain daily ceiling you supplied for this plan.",
        ),
        (None, Some(value)) => (
            Some(value),
            PolicySource::Observed,
            "The tightest per_domain_daily_limit any campaign in this workspace sets. Read from \
             campaign_policy, not assumed.",
        ),
        (None, None) => (
            None,
            PolicySource::Observed,
            "No campaign in this workspace sets a per-sending-domain daily limit, so none is \
             applied here. That is an absence of configuration, not a statement that no such limit \
             exists at your provider.",
        ),
    };
    let rendered = value.map_or_else(|| "none".to_owned(), |value| value.to_string());
    (
        value,
        PolicyInput::new("per_domain_daily_ceiling", &rendered, source, note),
    )
}

/// The nine policy inputs, each labelled with where it came from.
fn describe_policy_inputs(policy: &PlannerPolicy, overrides: &PolicyOverrides) -> Vec<PolicyInput> {
    vec![
        PolicyInput::new(
            "per_mailbox_daily_ceiling",
            &policy.per_mailbox_daily_ceiling,
            source_of(overrides.per_mailbox_daily_ceiling.is_some()),
            "Applies only to mailboxes that do not exist yet. Every connected mailbox is projected \
             on its own daily_campaign_limit, read from its row. This default is a cautious \
             convention this project chose, not a measurement.",
        ),
        PolicyInput::new(
            "mailboxes_per_domain",
            &policy.mailboxes_per_domain,
            source_of(overrides.mailboxes_per_domain.is_some()),
            MAILBOXES_PER_DOMAIN_COPY,
        ),
        PolicyInput::new(
            "ramp_start",
            &policy.ramp_start,
            source_of(overrides.ramp_start.is_some()),
            "First-day sends for a mailbox with no allowance row yet. The shape — start small, \
             grow, hold — is ordinary industry practice; this specific number is ours and is \
             unmeasured.",
        ),
        PolicyInput::new(
            "ramp_step",
            &policy.ramp_step,
            source_of(overrides.ramp_step.is_some()),
            "Sends added per accrued ramp day. Days only accrue on days a mailbox actually sent.",
        ),
        PolicyInput::new(
            "sending_days",
            &render_days(policy.sending_days),
            source_of(overrides.sending_days.is_some()),
            "Which weekdays the curve sends on. Ramp days accrue only on days a mailbox sends, so \
             a five-day week reaches full allowance later than a seven-day one.",
        ),
        PolicyInput::new(
            "horizon_days",
            &policy.horizon_days,
            source_of(overrides.horizon_days.is_some()),
            "How far forward the curve runs. A target with no date inside this horizon is reported \
             as having no date, never as a guess.",
        ),
        PolicyInput::new(
            "new_mailbox_lead_time_days",
            &policy.new_mailbox_lead_time_days,
            source_of(overrides.new_mailbox_lead_time_days.is_some()),
            "Calendar days between adding a mailbox and its first send. Zero by default; set it to \
             what your provisioning actually takes.",
        ),
        PolicyInput::new(
            "max_mailboxes",
            &policy
                .max_mailboxes
                .map_or_else(|| "none".to_owned(), |value| value.to_string()),
            source_of(overrides.max_mailboxes.is_some()),
            "A cap on how many mailboxes you are willing to run. When set, a target beyond what \
             the capped estate reaches is reported as unreachable rather than planned around.",
        ),
    ]
}

/// The inputs that are counts of real rows.
fn describe_observed_inputs(snapshot: &EstateSnapshot) -> Vec<PolicyInput> {
    vec![
        PolicyInput::new(
            "sendable_mailboxes",
            &snapshot.estate.sendable_mailboxes,
            PolicySource::Observed,
            "Counted from your mailbox rows: active, enabled for campaigns, not retired, not \
             cooling, and with a daily limit above zero.",
        ),
        PolicyInput::new(
            "sending_domains",
            &snapshot.estate.domains,
            PolicySource::Observed,
            "Distinct sending domains under those mailboxes.",
        ),
        PolicyInput::new(
            "mailboxes_on_policy_ramp",
            &snapshot.mailboxes_on_policy_ramp,
            PolicySource::Observed,
            "Sendable mailboxes with no allowance row yet. Their ceiling is read from their row; \
             their ramp shape is the policy default above, because there is nothing to read.",
        ),
        PolicyInput::new(
            "today",
            &snapshot.today,
            PolicySource::Observed,
            "The workspace's own day, in the workspace's own time zone.",
        ),
    ]
}

/// An override supplied by the caller is theirs; anything else is ours.
const fn source_of(overridden: bool) -> PolicySource {
    if overridden {
        PolicySource::Operator
    } else {
        PolicySource::PolicyDefault
    }
}

/// `mon,tue,wed,thu,fri`.
fn render_days(days: DaySet) -> String {
    const NAMES: [(chrono::Weekday, &str); 7] = [
        (chrono::Weekday::Mon, "mon"),
        (chrono::Weekday::Tue, "tue"),
        (chrono::Weekday::Wed, "wed"),
        (chrono::Weekday::Thu, "thu"),
        (chrono::Weekday::Fri, "fri"),
        (chrono::Weekday::Sat, "sat"),
        (chrono::Weekday::Sun, "sun"),
    ];
    NAMES
        .iter()
        .filter(|(day, _)| days.contains(*day))
        .map(|(_, name)| *name)
        .collect::<Vec<&str>>()
        .join(",")
}

/// Parse `mon,tue,…` into a day set. Unknown names are refused rather than
/// dropped: a silently ignored `tues` would plan a four-day week.
pub fn parse_days(text: &str) -> core::result::Result<DaySet, String> {
    let mut days = DaySet::empty();
    for token in text.split(',') {
        let token = token.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        let day = match token.as_str() {
            "mon" => chrono::Weekday::Mon,
            "tue" => chrono::Weekday::Tue,
            "wed" => chrono::Weekday::Wed,
            "thu" => chrono::Weekday::Thu,
            "fri" => chrono::Weekday::Fri,
            "sat" => chrono::Weekday::Sat,
            "sun" => chrono::Weekday::Sun,
            other => return Err(format!("unknown day '{other}'")),
        };
        days = days.with(day);
    }
    Ok(days)
}

/// The workspace's own calendar day.
///
/// An unknown zone falls back to UTC rather than failing the request: a plan
/// computed a day out is a smaller harm than no plan, and the zone in force is
/// reported alongside the date so the fallback is visible.
fn local_today(now: DateTime<Utc>, timezone: &str) -> NaiveDate {
    timezone.parse::<chrono_tz::Tz>().map_or_else(
        |_| now.date_naive(),
        |zone| now.with_timezone(&zone).date_naive(),
    )
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn snapshot(estate: OwnedEstate, observed: Option<u32>) -> EstateSnapshot {
        EstateSnapshot {
            mailboxes: Vec::new(),
            estate,
            observed_per_domain_daily_ceiling: observed,
            mailboxes_on_policy_ramp: 0,
            today: NaiveDate::from_ymd_opt(2026, 8, 3).expect("valid date"),
            timezone: "UTC".to_owned(),
        }
    }

    #[test]
    fn an_unset_input_is_labelled_policy_and_an_override_is_labelled_operator() {
        let (_, inputs) = resolve_policy(
            &PolicyOverrides {
                per_mailbox_daily_ceiling: Some(45),
                ..PolicyOverrides::default()
            },
            &snapshot(OwnedEstate::default(), None),
        );
        let ceiling = inputs
            .iter()
            .find(|input| input.key == "per_mailbox_daily_ceiling")
            .expect("the ceiling is always reported");
        assert_eq!(ceiling.value, "45");
        assert_eq!(ceiling.source, PolicySource::Operator);

        let per_domain_count = inputs
            .iter()
            .find(|input| input.key == "mailboxes_per_domain")
            .expect("mailboxes-per-domain is always reported");
        assert_eq!(per_domain_count.source, PolicySource::PolicyDefault);
        // The verbatim copy travels with the number, always.
        assert_eq!(per_domain_count.note, MAILBOXES_PER_DOMAIN_COPY);
    }

    #[test]
    fn an_observed_per_domain_ceiling_beats_the_absence_of_one_and_says_so() {
        let (policy, inputs) = resolve_policy(
            &PolicyOverrides::default(),
            &snapshot(OwnedEstate::default(), Some(40)),
        );
        assert_eq!(policy.per_domain_daily_ceiling, Some(40));
        let input = inputs
            .iter()
            .find(|input| input.key == "per_domain_daily_ceiling")
            .expect("reported");
        assert_eq!(input.source, PolicySource::Observed);
        assert!(input.note.contains("campaign_policy"));
    }

    #[test]
    fn an_override_beats_an_observed_ceiling() {
        let (policy, inputs) = resolve_policy(
            &PolicyOverrides {
                per_domain_daily_ceiling: Some(20),
                ..PolicyOverrides::default()
            },
            &snapshot(OwnedEstate::default(), Some(40)),
        );
        assert_eq!(policy.per_domain_daily_ceiling, Some(20));
        let input = inputs
            .iter()
            .find(|input| input.key == "per_domain_daily_ceiling")
            .expect("reported");
        assert_eq!(input.source, PolicySource::Operator);
    }

    #[test]
    fn the_absence_of_a_per_domain_ceiling_is_stated_as_an_absence() {
        let (_, inputs) = resolve_policy(
            &PolicyOverrides::default(),
            &snapshot(OwnedEstate::default(), None),
        );
        let input = inputs
            .iter()
            .find(|input| input.key == "per_domain_daily_ceiling")
            .expect("reported");
        assert_eq!(input.value, "none");
        assert!(input.note.contains("absence of configuration"));
    }

    #[test]
    fn every_input_carries_a_note() {
        let (_, inputs) = resolve_policy(
            &PolicyOverrides::default(),
            &snapshot(OwnedEstate::default(), None),
        );
        assert!(inputs.len() >= 12);
        for input in &inputs {
            assert!(!input.note.is_empty(), "{} has no note", input.key);
            assert!(!input.value.is_empty(), "{} has no value", input.key);
        }
    }

    #[test]
    fn days_round_trip() {
        assert_eq!(render_days(DaySet::weekdays()), "mon,tue,wed,thu,fri");
        assert_eq!(parse_days("mon,tue,wed,thu,fri"), Ok(DaySet::weekdays()));
        assert_eq!(parse_days("SAT, sun"), Ok(DaySet::weekend()));
        assert_eq!(parse_days(""), Ok(DaySet::empty()));
        assert!(parse_days("tues").is_err());
    }

    #[test]
    fn an_unknown_timezone_falls_back_to_utc_rather_than_failing() {
        let now = DateTime::parse_from_rfc3339("2026-08-03T23:30:00Z")
            .expect("valid")
            .with_timezone(&Utc);
        assert_eq!(
            local_today(now, "Not/AZone"),
            NaiveDate::from_ymd_opt(2026, 8, 3).expect("valid date")
        );
        // Lisbon is UTC+1 in August, so 23:30Z is already the 4th there.
        assert_eq!(
            local_today(now, "Europe/Lisbon"),
            NaiveDate::from_ymd_opt(2026, 8, 4).expect("valid date")
        );
    }
}
