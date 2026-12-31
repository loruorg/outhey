//! Capacity planning: how many mailboxes and domains a daily volume needs, the
//! ramp curve that gets there, and the date the target becomes reachable.
//!
//! # Why this module exists
//!
//! The category's own tutorials make the operator do this in their head — *"five
//! mailboxes per domain, thirty a day each, so five domains is 750 a day"*. That
//! is arithmetic a product should do, once, with the result then enforced at send
//! time rather than remembered.
//!
//! # Every number here is either derived or labelled policy
//!
//! Nothing in this module is a measurement, a benchmark, or a deliverability
//! finding, and no caller may present it as one.
//!
//! - The **shape** of a ramp — start small, grow, hold at a plateau — is
//!   universal industry practice `[CONVENTION]`.
//! - The **specific numbers** in [`PlannerPolicy::default`] are `[PRODUCT]`
//!   decisions this project made because they are cautious. They are unmeasured.
//!   They ship as editable configuration, which is the honest form of an
//!   unvalidated default, and [`PolicySource`] travels with every one of them so
//!   a response can say where each came from.
//! - Everything else — today's ceiling, the plateau, the crossing date, the
//!   mailbox and domain counts — is **derived** from the ramp state and the
//!   per-mailbox limits the caller read out of the database.
//!
//! [`MAILBOXES_PER_DOMAIN_COPY`] is quoted verbatim from design-ux-flows.md
//! §2.2.2 and is load-bearing: it is the sentence that tells the operator the
//! default is a convention rather than a finding.
//!
//! # No I/O, no clock, no database
//!
//! Every function here is a pure function of its arguments, including "today",
//! which is passed in. That is what makes "a target no estate can reach" a unit
//! test rather than a hope.
//!
//! # No integer division
//!
//! The workspace denies `integer_division`, and this module is one of the
//! reasons: a truncating division in a quota calculation silently plans more
//! volume than the operator asked for. Everything here uses `div_ceil`,
//! `checked_div` or explicit saturating arithmetic.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, Duration, NaiveDate};

use crate::error::DomainError;
use crate::schedule::window::DaySet;

// ═════════════════════════════════════════════════════════════════════════════
// Policy — the editable, unmeasured half
// ═════════════════════════════════════════════════════════════════════════════

/// Per-mailbox daily sends a *planned* (not yet connected) mailbox is assumed to
/// carry. `[PRODUCT]`, unmeasured, editable.
///
/// A mailbox that already exists never uses this number: its real
/// `daily_campaign_limit` is read from the database instead.
pub const DEFAULT_PER_MAILBOX_DAILY_CEILING: u32 = 30;

/// Mailboxes placed on one sending domain. `[PRODUCT]`, unmeasured, editable.
///
/// See [`MAILBOXES_PER_DOMAIN_COPY`], which must be shown wherever this number
/// is shown.
pub const DEFAULT_MAILBOXES_PER_DOMAIN: u32 = 3;

/// Sends a planned mailbox makes on its first sending day. `[PRODUCT]`.
pub const DEFAULT_RAMP_START: u32 = 5;

/// Sends added per accrued ramp day. `[PRODUCT]`.
pub const DEFAULT_RAMP_STEP: u32 = 3;

/// How far forward the curve is projected, in calendar days. `[PRODUCT]`.
pub const DEFAULT_HORIZON_DAYS: u32 = 120;

/// The furthest a caller may push the horizon. Bounds the response size.
pub const MAX_HORIZON_DAYS: u32 = 730;

/// The most mailboxes a single plan will project. Bounds the arithmetic.
pub const MAX_PLANNED_MAILBOXES: u32 = 10_000;

/// One basis point unit: `10_000` bps is a multiplier of `1.0`.
///
/// Penalty multipliers arrive from the database as floats. They are converted
/// once, at the boundary, by [`bps_from_multiplier`], so this module does no
/// floating-point arithmetic at all — a rounding difference in a quota is a
/// silent overshoot.
pub const BPS_ONE: u32 = 10_000;

/// The mailboxes-per-domain explanation, quoted verbatim from
/// design-ux-flows.md §2.2.2.
///
/// It is quoted rather than paraphrased because it is the sentence that stops
/// the default from reading as a measurement. Render it wherever
/// [`PlannerPolicy::mailboxes_per_domain`] is rendered.
pub const MAILBOXES_PER_DOMAIN_COPY: &str = "Fewer mailboxes on a domain means one damaged mailbox \
     exposes less of that domain's reputation. We default to 3. Some teams use 5. Both are \
     conventions, not measurements — set the number you can justify.";

/// The sentence shown when no per-seat or per-domain price has been entered.
///
/// design-ux-flows.md §2.2.3: we state no price we did not receive from the
/// operator.
pub const NO_PRICES_COPY: &str = "Set your provider's per-seat price to see a monthly figure — we do \
     not resell seats and have no price of our own.";

/// Where a planner input came from.
///
/// Travels with every input in the response. A planner that cannot say which of
/// its numbers were measured and which were assumed is not a planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicySource {
    /// A shipped default. Unmeasured, editable, and never a finding.
    PolicyDefault,
    /// Supplied by the caller on this request.
    Operator,
    /// Read from the workspace's own rows — a real limit, ramp or count.
    Observed,
}

impl PolicySource {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDefault => "policy_default",
            Self::Operator => "operator",
            Self::Observed => "observed",
        }
    }
}

impl fmt::Display for PolicySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The planner's tunables. **Every field is policy, not measurement.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannerPolicy {
    /// Daily sends assumed for a mailbox that does not exist yet.
    pub per_mailbox_daily_ceiling: u32,
    /// Mailboxes placed on one sending domain.
    pub mailboxes_per_domain: u32,
    /// A planned mailbox's first-day volume.
    pub ramp_start: u32,
    /// A planned mailbox's daily increase.
    pub ramp_step: u32,
    /// A ceiling on the sends attributed to one sending domain in a day.
    ///
    /// `None` means no such ceiling is configured — not "unlimited in reality",
    /// only "this workspace has not set one". Observed from
    /// `campaign_policy.per_domain_daily_limit` when any campaign sets it.
    pub per_domain_daily_ceiling: Option<u32>,
    /// Which weekdays send. Mon–Fri by default `[PRODUCT]`.
    pub sending_days: DaySet,
    /// How far forward to project.
    pub horizon_days: u32,
    /// Calendar days before a mailbox added today starts sending.
    pub new_mailbox_lead_time_days: u32,
    /// A hard cap on how many mailboxes the operator is willing to run.
    ///
    /// `None` means unconstrained. When set and the requirement exceeds it, the
    /// planner says the target is unreachable rather than quietly planning
    /// beyond what the operator said they would run.
    pub max_mailboxes: Option<u32>,
}

impl Default for PlannerPolicy {
    fn default() -> Self {
        Self {
            per_mailbox_daily_ceiling: DEFAULT_PER_MAILBOX_DAILY_CEILING,
            mailboxes_per_domain: DEFAULT_MAILBOXES_PER_DOMAIN,
            ramp_start: DEFAULT_RAMP_START,
            ramp_step: DEFAULT_RAMP_STEP,
            per_domain_daily_ceiling: None,
            sending_days: DaySet::weekdays(),
            horizon_days: DEFAULT_HORIZON_DAYS,
            new_mailbox_lead_time_days: 0,
            max_mailboxes: None,
        }
    }
}

impl PlannerPolicy {
    /// Refuse a policy that cannot produce an answer.
    ///
    /// A zero per-mailbox ceiling or a zero mailboxes-per-domain is a division
    /// by zero dressed as a setting; returning an error beats returning a
    /// number nobody can act on.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.per_mailbox_daily_ceiling == 0 {
            return Err(DomainError::arithmetic(
                "capacity plan",
                "per_mailbox_daily_ceiling is zero, so no number of mailboxes reaches any target",
            ));
        }
        if self.mailboxes_per_domain == 0 {
            return Err(DomainError::arithmetic(
                "capacity plan",
                "mailboxes_per_domain is zero, so no number of domains holds any mailbox",
            ));
        }
        if self.horizon_days == 0 || self.horizon_days > MAX_HORIZON_DAYS {
            return Err(DomainError::arithmetic(
                "capacity plan",
                "horizon_days must be between 1 and 730",
            ));
        }
        if self.per_domain_daily_ceiling == Some(0) {
            return Err(DomainError::arithmetic(
                "capacity plan",
                "per_domain_daily_ceiling is zero, so no domain may send anything",
            ));
        }
        Ok(())
    }

    /// The ramp a mailbox that does not exist yet is planned on.
    #[must_use]
    pub const fn planned_ramp(&self) -> RampShape {
        RampShape {
            start: self.ramp_start,
            step: self.ramp_step,
            ceiling: self.per_mailbox_daily_ceiling,
        }
    }
}

/// Convert a stored penalty multiplier into basis points.
///
/// Clamped to `[0, BPS_ONE]`: a multiplier above `1.0` would be a *bonus*, and
/// planning volume above a mailbox's configured ceiling because a stored float
/// drifted high is exactly the overshoot this module exists to prevent.
#[must_use]
pub fn bps_from_multiplier(multiplier: f64) -> u32 {
    if !multiplier.is_finite() || multiplier <= 0.0 {
        return 0;
    }
    let scaled = (multiplier * f64::from(BPS_ONE)).round();
    if scaled >= f64::from(BPS_ONE) {
        return BPS_ONE;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "bounded immediately above: finite, strictly positive, and below BPS_ONE"
    )]
    let bps = scaled as u32;
    bps
}

/// Apply a basis-point multiplier, rounding **down**.
///
/// Down, always: a capacity plan that rounds up is a plan that overshoots a
/// provider's limit on the day it matters.
#[must_use]
fn apply_bps(value: u32, bps: u32) -> u32 {
    if bps >= BPS_ONE {
        return value;
    }
    u64::from(value)
        .saturating_mul(u64::from(bps))
        .checked_div(u64::from(BPS_ONE))
        .and_then(|scaled| u32::try_from(scaled).ok())
        .unwrap_or(0)
}

// ═════════════════════════════════════════════════════════════════════════════
// The ramp
// ═════════════════════════════════════════════════════════════════════════════

/// A linear ramp: `min(ceiling, start + step × (ramp_day − 1))`.
///
/// Mirrors the stored shape in `mailbox_allowance` (`ramp_start`, `ramp_step`,
/// `ramp_ceiling`), so a connected mailbox is projected on the ramp it is
/// actually on rather than on a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RampShape {
    /// Sends on the first accrued ramp day.
    pub start: u32,
    /// Sends added per accrued ramp day.
    pub step: u32,
    /// The ceiling the ramp holds at.
    pub ceiling: u32,
}

impl RampShape {
    /// Sends permitted on accrued ramp day `ramp_day`.
    ///
    /// Day `0` is zero: a mailbox that has never sent has not accrued a ramp day
    /// (design-ux-flows.md §2.5.2 — idle days do not accrue).
    #[must_use]
    pub const fn allowance_on(self, ramp_day: u32) -> u32 {
        if ramp_day == 0 {
            return 0;
        }
        let grown = self.step.saturating_mul(ramp_day.saturating_sub(1));
        let raw = self.start.saturating_add(grown);
        if raw < self.ceiling {
            raw
        } else {
            self.ceiling
        }
    }

    /// The volume this ramp eventually holds at.
    ///
    /// A ramp with a zero step never climbs, so its plateau is its start — not
    /// its ceiling. Reporting the ceiling there would promise volume the ramp
    /// will not produce.
    #[must_use]
    pub const fn plateau(self) -> u32 {
        if self.step == 0 {
            if self.start < self.ceiling {
                self.start
            } else {
                self.ceiling
            }
        } else {
            self.ceiling
        }
    }

    /// Accrued ramp days until the plateau, or `None` when it is never reached.
    #[must_use]
    pub fn days_to_plateau(self) -> Option<u32> {
        if self.start >= self.ceiling {
            return Some(1);
        }
        if self.step == 0 {
            return None;
        }
        let gap = self.ceiling.saturating_sub(self.start);
        Some(gap.div_ceil(self.step).saturating_add(1))
    }
}

/// Whether a mailbox in the plan exists or is being proposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxOrigin {
    /// A mailbox the workspace already has. Its limits and ramp are observed.
    Connected,
    /// A mailbox the plan proposes. Its limits and ramp are policy.
    Planned,
}

impl MailboxOrigin {
    /// The stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Planned => "planned",
        }
    }
}

/// One mailbox as the planner sees it.
///
/// For a [`MailboxOrigin::Connected`] mailbox every field is read from the
/// database: the ramp from `mailbox_allowance`, the ceiling from
/// `mailbox.daily_campaign_limit`, the accrued days from the accrual rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMailbox {
    /// Opaque label — the mailbox id for a connected one, a synthetic name for
    /// a planned one. Used only for reporting.
    pub key: String,
    /// The sending domain this mailbox sits on, when it has one.
    pub domain: Option<String>,
    /// The ramp it is on.
    pub ramp: RampShape,
    /// Ramp days already accrued. `0` for a mailbox that has never sent.
    pub accrued_ramp_days: u32,
    /// The penalty multiplier in force, in basis points. `BPS_ONE` is none.
    pub penalty_bps: u32,
    /// Sends reserved off the top for warmup, which campaigns never see.
    ///
    /// Warmup is subtracted **before** campaign volume is computed, because a
    /// campaign that starves warmup degrades the mailbox carrying the campaign
    /// (see `mailbox::limits::allowance`). A planner that ignored this would
    /// quote a daily ceiling the send path then refuses to honour, which is the
    /// exact failure a planner exists to prevent.
    pub warmup_reserved_daily: u32,
    /// Calendar-day offset from "today" at which it starts sending.
    pub available_from_day: u32,
    /// Whether it exists.
    pub origin: MailboxOrigin,
}

impl PlannedMailbox {
    /// The campaign volume this mailbox eventually contributes.
    ///
    /// The ramp's plateau, scaled by the penalty in force, less the warmup
    /// reservation — in that order, which is the order the send path applies
    /// them in.
    #[must_use]
    pub fn plateau_contribution(&self, policy: &PlannerPolicy) -> u32 {
        let plateau = self
            .ramp
            .plateau()
            .min(policy.per_mailbox_daily_ceiling.max(self.ramp.ceiling));
        apply_bps(plateau, self.penalty_bps).saturating_sub(self.warmup_reserved_daily)
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The curve
// ═════════════════════════════════════════════════════════════════════════════

/// One day of the projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurvePoint {
    /// The calendar date.
    pub date: NaiveDate,
    /// Whether the schedule sends on this day. Non-sending days carry zero
    /// capacity **and accrue no ramp day** — an idle mailbox does not become
    /// more trustworthy by waiting.
    pub sending_day: bool,
    /// Deliverable sends on this day, after every ceiling.
    pub daily_capacity: u32,
    /// How many mailboxes contributed a non-zero number.
    pub mailboxes_contributing: u32,
    /// Sends this day's per-domain ceiling withheld. Zero when no such ceiling
    /// is configured.
    pub withheld_by_domain_ceiling: u32,
}

/// The projection, and the dates read off it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Curve {
    /// One entry per calendar day from "today" to the horizon, inclusive.
    pub points: Vec<CurvePoint>,
    /// Capacity on the first day of the projection. Zero when today does not
    /// send.
    pub today_daily_capacity: u32,
    /// Capacity on the next day the schedule actually sends.
    pub next_sending_day_capacity: u32,
    /// The date of that day.
    pub next_sending_day: Option<NaiveDate>,
    /// The highest capacity reached inside the horizon.
    pub plateau_daily_capacity: u32,
    /// The first date that capacity is reached. `None` when nothing sends.
    pub plateau_date: Option<NaiveDate>,
    /// The target this curve was measured against, when one was given.
    pub target_daily_sends: Option<u32>,
    /// The first date capacity reaches the target. `None` means **not inside
    /// this horizon** — an honest absence, never a fabricated date.
    pub target_reached_on: Option<NaiveDate>,
    /// The horizon, so a `None` date can say what it is `None` within.
    pub horizon_days: u32,
    /// The last date of the projection.
    pub horizon_date: Option<NaiveDate>,
}

/// Project a set of mailboxes forward.
///
/// Ramp days accrue **only on sending days**, which is what makes a Mon–Fri
/// schedule reach its plateau later than a seven-day one, and is the same rule
/// the allowance writer applies.
pub fn project(
    mailboxes: &[PlannedMailbox],
    policy: &PlannerPolicy,
    today: NaiveDate,
    target_daily_sends: Option<u32>,
) -> Result<Curve, DomainError> {
    policy.validate()?;

    let mut ramp_days: Vec<u32> = mailboxes.iter().map(|m| m.accrued_ramp_days).collect();
    let capacity_hint = usize::try_from(policy.horizon_days)
        .unwrap_or(0)
        .saturating_add(1);
    let mut points: Vec<CurvePoint> = Vec::with_capacity(capacity_hint);

    for offset in 0..=policy.horizon_days {
        let date = today
            .checked_add_signed(Duration::days(i64::from(offset)))
            .ok_or_else(|| {
                DomainError::arithmetic(
                    "capacity curve",
                    "the horizon runs past the representable calendar",
                )
            })?;
        let sending_day = policy.sending_days.contains(date.weekday());

        let mut by_domain: BTreeMap<Option<&str>, u64> = BTreeMap::new();
        let mut mailboxes_contributing = 0_u32;

        if sending_day {
            for (mailbox, ramp_day) in mailboxes.iter().zip(ramp_days.iter_mut()) {
                if mailbox.available_from_day > offset {
                    continue;
                }
                // The mailbox sends today, so today accrues a ramp day.
                *ramp_day = ramp_day.saturating_add(1);
                let base = mailbox.ramp.allowance_on(*ramp_day);
                // Penalty first, then the warmup reservation off the top —
                // the same order `mailbox::limits::allowance` applies at send
                // time, so the plan and the send path agree on the number.
                let effective = apply_bps(base, mailbox.penalty_bps)
                    .saturating_sub(mailbox.warmup_reserved_daily);
                if effective > 0 {
                    mailboxes_contributing = mailboxes_contributing.saturating_add(1);
                }
                let slot = by_domain.entry(mailbox.domain.as_deref()).or_default();
                *slot = slot.saturating_add(u64::from(effective));
            }
        }

        let uncapped: u64 = by_domain.values().copied().fold(0_u64, u64::saturating_add);
        let capped: u64 = by_domain
            .iter()
            .map(
                |(domain, total)| match (domain, policy.per_domain_daily_ceiling) {
                    // A mailbox with no sending domain on file cannot be attributed
                    // to one, so no per-domain ceiling can be applied to it. That is
                    // reported as a warning rather than papered over with a guess.
                    (Some(_), Some(ceiling)) => (*total).min(u64::from(ceiling)),
                    _ => *total,
                },
            )
            .fold(0_u64, u64::saturating_add);

        points.push(CurvePoint {
            date,
            sending_day,
            daily_capacity: u32::try_from(capped).unwrap_or(u32::MAX),
            mailboxes_contributing,
            withheld_by_domain_ceiling: u32::try_from(uncapped.saturating_sub(capped))
                .unwrap_or(u32::MAX),
        });
    }

    let today_daily_capacity = points.first().map_or(0, |point| point.daily_capacity);
    let next_sending = points.iter().find(|point| point.sending_day);
    let plateau_daily_capacity = points
        .iter()
        .map(|point| point.daily_capacity)
        .max()
        .unwrap_or(0);
    let plateau_date = if plateau_daily_capacity == 0 {
        None
    } else {
        points
            .iter()
            .find(|point| point.daily_capacity == plateau_daily_capacity)
            .map(|point| point.date)
    };
    let target_reached_on = target_daily_sends.and_then(|target| {
        points
            .iter()
            .find(|point| point.daily_capacity >= target)
            .map(|point| point.date)
    });

    Ok(Curve {
        today_daily_capacity,
        next_sending_day_capacity: next_sending.map_or(0, |point| point.daily_capacity),
        next_sending_day: next_sending.map(|point| point.date),
        plateau_daily_capacity,
        plateau_date,
        target_daily_sends,
        target_reached_on,
        horizon_days: policy.horizon_days,
        horizon_date: points.last().map(|point| point.date),
        points,
    })
}

// ═════════════════════════════════════════════════════════════════════════════
// The estate
// ═════════════════════════════════════════════════════════════════════════════

/// What the workspace already owns. Every field is a count of real rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwnedEstate {
    /// Live mailboxes, whatever their state.
    pub total_mailboxes: u32,
    /// Mailboxes whose state permits campaign sending today.
    pub sendable_mailboxes: u32,
    /// Mailboxes in a fault state the operator must act on.
    pub mailboxes_needing_attention: u32,
    /// Distinct sending domains under the sendable mailboxes.
    pub domains: u32,
    /// Sendable mailboxes with no sending domain on file.
    pub mailboxes_without_domain: u32,
    /// Sendable mailboxes still climbing a ramp.
    pub mailboxes_ramping: u32,
}

/// Summarise a set of mailboxes into an estate.
#[must_use]
pub fn summarise(mailboxes: &[PlannedMailbox]) -> OwnedEstate {
    let mut domains: BTreeSet<&str> = BTreeSet::new();
    let mut without_domain = 0_u32;
    let mut ramping = 0_u32;
    for mailbox in mailboxes {
        match mailbox.domain.as_deref() {
            Some(domain) => {
                domains.insert(domain);
            }
            None => without_domain = without_domain.saturating_add(1),
        }
        if mailbox
            .ramp
            .days_to_plateau()
            .is_some_and(|full| mailbox.accrued_ramp_days < full)
        {
            ramping = ramping.saturating_add(1);
        }
    }
    let count = u32::try_from(mailboxes.len()).unwrap_or(u32::MAX);
    OwnedEstate {
        total_mailboxes: count,
        sendable_mailboxes: count,
        mailboxes_needing_attention: 0,
        domains: u32::try_from(domains.len()).unwrap_or(u32::MAX),
        mailboxes_without_domain: without_domain,
        mailboxes_ramping: ramping,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The requirement
// ═════════════════════════════════════════════════════════════════════════════

/// What a target costs in mailboxes and domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// The target the operator asked for.
    pub target_daily_sends: u32,
    /// What the estate already reaches at its plateau.
    pub estate_plateau_daily: u32,
    /// Target minus estate plateau, floored at zero.
    pub shortfall_daily: u32,
    /// Mailboxes to add. Derived: `ceil(shortfall ÷ per_mailbox_daily_ceiling)`.
    pub mailboxes_to_add: u32,
    /// Sendable mailboxes already owned.
    pub mailboxes_owned: u32,
    /// Owned plus added.
    pub mailboxes_total: u32,
    /// Domains to add, from the placement in [`place_new_mailboxes`].
    pub domains_to_add: u32,
    /// Domains already owned.
    pub domains_owned: u32,
    /// Owned plus added.
    pub domains_total: u32,
    /// The per-mailbox figure used for the mailboxes that do not exist yet.
    /// **Policy**, not a measurement.
    pub assumed_per_mailbox_daily_ceiling: u32,
    /// Whether `max_mailboxes` stopped the plan short of the target.
    pub capped_by_max_mailboxes: bool,
}

/// Mailboxes needed to cover a shortfall at a given per-mailbox ceiling.
pub fn mailboxes_for_shortfall(
    shortfall_daily: u32,
    per_mailbox_daily_ceiling: u32,
) -> Result<u32, DomainError> {
    if per_mailbox_daily_ceiling == 0 {
        return Err(DomainError::arithmetic(
            "capacity plan",
            "per_mailbox_daily_ceiling is zero, so no number of mailboxes covers a shortfall",
        ));
    }
    Ok(shortfall_daily.div_ceil(per_mailbox_daily_ceiling))
}

/// Domains needed to hold `mailboxes` at `mailboxes_per_domain`.
pub fn domains_for_mailboxes(
    mailboxes: u32,
    mailboxes_per_domain: u32,
) -> Result<u32, DomainError> {
    if mailboxes_per_domain == 0 {
        return Err(DomainError::arithmetic(
            "capacity plan",
            "mailboxes_per_domain is zero, so no number of domains holds any mailbox",
        ));
    }
    Ok(mailboxes.div_ceil(mailboxes_per_domain))
}

/// Where the new mailboxes go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The proposed mailboxes, with a domain assigned to each.
    pub mailboxes: Vec<PlannedMailbox>,
    /// How many new sending domains the placement needs.
    pub new_domains: u32,
    /// The names the new domains were given. Placeholders, not registrations.
    pub new_domain_labels: Vec<String>,
    /// How many of the new mailboxes went onto domains already owned.
    pub placed_on_existing_domains: u32,
}

/// Assign `count` new mailboxes to domains.
///
/// Existing domains are filled to [`PlannerPolicy::mailboxes_per_domain`] first,
/// then new domains are opened. When a per-domain daily ceiling is in force the
/// placement also opens enough domains that the ceiling itself does not bind
/// below the target — otherwise the plan would recommend mailboxes that the
/// domain ceiling then refuses to let send.
pub fn place_new_mailboxes(
    owned: &[PlannedMailbox],
    count: u32,
    target_daily_sends: Option<u32>,
    policy: &PlannerPolicy,
    today_offset: u32,
) -> Result<Placement, DomainError> {
    policy.validate()?;
    if count > MAX_PLANNED_MAILBOXES {
        return Err(DomainError::arithmetic(
            "capacity plan",
            "the plan needs more mailboxes than this planner will project",
        ));
    }

    // How full each owned domain already is.
    let mut occupancy: BTreeMap<String, u32> = BTreeMap::new();
    for mailbox in owned {
        if let Some(domain) = mailbox.domain.as_deref() {
            let slot = occupancy.entry(domain.to_owned()).or_default();
            *slot = slot.saturating_add(1);
        }
    }

    // A per-domain ceiling sets a floor on how many domains the target needs,
    // independent of how many mailboxes it needs.
    let domains_for_ceiling = match (policy.per_domain_daily_ceiling, target_daily_sends) {
        (Some(ceiling), Some(target)) if ceiling > 0 => target.div_ceil(ceiling),
        _ => 0,
    };

    let mut placed_on_existing = 0_u32;
    let mut new_domain_labels: Vec<String> = Vec::new();
    let mut mailboxes: Vec<PlannedMailbox> = Vec::new();
    let ramp = policy.planned_ramp();

    for index in 0..count {
        // Reuse an owned domain only when no per-domain ceiling is in force:
        // with one, spreading across fresh domains is what actually buys the
        // volume, and packing an existing domain buys nothing.
        let reusable = if policy.per_domain_daily_ceiling.is_some() {
            None
        } else {
            occupancy
                .iter()
                .find(|(_, used)| **used < policy.mailboxes_per_domain)
                .map(|(domain, _)| domain.clone())
        };
        let domain = if let Some(domain) = reusable {
            placed_on_existing = placed_on_existing.saturating_add(1);
            domain
        } else {
            // The newest planned domain with room, or a fresh one.
            let with_room = new_domain_labels
                .iter()
                .find(|label| {
                    occupancy.get(*label).copied().unwrap_or(0) < policy.mailboxes_per_domain
                })
                .cloned();
            with_room.unwrap_or_else(|| {
                let next = new_domain_labels.len().saturating_add(1);
                let label = format!("planned domain {next}");
                new_domain_labels.push(label.clone());
                label
            })
        };
        let slot = occupancy.entry(domain.clone()).or_default();
        *slot = slot.saturating_add(1);
        mailboxes.push(PlannedMailbox {
            key: format!("planned mailbox {}", index.saturating_add(1)),
            domain: Some(domain),
            ramp,
            accrued_ramp_days: 0,
            penalty_bps: BPS_ONE,
            // A mailbox that does not exist has no warmup settings to read, so
            // none is assumed. The plan therefore states the *campaign* ceiling
            // a new mailbox reaches before any warmup reservation is configured
            // against it, and `mailboxes_on_policy_ramp` says how many mailboxes
            // are being assumed about rather than read.
            warmup_reserved_daily: 0,
            available_from_day: today_offset,
            origin: MailboxOrigin::Planned,
        });
    }

    // Open any further domains the per-domain ceiling demands, and rebalance the
    // planned mailboxes evenly across every new domain.
    let owned_domains = u32::try_from(
        owned
            .iter()
            .filter_map(|mailbox| mailbox.domain.as_deref())
            .collect::<BTreeSet<&str>>()
            .len(),
    )
    .unwrap_or(u32::MAX);
    let have = owned_domains.saturating_add(u32::try_from(new_domain_labels.len()).unwrap_or(0));
    if domains_for_ceiling > have {
        let extra = domains_for_ceiling.saturating_sub(have);
        for _ in 0..extra {
            let next = new_domain_labels.len().saturating_add(1);
            new_domain_labels.push(format!("planned domain {next}"));
        }
        for (index, mailbox) in mailboxes.iter_mut().enumerate() {
            if new_domain_labels.is_empty() {
                continue;
            }
            let slot = index.checked_rem(new_domain_labels.len()).unwrap_or(0);
            mailbox.domain = new_domain_labels.get(slot).cloned();
        }
    }

    Ok(Placement {
        new_domains: u32::try_from(new_domain_labels.len()).unwrap_or(u32::MAX),
        new_domain_labels,
        placed_on_existing_domains: placed_on_existing,
        mailboxes,
    })
}

// ═════════════════════════════════════════════════════════════════════════════
// Warnings
// ═════════════════════════════════════════════════════════════════════════════

/// Something true about this plan that the operator should read.
///
/// Every variant is a statement about the operator's own inputs or rows. None
/// states a rate, a benchmark, or a deliverability outcome, because this project
/// has none to state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannerWarning {
    /// No mailbox in the estate can send today.
    NoSendableMailboxes,
    /// The schedule has no sending days, so the curve is flat at zero forever.
    NoSendingDays,
    /// The target is already inside one day's capacity.
    TargetBelowTodaysCapacity {
        /// The target.
        target_daily_sends: u32,
        /// What the estate already does today.
        today_daily_capacity: u32,
    },
    /// The target needs more per mailbox than the per-mailbox ceiling allows,
    /// at the mailbox count in the plan.
    TargetExceedsPerMailboxCeiling {
        /// The target.
        target_daily_sends: u32,
        /// Mailboxes available.
        mailboxes: u32,
        /// The ceiling each may carry.
        per_mailbox_daily_ceiling: u32,
    },
    /// The plan does not reach the target inside the horizon.
    TargetNotReachedInHorizon {
        /// The target.
        target_daily_sends: u32,
        /// The highest capacity inside the horizon.
        plateau_daily_capacity: u32,
        /// How far the projection ran.
        horizon_days: u32,
    },
    /// The operator's own mailbox cap stops the plan short of the target.
    TargetUnreachableUnderMailboxCap {
        /// The target.
        target_daily_sends: u32,
        /// The cap the operator set.
        max_mailboxes: u32,
        /// The most the capped estate reaches.
        best_daily_capacity: u32,
    },
    /// Mailboxes-per-domain is above the highest number the category's own
    /// guides use. A convention, not a measurement — see
    /// [`MAILBOXES_PER_DOMAIN_COPY`].
    MailboxesPerDomainAboveConvention {
        /// The value set.
        value: u32,
    },
    /// Every sendable mailbox sits on one domain.
    AllMailboxesOnOneDomain {
        /// How many.
        mailboxes: u32,
    },
    /// Some sendable mailboxes have no sending domain on file, so no
    /// per-domain ceiling can be applied to them.
    MailboxesWithoutDomain {
        /// How many.
        mailboxes: u32,
    },
    /// A domain's first day already carries `ramp_start × mailboxes`, which is
    /// above the per-domain daily ceiling in force.
    RampStartExceedsDomainCeiling {
        /// The domain's first-day total.
        first_day_total: u32,
        /// The ceiling it exceeds.
        per_domain_daily_ceiling: u32,
    },
    /// A per-domain daily ceiling is withholding volume the mailboxes could
    /// otherwise send.
    DomainCeilingWithholdingVolume {
        /// How much, on the day it bites hardest.
        withheld_daily: u32,
    },
}

impl PlannerWarning {
    /// The stable machine code. Clients key off this, never off the message.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match *self {
            Self::NoSendableMailboxes => "no_sendable_mailboxes",
            Self::NoSendingDays => "no_sending_days",
            Self::TargetBelowTodaysCapacity { .. } => "target_below_todays_capacity",
            Self::TargetExceedsPerMailboxCeiling { .. } => "target_exceeds_per_mailbox_ceiling",
            Self::TargetNotReachedInHorizon { .. } => "target_not_reached_in_horizon",
            Self::TargetUnreachableUnderMailboxCap { .. } => "target_unreachable_under_mailbox_cap",
            Self::MailboxesPerDomainAboveConvention { .. } => {
                "mailboxes_per_domain_above_convention"
            }
            Self::AllMailboxesOnOneDomain { .. } => "all_mailboxes_on_one_domain",
            Self::MailboxesWithoutDomain { .. } => "mailboxes_without_domain",
            Self::RampStartExceedsDomainCeiling { .. } => "ramp_start_exceeds_domain_ceiling",
            Self::DomainCeilingWithholdingVolume { .. } => "domain_ceiling_withholding_volume",
        }
    }

    /// A sentence naming what was observed. No rates, no benchmarks.
    #[must_use]
    pub fn message(&self) -> String {
        match *self {
            Self::NoSendableMailboxes => {
                "No connected mailbox can send today, so the estate's ceiling is zero.".to_owned()
            }
            Self::NoSendingDays => {
                "The schedule has no sending days, so capacity never rises above zero.".to_owned()
            }
            Self::TargetBelowTodaysCapacity {
                target_daily_sends,
                today_daily_capacity,
            } => format!(
                "The target of {target_daily_sends}/day is already inside today's capacity of \
                 {today_daily_capacity}/day. No mailboxes need to be added."
            ),
            Self::TargetExceedsPerMailboxCeiling {
                target_daily_sends,
                mailboxes,
                per_mailbox_daily_ceiling,
            } => format!(
                "{target_daily_sends}/day across {mailboxes} mailboxes is more than the \
                 per-mailbox ceiling of {per_mailbox_daily_ceiling}/day permits. The planner will \
                 not solve this by raising the per-mailbox ceiling; add mailboxes or lower the \
                 target."
            ),
            Self::TargetNotReachedInHorizon {
                target_daily_sends,
                plateau_daily_capacity,
                horizon_days,
            } => format!(
                "This plan reaches {plateau_daily_capacity}/day within {horizon_days} days, which \
                 is short of {target_daily_sends}/day. There is no date to show inside that \
                 horizon."
            ),
            Self::TargetUnreachableUnderMailboxCap {
                target_daily_sends,
                max_mailboxes,
                best_daily_capacity,
            } => format!(
                "Capped at {max_mailboxes} mailboxes, this estate reaches \
                 {best_daily_capacity}/day, so {target_daily_sends}/day is not reachable under \
                 that cap."
            ),
            Self::MailboxesPerDomainAboveConvention { value } => {
                format!("You have set {value} mailboxes per domain. {MAILBOXES_PER_DOMAIN_COPY}")
            }
            Self::AllMailboxesOnOneDomain { mailboxes } => format!(
                "All {mailboxes} sendable mailboxes sit on one sending domain, so every \
                 per-mailbox ramp shares that domain's reputation."
            ),
            Self::MailboxesWithoutDomain { mailboxes } => format!(
                "{mailboxes} sendable mailboxes have no sending domain on file, so no per-domain \
                 ceiling can be applied to them and they are not counted towards a domain."
            ),
            Self::RampStartExceedsDomainCeiling {
                first_day_total,
                per_domain_daily_ceiling,
            } => format!(
                "The planned mailboxes' first sending day totals {first_day_total} on one domain, \
                 above the per-domain ceiling of {per_domain_daily_ceiling}/day in force."
            ),
            Self::DomainCeilingWithholdingVolume { withheld_daily } => format!(
                "A per-domain daily ceiling is withholding up to {withheld_daily} sends a day that \
                 the mailboxes would otherwise be allowed. Add domains, or raise the ceiling if \
                 you can justify it."
            ),
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// Cost — only in the operator's own numbers
// ═════════════════════════════════════════════════════════════════════════════

/// Prices the operator entered. We state no price we did not receive from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OperatorPrices {
    /// Per mailbox seat, per month, in minor units.
    pub seat_minor_per_month: Option<u64>,
    /// Per sending domain, per year, in minor units.
    pub domain_minor_per_year: Option<u64>,
}

impl OperatorPrices {
    /// Whether anything was entered at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.seat_minor_per_month.is_none() && self.domain_minor_per_year.is_none()
    }
}

/// A monthly figure, entirely in the operator's own prices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_field_names,
    reason = "every field is a monetary amount over the same period; dropping the suffix leaves `seats` and `domains` reading as counts, which is exactly the confusion a cost line must not create"
)]
pub struct CostEstimate {
    /// Seats × the operator's seat price.
    pub seats_minor_per_month: Option<u64>,
    /// Domains × the operator's domain price, amortised to a month.
    pub domains_minor_per_month: Option<u64>,
    /// The two added, when both were entered.
    pub total_minor_per_month: Option<u64>,
}

/// Price a plan. Returns `None` figures for anything the operator did not enter.
///
/// The annual domain price is amortised by rounding **up** to the next minor
/// unit: a cost line that rounds down understates what the operator will pay.
#[must_use]
pub fn cost_estimate(mailboxes: u32, domains: u32, prices: &OperatorPrices) -> CostEstimate {
    let seats = prices
        .seat_minor_per_month
        .map(|price| price.saturating_mul(u64::from(mailboxes)));
    let domains_month = prices
        .domain_minor_per_year
        .map(|price| price.saturating_mul(u64::from(domains)).div_ceil(12));
    let total = match (seats, domains_month) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    CostEstimate {
        seats_minor_per_month: seats,
        domains_minor_per_month: domains_month,
        total_minor_per_month: total,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// The plans
// ═════════════════════════════════════════════════════════════════════════════

/// What adding mailboxes would buy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhatIf {
    /// How many were added.
    pub add_mailboxes: u32,
    /// How many new domains that needs.
    pub new_domains: u32,
    /// The plateau the enlarged estate reaches.
    pub plateau_daily_capacity: u32,
    /// The increase over the estate as it stands.
    pub plateau_daily_gain: u32,
    /// When the enlarged estate reaches that plateau.
    pub plateau_date: Option<NaiveDate>,
    /// When it would reach the target, when one was given.
    pub target_reached_on: Option<NaiveDate>,
}

/// A finished plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The day the plan was computed for.
    pub today: NaiveDate,
    /// The estate as it stands, from real rows.
    pub estate: OwnedEstate,
    /// What the estate alone does today.
    pub estate_today_daily_capacity: u32,
    /// What the estate alone eventually does.
    pub estate_plateau_daily_capacity: u32,
    /// When it gets there.
    pub estate_plateau_date: Option<NaiveDate>,
    /// The requirement, when the operator stated a target.
    pub requirement: Option<Requirement>,
    /// The curve for the plan — the estate plus anything the plan proposes.
    pub curve: Curve,
    /// The proposed mailboxes and the domains they need.
    pub placement: Option<Placement>,
    /// Everything true about this plan the operator should read.
    pub warnings: Vec<PlannerWarning>,
    /// What adding more would buy.
    pub what_if: Option<WhatIf>,
    /// The cost, in the operator's own prices, or all-`None` when they entered
    /// none.
    pub cost: CostEstimate,
}

/// Plan from a target daily volume.
///
/// The operator states the volume they want; the plan returns the mailboxes and
/// domains it takes, the curve, and the date it becomes reachable.
///
/// **The planner never solves a shortfall by raising a per-mailbox limit**, and
/// says so in [`PlannerWarning::TargetExceedsPerMailboxCeiling`]. Raising the
/// limit is the one lever that changes the number without changing the estate,
/// which is why it is the one lever this refuses to pull.
pub fn plan_from_target(
    owned: &[PlannedMailbox],
    estate: OwnedEstate,
    target_daily_sends: u32,
    policy: &PlannerPolicy,
    prices: &OperatorPrices,
    today: NaiveDate,
) -> Result<Plan, DomainError> {
    policy.validate()?;

    let estate_curve = project(owned, policy, today, Some(target_daily_sends))?;
    let estate_plateau = estate_curve.plateau_daily_capacity;
    let shortfall = target_daily_sends.saturating_sub(estate_plateau);

    let wanted = mailboxes_for_shortfall(shortfall, policy.per_mailbox_daily_ceiling)?;
    let allowed_total = policy
        .max_mailboxes
        .map_or(estate.sendable_mailboxes.saturating_add(wanted), |cap| {
            cap.max(estate.sendable_mailboxes)
        });
    let to_add = wanted.min(allowed_total.saturating_sub(estate.sendable_mailboxes));
    let capped_by_max = to_add < wanted;

    let placement = place_new_mailboxes(
        owned,
        to_add,
        Some(target_daily_sends),
        policy,
        policy.new_mailbox_lead_time_days,
    )?;

    let mut combined: Vec<PlannedMailbox> = owned.to_vec();
    combined.extend(placement.mailboxes.iter().cloned());
    let curve = project(&combined, policy, today, Some(target_daily_sends))?;

    let mailboxes_total = estate.sendable_mailboxes.saturating_add(to_add);
    let domains_total = estate.domains.saturating_add(placement.new_domains);
    let requirement = Requirement {
        target_daily_sends,
        estate_plateau_daily: estate_plateau,
        shortfall_daily: shortfall,
        mailboxes_to_add: to_add,
        mailboxes_owned: estate.sendable_mailboxes,
        mailboxes_total,
        domains_to_add: placement.new_domains,
        domains_owned: estate.domains,
        domains_total,
        assumed_per_mailbox_daily_ceiling: policy.per_mailbox_daily_ceiling,
        capped_by_max_mailboxes: capped_by_max,
    };

    let mut warnings = base_warnings(owned, &estate, policy, &curve);
    if target_daily_sends > 0 && estate_curve.today_daily_capacity >= target_daily_sends {
        warnings.push(PlannerWarning::TargetBelowTodaysCapacity {
            target_daily_sends,
            today_daily_capacity: estate_curve.today_daily_capacity,
        });
    }
    if capped_by_max {
        warnings.push(PlannerWarning::TargetUnreachableUnderMailboxCap {
            target_daily_sends,
            max_mailboxes: policy.max_mailboxes.unwrap_or(mailboxes_total),
            best_daily_capacity: curve.plateau_daily_capacity,
        });
    }
    if mailboxes_total > 0
        && target_daily_sends > mailboxes_total.saturating_mul(policy.per_mailbox_daily_ceiling)
    {
        warnings.push(PlannerWarning::TargetExceedsPerMailboxCeiling {
            target_daily_sends,
            mailboxes: mailboxes_total,
            per_mailbox_daily_ceiling: policy.per_mailbox_daily_ceiling,
        });
    }
    if curve.target_reached_on.is_none() && target_daily_sends > 0 {
        warnings.push(PlannerWarning::TargetNotReachedInHorizon {
            target_daily_sends,
            plateau_daily_capacity: curve.plateau_daily_capacity,
            horizon_days: policy.horizon_days,
        });
    }
    if let Some(ceiling) = policy.per_domain_daily_ceiling {
        let first_day = policy
            .ramp_start
            .saturating_mul(policy.mailboxes_per_domain);
        if to_add > 0 && first_day > ceiling {
            warnings.push(PlannerWarning::RampStartExceedsDomainCeiling {
                first_day_total: first_day,
                per_domain_daily_ceiling: ceiling,
            });
        }
    }

    Ok(Plan {
        today,
        estate,
        estate_today_daily_capacity: estate_curve.today_daily_capacity,
        estate_plateau_daily_capacity: estate_plateau,
        estate_plateau_date: estate_curve.plateau_date,
        requirement: Some(requirement),
        curve,
        placement: Some(placement),
        warnings,
        what_if: None,
        cost: cost_estimate(mailboxes_total, domains_total, prices),
    })
}

/// Plan from the estate the operator already owns.
///
/// No target is asserted. The answer is the safe daily ceiling those mailboxes
/// support today, where it plateaus and when, and — when `add_mailboxes` is
/// given — what adding that many more would buy.
pub fn plan_from_estate(
    owned: &[PlannedMailbox],
    estate: OwnedEstate,
    add_mailboxes: Option<u32>,
    target_daily_sends: Option<u32>,
    policy: &PlannerPolicy,
    prices: &OperatorPrices,
    today: NaiveDate,
) -> Result<Plan, DomainError> {
    policy.validate()?;

    let curve = project(owned, policy, today, target_daily_sends)?;
    let mut warnings = base_warnings(owned, &estate, policy, &curve);

    if let Some(target) = target_daily_sends {
        if target > 0 && curve.today_daily_capacity >= target {
            warnings.push(PlannerWarning::TargetBelowTodaysCapacity {
                target_daily_sends: target,
                today_daily_capacity: curve.today_daily_capacity,
            });
        }
        if target > 0 && curve.target_reached_on.is_none() {
            warnings.push(PlannerWarning::TargetNotReachedInHorizon {
                target_daily_sends: target,
                plateau_daily_capacity: curve.plateau_daily_capacity,
                horizon_days: policy.horizon_days,
            });
        }
    }

    let what_if = match add_mailboxes {
        None | Some(0) => None,
        Some(count) => {
            let placement = place_new_mailboxes(
                owned,
                count,
                target_daily_sends,
                policy,
                policy.new_mailbox_lead_time_days,
            )?;
            let mut combined: Vec<PlannedMailbox> = owned.to_vec();
            combined.extend(placement.mailboxes.iter().cloned());
            let enlarged = project(&combined, policy, today, target_daily_sends)?;
            Some(WhatIf {
                add_mailboxes: count,
                new_domains: placement.new_domains,
                plateau_daily_capacity: enlarged.plateau_daily_capacity,
                plateau_daily_gain: enlarged
                    .plateau_daily_capacity
                    .saturating_sub(curve.plateau_daily_capacity),
                plateau_date: enlarged.plateau_date,
                target_reached_on: enlarged.target_reached_on,
            })
        }
    };

    Ok(Plan {
        today,
        estate,
        estate_today_daily_capacity: curve.today_daily_capacity,
        estate_plateau_daily_capacity: curve.plateau_daily_capacity,
        estate_plateau_date: curve.plateau_date,
        requirement: None,
        curve,
        placement: None,
        warnings,
        what_if,
        cost: cost_estimate(estate.sendable_mailboxes, estate.domains, prices),
    })
}

/// The warnings that depend only on the estate and the curve.
fn base_warnings(
    owned: &[PlannedMailbox],
    estate: &OwnedEstate,
    policy: &PlannerPolicy,
    curve: &Curve,
) -> Vec<PlannerWarning> {
    let mut warnings = Vec::new();
    if policy.sending_days.is_empty() {
        warnings.push(PlannerWarning::NoSendingDays);
    }
    if owned.is_empty() || estate.sendable_mailboxes == 0 {
        warnings.push(PlannerWarning::NoSendableMailboxes);
    }
    if policy.mailboxes_per_domain > 5 {
        warnings.push(PlannerWarning::MailboxesPerDomainAboveConvention {
            value: policy.mailboxes_per_domain,
        });
    }
    if estate.domains == 1 && estate.sendable_mailboxes > 1 {
        warnings.push(PlannerWarning::AllMailboxesOnOneDomain {
            mailboxes: estate.sendable_mailboxes,
        });
    }
    if estate.mailboxes_without_domain > 0 {
        warnings.push(PlannerWarning::MailboxesWithoutDomain {
            mailboxes: estate.mailboxes_without_domain,
        });
    }
    let withheld = curve
        .points
        .iter()
        .map(|point| point.withheld_by_domain_ceiling)
        .max()
        .unwrap_or(0);
    if withheld > 0 {
        warnings.push(PlannerWarning::DomainCeilingWithholdingVolume {
            withheld_daily: withheld,
        });
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Monday.
    fn monday() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 8, 3).expect("valid date")
    }

    fn connected(key: &str, domain: Option<&str>, ceiling: u32, accrued: u32) -> PlannedMailbox {
        PlannedMailbox {
            key: key.to_owned(),
            domain: domain.map(str::to_owned),
            ramp: RampShape {
                start: 5,
                step: 3,
                ceiling,
            },
            accrued_ramp_days: accrued,
            penalty_bps: BPS_ONE,
            warmup_reserved_daily: 0,
            available_from_day: 0,
            origin: MailboxOrigin::Connected,
        }
    }

    // ── the ramp ────────────────────────────────────────────────────────────

    #[test]
    fn ramp_day_zero_is_zero() {
        let ramp = RampShape {
            start: 5,
            step: 3,
            ceiling: 30,
        };
        assert_eq!(ramp.allowance_on(0), 0);
        assert_eq!(ramp.allowance_on(1), 5);
        assert_eq!(ramp.allowance_on(2), 8);
        assert_eq!(ramp.allowance_on(9), 29);
        assert_eq!(ramp.allowance_on(10), 30);
        assert_eq!(ramp.allowance_on(1_000), 30);
    }

    #[test]
    fn a_zero_step_ramp_never_reaches_its_ceiling_and_says_so() {
        let ramp = RampShape {
            start: 5,
            step: 0,
            ceiling: 30,
        };
        assert_eq!(ramp.plateau(), 5);
        assert_eq!(ramp.days_to_plateau(), None);
    }

    #[test]
    fn a_start_at_or_above_the_ceiling_plateaus_on_day_one() {
        let ramp = RampShape {
            start: 50,
            step: 3,
            ceiling: 30,
        };
        assert_eq!(ramp.allowance_on(1), 30);
        assert_eq!(ramp.days_to_plateau(), Some(1));
    }

    // ── penalties ───────────────────────────────────────────────────────────

    #[test]
    fn a_penalty_multiplier_above_one_is_never_a_bonus() {
        assert_eq!(bps_from_multiplier(1.4), BPS_ONE);
        assert_eq!(apply_bps(30, bps_from_multiplier(1.4)), 30);
    }

    #[test]
    fn a_warmup_reservation_comes_off_the_top_before_campaigns_see_it() {
        let mut mailbox = connected("a", Some("acme.com"), 30, 40);
        mailbox.warmup_reserved_daily = 8;
        let policy = PlannerPolicy::default();
        assert_eq!(mailbox.plateau_contribution(&policy), 22, "30 − 8");
        let curve = project(&[mailbox], &policy, monday(), None).expect("valid");
        assert_eq!(curve.today_daily_capacity, 22);
    }

    #[test]
    fn a_reservation_larger_than_the_allowance_leaves_zero_not_a_negative() {
        let mut mailbox = connected("a", Some("acme.com"), 30, 0);
        mailbox.warmup_reserved_daily = 40;
        let curve = project(&[mailbox], &PlannerPolicy::default(), monday(), None).expect("valid");
        assert_eq!(curve.today_daily_capacity, 0);
        assert_eq!(curve.plateau_daily_capacity, 0);
    }

    #[test]
    fn a_penalty_rounds_down() {
        // 0.5 × 25 = 12.5 → 12, never 13.
        assert_eq!(apply_bps(25, bps_from_multiplier(0.5)), 12);
        assert_eq!(bps_from_multiplier(f64::NAN), 0);
        assert_eq!(bps_from_multiplier(-1.0), 0);
    }

    // ── the curve ───────────────────────────────────────────────────────────

    #[test]
    fn weekends_carry_no_capacity_and_accrue_no_ramp_day() {
        let mailboxes = vec![connected("a", Some("acme.com"), 30, 0)];
        let curve = project(&mailboxes, &PlannerPolicy::default(), monday(), None)
            .expect("policy is valid");
        // Mon..Fri accrue days 1..5, Sat and Sun are zero, Monday resumes at 6.
        let mon = curve.points.first().expect("a first point");
        assert_eq!(mon.daily_capacity, 5);
        let sat = curve.points.get(5).expect("saturday");
        assert!(!sat.sending_day);
        assert_eq!(sat.daily_capacity, 0);
        let next_mon = curve.points.get(7).expect("next monday");
        assert!(next_mon.sending_day);
        // Ramp day 6 → 5 + 3×5 = 20.
        assert_eq!(next_mon.daily_capacity, 20);
    }

    #[test]
    fn a_per_domain_ceiling_caps_the_domain_not_the_sum() {
        let mailboxes = vec![
            connected("a", Some("acme.com"), 30, 20),
            connected("b", Some("acme.com"), 30, 20),
            connected("c", Some("other.com"), 30, 20),
        ];
        let policy = PlannerPolicy {
            per_domain_daily_ceiling: Some(40),
            ..PlannerPolicy::default()
        };
        let curve = project(&mailboxes, &policy, monday(), None).expect("policy is valid");
        // acme.com: 30 + 30 = 60, capped to 40. other.com: 30. Total 70.
        assert_eq!(curve.today_daily_capacity, 70);
        let today = curve.points.first().expect("a first point");
        assert_eq!(today.withheld_by_domain_ceiling, 20);
    }

    // ── the edge cases the brief names ──────────────────────────────────────

    #[test]
    fn zero_mailboxes_is_zero_capacity_and_no_date() {
        let policy = PlannerPolicy::default();
        let plan = plan_from_estate(
            &[],
            OwnedEstate::default(),
            None,
            Some(750),
            &policy,
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        assert_eq!(plan.estate_today_daily_capacity, 0);
        assert_eq!(plan.estate_plateau_daily_capacity, 0);
        assert_eq!(plan.estate_plateau_date, None);
        assert_eq!(plan.curve.target_reached_on, None);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.code() == "no_sendable_mailboxes")
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.code() == "target_not_reached_in_horizon")
        );
    }

    #[test]
    fn zero_mailboxes_planning_from_a_target_still_produces_a_requirement() {
        let policy = PlannerPolicy::default();
        let plan = plan_from_target(
            &[],
            OwnedEstate::default(),
            750,
            &policy,
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        let requirement = plan.requirement.expect("a target plan has a requirement");
        // 750 ÷ 30 = 25 mailboxes; 25 ÷ 3 = 9 domains (ceil).
        assert_eq!(requirement.mailboxes_to_add, 25);
        assert_eq!(requirement.mailboxes_total, 25);
        assert_eq!(requirement.domains_to_add, 9);
        assert_eq!(plan.curve.plateau_daily_capacity, 750);
        assert!(plan.curve.target_reached_on.is_some());
    }

    #[test]
    fn a_target_below_one_days_capacity_asks_for_nothing() {
        let mailboxes: Vec<PlannedMailbox> = (0..6)
            .map(|index| connected(&format!("m{index}"), Some("acme.com"), 30, 40))
            .collect();
        let estate = OwnedEstate {
            total_mailboxes: 6,
            sendable_mailboxes: 6,
            domains: 1,
            ..OwnedEstate::default()
        };
        let plan = plan_from_target(
            &mailboxes,
            estate,
            100,
            &PlannerPolicy::default(),
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        let requirement = plan.requirement.expect("a requirement");
        assert_eq!(requirement.shortfall_daily, 0);
        assert_eq!(requirement.mailboxes_to_add, 0);
        assert_eq!(requirement.domains_to_add, 0);
        assert_eq!(plan.curve.target_reached_on, Some(monday()));
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.code() == "target_below_todays_capacity")
        );
    }

    #[test]
    fn a_target_no_estate_can_reach_returns_no_date_and_says_why() {
        let mailboxes: Vec<PlannedMailbox> = (0..4)
            .map(|index| connected(&format!("m{index}"), Some("acme.com"), 30, 40))
            .collect();
        let estate = OwnedEstate {
            total_mailboxes: 4,
            sendable_mailboxes: 4,
            domains: 1,
            ..OwnedEstate::default()
        };
        // The operator will run no more than four mailboxes. 4 × 30 = 120/day,
        // and 5,000/day is therefore not reachable — stated, not approximated.
        let policy = PlannerPolicy {
            max_mailboxes: Some(4),
            ..PlannerPolicy::default()
        };
        let plan = plan_from_target(
            &mailboxes,
            estate,
            5_000,
            &policy,
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        let requirement = plan.requirement.expect("a requirement");
        assert!(requirement.capped_by_max_mailboxes);
        assert_eq!(requirement.mailboxes_to_add, 0);
        assert_eq!(plan.curve.target_reached_on, None);
        assert_eq!(plan.curve.plateau_daily_capacity, 120);
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.code() == "target_unreachable_under_mailbox_cap")
        );
        assert!(
            plan.warnings
                .iter()
                .any(|w| w.code() == "target_exceeds_per_mailbox_ceiling")
        );
    }

    #[test]
    fn an_estate_with_no_sending_days_never_rises_above_zero() {
        let policy = PlannerPolicy {
            sending_days: DaySet::empty(),
            ..PlannerPolicy::default()
        };
        let mailboxes = vec![connected("a", Some("acme.com"), 30, 10)];
        let plan = plan_from_estate(
            &mailboxes,
            OwnedEstate {
                total_mailboxes: 1,
                sendable_mailboxes: 1,
                domains: 1,
                ..OwnedEstate::default()
            },
            None,
            None,
            &policy,
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        assert_eq!(plan.estate_plateau_daily_capacity, 0);
        assert_eq!(plan.estate_plateau_date, None);
        assert!(plan.warnings.iter().any(|w| w.code() == "no_sending_days"));
    }

    // ── the estate mode ─────────────────────────────────────────────────────

    #[test]
    fn what_if_reports_the_gain_not_the_total_alone() {
        let mailboxes: Vec<PlannedMailbox> = (0..6)
            .map(|index| connected(&format!("m{index}"), Some("acme.com"), 30, 40))
            .collect();
        let estate = OwnedEstate {
            total_mailboxes: 6,
            sendable_mailboxes: 6,
            domains: 1,
            ..OwnedEstate::default()
        };
        let plan = plan_from_estate(
            &mailboxes,
            estate,
            Some(6),
            None,
            &PlannerPolicy::default(),
            &OperatorPrices::default(),
            monday(),
        )
        .expect("policy is valid");
        assert_eq!(plan.estate_plateau_daily_capacity, 180);
        let what_if = plan.what_if.expect("a what-if was asked for");
        assert_eq!(what_if.add_mailboxes, 6);
        assert_eq!(what_if.plateau_daily_capacity, 360);
        assert_eq!(what_if.plateau_daily_gain, 180);
        // The estate's one domain has room for 3, so 6 more needs 2 new ones.
        assert_eq!(what_if.new_domains, 2);
    }

    // ── refusals ────────────────────────────────────────────────────────────

    #[test]
    fn a_zero_per_mailbox_ceiling_is_refused_not_divided_by() {
        let policy = PlannerPolicy {
            per_mailbox_daily_ceiling: 0,
            ..PlannerPolicy::default()
        };
        assert!(policy.validate().is_err());
        assert!(mailboxes_for_shortfall(100, 0).is_err());
        assert!(domains_for_mailboxes(100, 0).is_err());
    }

    #[test]
    fn a_horizon_beyond_the_bound_is_refused() {
        let policy = PlannerPolicy {
            horizon_days: MAX_HORIZON_DAYS.saturating_add(1),
            ..PlannerPolicy::default()
        };
        assert!(policy.validate().is_err());
    }

    // ── cost ────────────────────────────────────────────────────────────────

    #[test]
    fn cost_is_none_until_the_operator_enters_a_price() {
        let empty = cost_estimate(21, 9, &OperatorPrices::default());
        assert_eq!(empty.total_minor_per_month, None);
        assert!(OperatorPrices::default().is_empty());

        let priced = cost_estimate(
            21,
            9,
            &OperatorPrices {
                seat_minor_per_month: Some(300),
                domain_minor_per_year: Some(1_200),
            },
        );
        assert_eq!(priced.seats_minor_per_month, Some(6_300));
        // 9 × 1200 = 10,800 a year → 900 a month.
        assert_eq!(priced.domains_minor_per_month, Some(900));
        assert_eq!(priced.total_minor_per_month, Some(7_200));
    }

    #[test]
    fn an_annual_domain_price_amortises_upward() {
        let priced = cost_estimate(
            0,
            1,
            &OperatorPrices {
                seat_minor_per_month: None,
                domain_minor_per_year: Some(100),
            },
        );
        // 100 ÷ 12 = 8.33 → 9, never 8.
        assert_eq!(priced.domains_minor_per_month, Some(9));
    }

    // ── policy provenance ───────────────────────────────────────────────────

    #[test]
    fn the_mailboxes_per_domain_copy_names_both_conventions() {
        assert!(MAILBOXES_PER_DOMAIN_COPY.contains("conventions, not measurements"));
        assert!(MAILBOXES_PER_DOMAIN_COPY.contains("We default to 3"));
        assert!(MAILBOXES_PER_DOMAIN_COPY.contains("Some teams use 5"));
    }

    #[test]
    fn policy_sources_have_stable_names() {
        assert_eq!(PolicySource::PolicyDefault.as_str(), "policy_default");
        assert_eq!(PolicySource::Operator.as_str(), "operator");
        assert_eq!(PolicySource::Observed.as_str(), "observed");
    }

    #[test]
    fn summarise_counts_domains_and_undomained_mailboxes() {
        let mailboxes = vec![
            connected("a", Some("acme.com"), 30, 3),
            connected("b", Some("acme.com"), 30, 40),
            connected("c", None, 30, 0),
        ];
        let estate = summarise(&mailboxes);
        assert_eq!(estate.total_mailboxes, 3);
        assert_eq!(estate.domains, 1);
        assert_eq!(estate.mailboxes_without_domain, 1);
        // `a` (day 3 of 10) and `c` (day 0) are still climbing; `b` is not.
        assert_eq!(estate.mailboxes_ramping, 2);
    }
}
