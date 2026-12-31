//! Ramp curves: how much a mailbox sends on day N, and why.
//!
//! # Every number here is a default, not a finding
//!
//! The *shape* — start small, grow gradually, hold at a plateau — is universal
//! industry practice `[CONVENTION]`. The specific numbers are
//! **`[PRODUCT]` decisions this project made**, chosen because they are
//! cautious. Nothing here is measured, nothing here is optimal, and no UI or
//! marketing copy may present them as either. They live in [`RampConfig`] so
//! every one of them is operator-editable, which is the honest form of an
//! unvalidated default.
//!
//! # Warmup volume and campaign volume are different curves
//!
//! [`warmup_volume`] is traffic into the pool: geometric growth to a low
//! ceiling, because warmup mail is *additional* load on a mailbox that will
//! also carry campaign mail, and the provider's cap is shared between them.
//!
//! [`campaign_volume`] is real cold sending: strictly linear. Linear beats
//! exponential here because the failure mode — a sudden volume jump on a young
//! domain — is precisely what exponential produces.
//!
//! And warmup does not stop when campaigns start: [`steady_state_warmup`] keeps
//! a positive engagement baseline underneath the cold volume.

use crate::sequence::spintax::SeedRng;

/// The warmup ramp's tunables. Defaults are `[PRODUCT]`.
///
/// Mirrors `warmup_setting` in `backend/migrations/0088_warmup.sql`, whose
/// column defaults are the same numbers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RampConfig {
    /// Messages on day 1.
    pub start: u32,
    /// Multiplier applied each day before the step.
    pub growth: f64,
    /// Flat increase added each day after the multiplier.
    pub step: u32,
    /// The ceiling. Deliberately low: a 40/day warmup ceiling leaves room under
    /// a Google Workspace 2,000/day limit while keeping *cold* volume modest.
    pub max: u32,
    /// The day the curve is expected to have reached `max`. Reported to the UI
    /// so "when will this mailbox be ready" has an answer; it does not change
    /// the arithmetic.
    pub plateau_from_day: u32,
}

impl Default for RampConfig {
    fn default() -> Self {
        Self {
            start: 2,
            growth: 1.15,
            step: 1,
            max: 40,
            plateau_from_day: 18,
        }
    }
}

/// The campaign ramp's tunables. Defaults are `[PRODUCT]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CampaignRampConfig {
    /// Sends on the first day of campaign volume.
    pub start: u32,
    /// Added each day.
    pub increment: u32,
    /// The operator's configured daily cap; the ramp stops here.
    pub daily_cap: u32,
}

impl Default for CampaignRampConfig {
    fn default() -> Self {
        Self {
            start: 5,
            increment: 5,
            daily_cap: 50,
        }
    }
}

/// Steady-state warmup once campaigns are running. Defaults are `[PRODUCT]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SteadyStateConfig {
    /// Never fewer than this many warmup messages a day.
    pub floor: u32,
    /// Warmup volume as a share of campaign volume.
    pub share: f64,
    /// Never more than this.
    pub ceiling: u32,
}

impl Default for SteadyStateConfig {
    fn default() -> Self {
        Self {
            floor: 8,
            share: 0.15,
            ceiling: 40,
        }
    }
}

/// Volume damping outside business days. Defaults are `[PRODUCT]`.
///
/// Both directions are a machine signature: zero weekend traffic is one, and
/// full weekday volume on a Sunday is another.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CalendarDamping {
    /// Share of weekday volume sent at weekends.
    pub weekend: f64,
    /// Share of weekday volume sent on a public holiday.
    pub holiday: f64,
}

impl Default for CalendarDamping {
    fn default() -> Self {
        Self {
            weekend: 0.30,
            holiday: 0.20,
        }
    }
}

/// Which kind of day this is, for damping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayKind {
    /// An ordinary business day.
    Business,
    /// Saturday or Sunday.
    Weekend,
    /// A public holiday in the mailbox's configured country.
    Holiday,
}

/// Warmup messages a mailbox should send into the pool on `day`.
///
/// `day` is 1-based; day 0 — a mailbox that has not started — is 0 messages.
/// The curve is `v ← min(max, round(v × growth) + step)`, iterated.
///
/// The rounding happens **each day**, not once at the end. A day's volume is a
/// whole number of emails, and tomorrow grows from what actually went out
/// today; carrying a fractional tail through the iteration makes the published
/// curve and the sent volume disagree by a message or two in the middle, which
/// is exactly the sort of discrepancy an operator quite reasonably reports as
/// a bug.
#[must_use]
pub fn warmup_volume(day: u32, config: &RampConfig) -> u32 {
    if day == 0 {
        return 0;
    }
    let mut volume = config.start.min(config.max);
    for _ in 1..day {
        let grown = f64::from(volume) * config.growth;
        let grown = if grown.is_finite() && (0.0..=f64::from(u32::MAX)).contains(&grown) {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "guarded above: finite, non-negative and inside u32"
            )]
            let rounded = grown.round() as u32;
            rounded
        } else {
            config.max
        };
        volume = grown.saturating_add(config.step).min(config.max);
    }
    volume
}

/// The whole curve up to `days`, for the chart the UI draws at setup.
#[must_use]
pub fn warmup_curve(days: u32, config: &RampConfig) -> Vec<u32> {
    (1..=days).map(|day| warmup_volume(day, config)).collect()
}

/// The first day on which the curve reaches its ceiling, if it does within
/// `search_days`.
#[must_use]
pub fn plateau_day(config: &RampConfig, search_days: u32) -> Option<u32> {
    (1..=search_days).find(|day| warmup_volume(*day, config) >= config.max)
}

/// Campaign sends permitted on day `day` of campaign volume, 1-based.
///
/// Linear, and never above the operator's cap.
#[must_use]
pub fn campaign_volume(day: u32, config: &CampaignRampConfig) -> u32 {
    if day == 0 {
        return 0;
    }
    config
        .start
        .saturating_add(config.increment.saturating_mul(day.saturating_sub(1)))
        .min(config.daily_cap)
}

/// Warmup volume to keep sending once the mailbox carries campaigns.
#[must_use]
pub fn steady_state_warmup(campaign_daily_volume: u32, config: &SteadyStateConfig) -> u32 {
    let share = (f64::from(campaign_daily_volume) * config.share).round();
    let share = if share.is_finite() && (0.0..=f64::from(u32::MAX)).contains(&share) {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "guarded above: finite, non-negative and inside u32"
        )]
        let rounded = share as u32;
        rounded
    } else {
        0
    };
    share.max(config.floor).min(config.ceiling)
}

/// Apply weekend and holiday damping to a day's volume.
///
/// Rounds up: a damped day of a two-message ramp should still send one message,
/// not zero, because a mailbox that goes completely silent is the signature the
/// damping exists to avoid.
#[must_use]
pub fn damped_volume(volume: u32, day: DayKind, damping: &CalendarDamping) -> u32 {
    let factor = match day {
        DayKind::Business => return volume,
        DayKind::Weekend => damping.weekend,
        DayKind::Holiday => damping.holiday,
    };
    if volume == 0 {
        return 0;
    }
    let damped = (f64::from(volume) * factor).ceil();
    let damped = if damped.is_finite() && (1.0..=f64::from(u32::MAX)).contains(&damped) {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "guarded above: finite, at least one and inside u32"
        )]
        let rounded = damped as u32;
        rounded
    } else {
        1
    };
    damped.min(volume)
}

/// Reply probability inside the pool for a mailbox on warmup day `day`.
///
/// `clamp(0.20 + 0.02 × day, 0.20, 0.45)` `[PRODUCT]`. The ceiling is the
/// interesting part: a mailbox whose *observed* reply rate is 90% looks nothing
/// like a human mailbox, so the pool is capped well below what would be
/// implausible.
#[must_use]
pub fn reply_probability(day: u32) -> f64 {
    (0.20 + 0.02 * f64::from(day)).clamp(MIN_REPLY_PROBABILITY, MAX_REPLY_PROBABILITY)
}

/// Floor of the pool reply probability. `[PRODUCT]`
pub const MIN_REPLY_PROBABILITY: f64 = 0.20;

/// Hard ceiling of the pool reply probability. `[PRODUCT]`
///
/// Never raise this above what a human mailbox plausibly does.
pub const MAX_REPLY_PROBABILITY: f64 = 0.45;

/// Thread-depth weights for simulated pool conversations. `[PRODUCT]`
///
/// One exchange most of the time, occasionally three or four — the shape of
/// real correspondence rather than a uniform draw.
pub const THREAD_DEPTH_WEIGHTS: [(u32, u32); 4] = [(1, 55), (2, 30), (3, 12), (4, 3)];

/// Pick a thread depth deterministically from a seed.
#[must_use]
pub fn thread_depth(rng: &mut SeedRng) -> u32 {
    let weights: Vec<u32> = THREAD_DEPTH_WEIGHTS.iter().map(|(_, w)| *w).collect();
    let index = rng.weighted(&weights);
    THREAD_DEPTH_WEIGHTS
        .get(index)
        .map_or(1, |(depth, _)| *depth)
}

/// Should this pairing produce a reply? Deterministic given the seed.
#[must_use]
pub fn should_reply(day: u32, rng: &mut SeedRng) -> bool {
    let probability = reply_probability(day);
    // A per-ten-thousand draw keeps this integer arithmetic, so the decision is
    // exactly reproducible rather than dependent on float rounding.
    let threshold = (probability * 10_000.0).round().clamp(0.0, 10_000.0);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0..=10_000 on the line above"
    )]
    let threshold = threshold as usize;
    rng.below(10_000) < threshold
}

/// The whole day's plan for one mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DayPlan {
    /// Warmup messages to send into the pool.
    pub warmup: u32,
    /// Campaign sends permitted.
    pub campaign: u32,
    /// Why the numbers are what they are, for "why is this mailbox sending
    /// only 6 today".
    pub reason: PlanReason,
}

impl DayPlan {
    /// Total outbound volume.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.warmup.saturating_add(self.campaign)
    }
}

/// Why a day's plan looks the way it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanReason {
    /// Still ramping warmup; no campaign volume yet.
    Warming,
    /// Warmed, and the campaign ramp is climbing.
    CampaignRamping,
    /// At the operator's configured cap.
    AtCap,
    /// Damped for a weekend or holiday.
    Damped(DayKind),
    /// The mailbox is not sending at all.
    Held,
}

/// Compute a mailbox's plan for one day.
///
/// `warmup_day` and `campaign_day` are 1-based counters of *active* days;
/// idle days do not accrue, which is what stops a mailbox that was paused for
/// a month from resuming at day-30 volume.
#[must_use]
pub fn day_plan(
    warmup_day: u32,
    campaign_day: Option<u32>,
    day_kind: DayKind,
    may_send_campaigns: bool,
    ramp: &RampConfig,
    campaign_ramp: &CampaignRampConfig,
    steady: &SteadyStateConfig,
    damping: &CalendarDamping,
) -> DayPlan {
    let campaign = match (may_send_campaigns, campaign_day) {
        (true, Some(day)) => campaign_volume(day, campaign_ramp),
        _ => 0,
    };

    let warmup = if campaign > 0 {
        steady_state_warmup(campaign, steady)
    } else {
        warmup_volume(warmup_day, ramp)
    };

    let reason = if !may_send_campaigns && warmup == 0 {
        PlanReason::Held
    } else if day_kind != DayKind::Business {
        PlanReason::Damped(day_kind)
    } else if campaign == 0 {
        PlanReason::Warming
    } else if campaign >= campaign_ramp.daily_cap {
        PlanReason::AtCap
    } else {
        PlanReason::CampaignRamping
    };

    DayPlan {
        warmup: damped_volume(warmup, day_kind, damping),
        campaign: damped_volume(campaign, day_kind, damping),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_curve_matches_the_specified_shape() {
        let config = RampConfig::default();
        let curve = warmup_curve(28, &config);
        // The first fortnight, from the generator in
        // research-deliverability.md §3.3.1 with per-day rounding. The
        // illustrative table in that section is hand-smoothed and diverges
        // from its own pseudocode after day 6; the generator is authoritative
        // and these are the numbers the product actually sends.
        assert_eq!(
            curve.get(..14).map(<[u32]>::to_vec),
            Some(vec![2, 3, 4, 6, 8, 10, 13, 16, 19, 23, 27, 32, 38, 40])
        );
        // It reaches and holds the ceiling.
        assert!(curve.iter().skip(14).all(|volume| *volume == config.max));
    }

    #[test]
    fn the_curve_is_monotonic_and_bounded() {
        let config = RampConfig::default();
        let mut previous = 0;
        for day in 1..=90 {
            let volume = warmup_volume(day, &config);
            assert!(volume >= previous, "day {day} went backwards");
            assert!(volume <= config.max, "day {day} exceeded the ceiling");
            previous = volume;
        }
    }

    #[test]
    fn day_zero_sends_nothing() {
        assert_eq!(warmup_volume(0, &RampConfig::default()), 0);
        assert_eq!(campaign_volume(0, &CampaignRampConfig::default()), 0);
    }

    #[test]
    fn the_ceiling_is_reached_around_the_configured_plateau() {
        let config = RampConfig::default();
        let day = plateau_day(&config, 60).expect("the curve reaches its ceiling");
        assert_eq!(day, 14);
        assert_eq!(warmup_volume(13, &config), 38);
        assert!(
            day <= config.plateau_from_day,
            "the curve must reach the ceiling by the advertised plateau day"
        );
    }

    #[test]
    fn a_slower_configuration_ramps_more_slowly() {
        let cautious = RampConfig {
            start: 1,
            growth: 1.05,
            step: 1,
            max: 20,
            plateau_from_day: 30,
        };
        assert!(warmup_volume(10, &cautious) < warmup_volume(10, &RampConfig::default()));
        assert_eq!(warmup_volume(200, &cautious), 20);
    }

    #[test]
    fn the_campaign_ramp_is_linear_and_stops_at_the_cap() {
        let config = CampaignRampConfig::default();
        assert_eq!(
            (1..=14)
                .map(|day| campaign_volume(day, &config))
                .collect::<Vec<_>>(),
            vec![5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 50, 50, 50, 50]
        );

        let bigger = CampaignRampConfig {
            daily_cap: 100,
            ..config
        };
        assert_eq!(campaign_volume(20, &bigger), 100);
        assert_eq!(campaign_volume(21, &bigger), 100);
    }

    #[test]
    fn steady_state_warmup_has_a_floor_and_a_ceiling() {
        let config = SteadyStateConfig::default();
        assert_eq!(steady_state_warmup(0, &config), 8, "the floor holds");
        assert_eq!(
            steady_state_warmup(50, &config),
            8,
            "15% of 50 is below the floor"
        );
        assert_eq!(steady_state_warmup(200, &config), 30);
        assert_eq!(
            steady_state_warmup(10_000, &config),
            40,
            "the ceiling holds"
        );
    }

    #[test]
    fn weekends_and_holidays_are_damped_but_never_to_silence() {
        let damping = CalendarDamping::default();
        assert_eq!(damped_volume(40, DayKind::Business, &damping), 40);
        assert_eq!(damped_volume(40, DayKind::Weekend, &damping), 12);
        assert_eq!(damped_volume(40, DayKind::Holiday, &damping), 8);
        assert_eq!(
            damped_volume(2, DayKind::Holiday, &damping),
            1,
            "a damped day still sends something"
        );
        assert_eq!(damped_volume(0, DayKind::Weekend, &damping), 0);
    }

    #[test]
    fn reply_probability_is_clamped_at_both_ends() {
        assert!((reply_probability(0) - MIN_REPLY_PROBABILITY).abs() < f64::EPSILON);
        assert!((reply_probability(1) - 0.22).abs() < 1e-9);
        assert!((reply_probability(100) - MAX_REPLY_PROBABILITY).abs() < f64::EPSILON);
        for day in 0..500 {
            let probability = reply_probability(day);
            assert!((MIN_REPLY_PROBABILITY..=MAX_REPLY_PROBABILITY).contains(&probability));
        }
    }

    #[test]
    fn reply_decisions_are_deterministic_and_roughly_match_the_probability() {
        let mut first = SeedRng::new(7);
        let mut second = SeedRng::new(7);
        for _ in 0..100 {
            assert_eq!(should_reply(10, &mut first), should_reply(10, &mut second));
        }

        let mut rng = SeedRng::new(99);
        let replies = (0..4_000).filter(|_| should_reply(5, &mut rng)).count();
        // reply_probability(5) = 0.30, so expect ~1200 of 4000.
        assert!(
            (1_000..1_400).contains(&replies),
            "observed {replies} replies of 4000"
        );
    }

    #[test]
    fn thread_depth_is_weighted_towards_short_threads() {
        let mut rng = SeedRng::new(3);
        let mut counts = [0_u32; 5];
        for _ in 0..4_000 {
            let depth = thread_depth(&mut rng);
            if let Some(slot) = counts.get_mut(depth as usize) {
                *slot = slot.saturating_add(1);
            }
        }
        assert!(counts[1] > counts[2]);
        assert!(counts[2] > counts[3]);
        assert!(counts[3] > counts[4]);
        assert_eq!(counts[0], 0, "depth is never zero");
    }

    #[test]
    fn a_day_plan_explains_itself() {
        let ramp = RampConfig::default();
        let campaign_ramp = CampaignRampConfig::default();
        let steady = SteadyStateConfig::default();
        let damping = CalendarDamping::default();

        let warming = day_plan(
            3,
            None,
            DayKind::Business,
            false,
            &ramp,
            &campaign_ramp,
            &steady,
            &damping,
        );
        assert_eq!(warming.reason, PlanReason::Warming);
        assert_eq!(warming.campaign, 0);
        assert_eq!(warming.warmup, 4);
        assert_eq!(warmup_volume(3, &ramp), 4);

        let ramping = day_plan(
            20,
            Some(3),
            DayKind::Business,
            true,
            &ramp,
            &campaign_ramp,
            &steady,
            &damping,
        );
        assert_eq!(ramping.reason, PlanReason::CampaignRamping);
        assert_eq!(ramping.campaign, 15);
        assert_eq!(ramping.warmup, 8, "steady-state warmup continues");

        let capped = day_plan(
            60,
            Some(30),
            DayKind::Business,
            true,
            &ramp,
            &campaign_ramp,
            &steady,
            &damping,
        );
        assert_eq!(capped.reason, PlanReason::AtCap);
        assert_eq!(capped.campaign, campaign_ramp.daily_cap);

        let weekend = day_plan(
            60,
            Some(30),
            DayKind::Weekend,
            true,
            &ramp,
            &campaign_ramp,
            &steady,
            &damping,
        );
        assert_eq!(weekend.reason, PlanReason::Damped(DayKind::Weekend));
        assert!(weekend.total() < capped.total());
    }

    #[test]
    fn warmup_never_stops_when_campaigns_start() {
        let plan = day_plan(
            30,
            Some(10),
            DayKind::Business,
            true,
            &RampConfig::default(),
            &CampaignRampConfig::default(),
            &SteadyStateConfig::default(),
            &CalendarDamping::default(),
        );
        assert!(
            plan.warmup > 0,
            "a mailbox carrying campaigns keeps its engagement baseline"
        );
    }
}
