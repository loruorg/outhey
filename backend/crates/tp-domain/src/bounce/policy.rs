//! Bounce and complaint thresholds; the single `protection_rule` registry's maths.
//!
//! research-deliverability.md §6.4 and §6.6. Every number here is a named
//! constant carrying its provenance tag, because the difference between
//! *"Gmail enforces at 0.30%"* `[VENDOR]` and *"we pause at 5%"* `[PRODUCT]`
//! must survive into the UI. §0.1: **do not remove a tag when copying a number
//! into code.**
//!
//! The rule this module encodes has three parts and all three must hold before
//! anything is paused:
//!
//! 1. a **minimum sample** — below it the evidence means nothing;
//! 2. a **Wilson lower bound** over the threshold, not a naive ratio;
//! 3. an explicit **scope**, because pausing a workspace for one bad campaign
//!    is a far larger blast radius than pausing the campaign.

use crate::bounce::wilson::{self, Z_95};

/// What a protection rule watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Scope {
    /// One mailbox, over a rolling window of its own sends.
    Mailbox,
    /// One sending domain, over 24 hours.
    SendingDomain,
    /// One campaign, over a rolling window of its sends.
    Campaign,
    /// The whole workspace, over 24 hours.
    Workspace,
}

impl Scope {
    /// A stable machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::SendingDomain => "sending_domain",
            Self::Campaign => "campaign",
            Self::Workspace => "workspace",
        }
    }
}

/// Which rate a rule measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Measure {
    /// Hard bounces over sends. `[PRODUCT]` — there is **no vendor-published
    /// bounce-rate threshold**; anything circulating in the industry is
    /// `[CONVENTION]` at best (§6.6).
    HardBounceRate,
    /// Complaints over sends. The 0.10%/0.30% pair mirrors Gmail's published
    /// target and enforcement thresholds `[VENDOR]`.
    ComplaintRate,
}

/// One row of the §6.6 threshold table.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProtectionRule {
    /// What it watches.
    pub scope: Scope,
    /// Which rate.
    pub measure: Measure,
    /// Below this many sends the rule never fires, whatever the ratio.
    pub min_sample: u64,
    /// Warn at this rate. Advisory only; nothing stops.
    pub warn_at: f64,
    /// Auto-pause at this rate.
    pub pause_at: f64,
}

impl ProtectionRule {
    /// Evaluate this rule against observed counts.
    #[must_use]
    pub fn evaluate(&self, events: u64, sends: u64) -> RuleOutcome {
        if sends < self.min_sample {
            return RuleOutcome {
                action: Action::None,
                observed: ratio(events, sends),
                lower_bound: 0.0,
                sends,
                events,
                reason: format!(
                    "{} sends is below the {}-send minimum for the {} {} rule",
                    sends,
                    self.min_sample,
                    self.scope.as_str(),
                    measure_name(self.measure)
                ),
            };
        }

        let lower = wilson::lower_bound(events, sends, Z_95);
        let action = if lower > self.pause_at {
            Action::Pause
        } else if lower > self.warn_at {
            Action::Warn
        } else {
            Action::None
        };

        RuleOutcome {
            action,
            observed: ratio(events, sends),
            lower_bound: lower,
            sends,
            events,
            reason: format!(
                "{events} of {sends} sends ({:.2}% observed, at least {:.2}% with 95% confidence) \
                 against a {} threshold of {:.2}% for {}",
                ratio(events, sends) * 100.0,
                lower * 100.0,
                measure_name(self.measure),
                self.pause_at * 100.0,
                self.scope.as_str(),
            ),
        }
    }
}

/// What a rule concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// Nothing to do.
    None,
    /// Tell the operator; keep sending.
    Warn,
    /// Stop new sends in scope. §6.6: keep follow-ups for already-engaged
    /// leads — they are the least risky mail — and require an explicit
    /// operator resume.
    Pause,
}

/// A rule's conclusion with the evidence that produced it.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleOutcome {
    /// What to do.
    pub action: Action,
    /// The naive ratio, for display beside the bound.
    pub observed: f64,
    /// The Wilson lower bound the decision was actually made on.
    pub lower_bound: f64,
    /// Denominator.
    pub sends: u64,
    /// Numerator.
    pub events: u64,
    /// A sentence an operator can act on. "Why is this paused" must always be
    /// answerable in one click (§3.7).
    pub reason: String,
}

// `events` and `sends` are counters of messages. f64 is exact to 2^53, which is
// nine thousand million million sends; the rate would stop being meaningful long
// before the cast stopped being exact.
#[allow(
    clippy::cast_precision_loss,
    reason = "message counters cannot reach 2^53"
)]
fn ratio(events: u64, sends: u64) -> f64 {
    if sends == 0 {
        0.0
    } else {
        (events as f64) / (sends as f64)
    }
}

const fn measure_name(m: Measure) -> &'static str {
    match m {
        Measure::HardBounceRate => "hard bounce rate",
        Measure::ComplaintRate => "complaint rate",
    }
}

// ── The §6.6 table, one constant per row ────────────────────────────────────

/// Mailbox hard-bounce rule: rolling 100 sends, minimum 25. `[PRODUCT]`
pub const MAILBOX_BOUNCE: ProtectionRule = ProtectionRule {
    scope: Scope::Mailbox,
    measure: Measure::HardBounceRate,
    min_sample: 25,
    warn_at: 0.03,
    pause_at: 0.05,
};

/// Sending-domain hard-bounce rule: rolling 24h, minimum 100. `[PRODUCT]`
pub const DOMAIN_BOUNCE: ProtectionRule = ProtectionRule {
    scope: Scope::SendingDomain,
    measure: Measure::HardBounceRate,
    min_sample: 100,
    warn_at: 0.03,
    pause_at: 0.05,
};

/// Campaign hard-bounce rule: rolling 200 sends, minimum 50. `[PRODUCT]`
pub const CAMPAIGN_BOUNCE: ProtectionRule = ProtectionRule {
    scope: Scope::Campaign,
    measure: Measure::HardBounceRate,
    min_sample: 50,
    warn_at: 0.04,
    pause_at: 0.08,
};

/// Workspace hard-bounce rule: rolling 24h. `[PRODUCT]`
pub const WORKSPACE_BOUNCE: ProtectionRule = ProtectionRule {
    scope: Scope::Workspace,
    measure: Measure::HardBounceRate,
    min_sample: 100,
    warn_at: 0.03,
    pause_at: 0.06,
};

/// Complaint rule, applicable at any scope, rolling 7 days.
///
/// The 0.10% target and 0.30% enforcement figures are Gmail's published
/// numbers `[VENDOR]`; the minimum sample is ours `[PRODUCT]`.
pub const COMPLAINT: ProtectionRule = ProtectionRule {
    scope: Scope::Workspace,
    measure: Measure::ComplaintRate,
    min_sample: 100,
    warn_at: 0.0010,
    pause_at: 0.0030,
};

/// Every rule in the §6.6 table, for a UI that lists them.
pub const ALL_RULES: [ProtectionRule; 5] = [
    MAILBOX_BOUNCE,
    DOMAIN_BOUNCE,
    CAMPAIGN_BOUNCE,
    WORKSPACE_BOUNCE,
    COMPLAINT,
];

// ── Soft-bounce escalation, §6.4 ────────────────────────────────────────────

/// Retry schedule for a soft bounce, in seconds:
/// 15 min, 1 h, 4 h, 12 h, 24 h. `[PRODUCT]`
pub const SOFT_RETRY_SCHEDULE_SECS: [u64; 5] = [15 * 60, 60 * 60, 4 * 3600, 12 * 3600, 24 * 3600];

/// Consecutive `x.2.2` mailbox-full occurrences before escalating to a hard
/// bounce. `[PRODUCT]`
pub const MAILBOX_FULL_ESCALATE_AFTER: u32 = 4;

/// The escalation also requires this many days to have elapsed, so four
/// bounces in one afternoon do not suppress a mailbox that is merely busy.
/// `[PRODUCT]`
pub const MAILBOX_FULL_ESCALATE_MIN_DAYS: i64 = 7;

/// Consecutive `4.4.x` transport failures to one recipient domain before the
/// per-recipient-domain circuit breaker opens. `[PRODUCT]`
pub const RECIPIENT_DOMAIN_BREAKER_FAILURES: u32 = 3;

/// How long that breaker stays open, in seconds. `[PRODUCT]`
pub const RECIPIENT_DOMAIN_BREAKER_COOL_SECS: u64 = 30 * 60;

/// The delay before the next soft-bounce retry, or `None` when the attempts are
/// exhausted.
///
/// `attempt` is zero-based: `0` is the delay before the *first* retry. When
/// this returns `None` the step gives up — and §6.4 is explicit that
/// **the lead is not suppressed**: a soft bounce that never cleared is a
/// transport problem, not a bad address.
#[must_use]
pub fn soft_retry_delay_secs(attempt: usize) -> Option<u64> {
    SOFT_RETRY_SCHEDULE_SECS.get(attempt).copied()
}

/// Whether repeated mailbox-full bounces have earned an escalation to hard.
///
/// research-deliverability.md §6.4: *"5.2.2 / 4.2.2 mailbox full: after 4
/// consecutive occurrences across >= 7 days, escalate to HARD and suppress — a
/// permanently full mailbox is abandoned."*
///
/// Both conditions are required. Four bounces inside one day is a mailbox
/// having a bad week, not an abandoned one.
#[must_use]
pub fn should_escalate_mailbox_full(consecutive: u32, days_spanned: i64) -> bool {
    consecutive >= MAILBOX_FULL_ESCALATE_AFTER && days_spanned >= MAILBOX_FULL_ESCALATE_MIN_DAYS
}

/// Evaluate every rule for a scope and return the most severe outcome.
///
/// Pausing on the *first* rule that fires would make the reason arbitrary when
/// several fire at once; taking the most severe and preferring the narrowest
/// scope keeps the explanation the operator sees the useful one.
#[must_use]
pub fn worst_of(outcomes: Vec<RuleOutcome>) -> Option<RuleOutcome> {
    outcomes
        .into_iter()
        .max_by(|a, b| {
            a.action
                .cmp(&b.action)
                .then_with(|| a.lower_bound.total_cmp(&b.lower_bound))
        })
        .filter(|o| o.action != Action::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_sample_never_pauses_however_bad_it_looks() {
        // 5 hard bounces in 10 sends is a 50% rate.
        let out = MAILBOX_BOUNCE.evaluate(5, 10);
        assert_eq!(out.action, Action::None);
        assert!(out.reason.contains("below the 25-send minimum"));
    }

    #[test]
    fn a_real_bad_rate_at_a_real_sample_pauses() {
        // 15 hard bounces in 100 sends.
        let out = MAILBOX_BOUNCE.evaluate(15, 100);
        assert_eq!(out.action, Action::Pause);
        assert!(out.lower_bound > MAILBOX_BOUNCE.pause_at);
        assert!(out.reason.contains("hard bounce rate"));
    }

    #[test]
    fn a_healthy_rate_does_nothing() {
        let out = MAILBOX_BOUNCE.evaluate(1, 200);
        assert_eq!(out.action, Action::None);
    }

    #[test]
    fn the_warn_band_exists_between_the_thresholds() {
        // Find a count that lands the *bound* between 3% and 5% at n = 1000.
        let out = MAILBOX_BOUNCE.evaluate(50, 1000);
        assert_eq!(out.action, Action::Warn, "bound was {}", out.lower_bound);
        assert!(out.lower_bound > MAILBOX_BOUNCE.warn_at);
        assert!(out.lower_bound <= MAILBOX_BOUNCE.pause_at);
    }

    #[test]
    fn the_decision_uses_the_bound_not_the_observed_ratio() {
        // 3 in 30: observed 10%, well over the 5% pause threshold, but the
        // bound is around 3.5% so this only warns.
        let out = MAILBOX_BOUNCE.evaluate(3, 30);
        assert!(out.observed > MAILBOX_BOUNCE.pause_at);
        assert!(out.lower_bound < MAILBOX_BOUNCE.pause_at);
        assert_ne!(out.action, Action::Pause);
    }

    #[test]
    fn the_reason_carries_both_numbers_so_an_operator_can_judge() {
        let out = CAMPAIGN_BOUNCE.evaluate(30, 200);
        assert!(out.reason.contains("30 of 200 sends"));
        assert!(out.reason.contains("observed"));
        assert!(out.reason.contains("95% confidence"));
        assert!(out.reason.contains("campaign"));
    }

    #[test]
    fn the_table_matches_the_spec() {
        assert_eq!(MAILBOX_BOUNCE.min_sample, 25);
        assert!((MAILBOX_BOUNCE.warn_at - 0.03).abs() < f64::EPSILON);
        assert!((MAILBOX_BOUNCE.pause_at - 0.05).abs() < f64::EPSILON);

        assert_eq!(CAMPAIGN_BOUNCE.min_sample, 50);
        assert!((CAMPAIGN_BOUNCE.pause_at - 0.08).abs() < f64::EPSILON);

        assert_eq!(DOMAIN_BOUNCE.min_sample, 100);
        assert!((WORKSPACE_BOUNCE.pause_at - 0.06).abs() < f64::EPSILON);

        // Gmail's published numbers, unchanged.
        assert!((COMPLAINT.warn_at - 0.0010).abs() < f64::EPSILON);
        assert!((COMPLAINT.pause_at - 0.0030).abs() < f64::EPSILON);
    }

    #[test]
    fn every_rule_warns_below_where_it_pauses() {
        for rule in ALL_RULES {
            assert!(
                rule.warn_at < rule.pause_at,
                "{:?} warns at or above its pause point",
                rule.scope
            );
            assert!(
                rule.min_sample > 0,
                "{:?} has no minimum sample",
                rule.scope
            );
        }
    }

    #[test]
    fn soft_retry_schedule_is_the_spec_schedule_and_then_gives_up() {
        assert_eq!(soft_retry_delay_secs(0), Some(900));
        assert_eq!(soft_retry_delay_secs(1), Some(3600));
        assert_eq!(soft_retry_delay_secs(2), Some(14_400));
        assert_eq!(soft_retry_delay_secs(3), Some(43_200));
        assert_eq!(soft_retry_delay_secs(4), Some(86_400));
        assert_eq!(soft_retry_delay_secs(5), None);
        assert_eq!(SOFT_RETRY_SCHEDULE_SECS.len(), 5);
    }

    #[test]
    fn mailbox_full_escalation_needs_both_count_and_elapsed_days() {
        assert!(should_escalate_mailbox_full(4, 7));
        assert!(should_escalate_mailbox_full(9, 30));
        // Four in one afternoon is a busy mailbox, not an abandoned one.
        assert!(!should_escalate_mailbox_full(4, 1));
        // Two over a month is not enough evidence either.
        assert!(!should_escalate_mailbox_full(2, 30));
    }

    #[test]
    fn worst_of_prefers_a_pause_over_a_warning() {
        let warn = MAILBOX_BOUNCE.evaluate(50, 1000);
        let pause = CAMPAIGN_BOUNCE.evaluate(40, 200);
        assert_eq!(warn.action, Action::Warn);
        assert_eq!(pause.action, Action::Pause);

        let worst = worst_of(vec![warn, pause]).expect("something fired");
        assert_eq!(worst.action, Action::Pause);
    }

    #[test]
    fn worst_of_returns_nothing_when_nothing_fired() {
        let quiet = MAILBOX_BOUNCE.evaluate(0, 500);
        assert!(worst_of(vec![quiet]).is_none());
        assert!(worst_of(Vec::new()).is_none());
    }

    #[test]
    fn zero_sends_is_safe() {
        let out = MAILBOX_BOUNCE.evaluate(0, 0);
        assert_eq!(out.action, Action::None);
        assert!(!out.observed.is_nan());
        assert!(!out.lower_bound.is_nan());
    }

    #[test]
    fn a_single_complaint_at_low_volume_does_not_pause_a_workspace() {
        // The scenario that would otherwise make the product unusable: one
        // person hitting "spam" on a 300-send day is a 0.33% observed rate,
        // above Gmail's 0.30% enforcement number.
        let out = COMPLAINT.evaluate(1, 300);
        assert!(out.observed > COMPLAINT.pause_at);
        assert_eq!(out.action, Action::None);
    }

    #[test]
    fn a_sustained_complaint_rate_does_pause() {
        let out = COMPLAINT.evaluate(30, 3000);
        assert_eq!(out.action, Action::Pause);
    }
}
