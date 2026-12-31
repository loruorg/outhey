//! Sending ceilings: how many, how fast, and how the caps compose.
//!
//! Four ceilings apply to any candidate send, and the effective allowance is
//! the **minimum** of all of them — never a sum, never an average:
//!
//! 1. the mailbox's daily cap,
//! 2. the mailbox's hourly cap,
//! 3. the sending domain's daily cap, which protects a domain shared by
//!    several mailboxes,
//! 4. the warmup reservation, which is subtracted *before* campaigns see the
//!    number so campaigns cannot starve warmup.
//!
//! # No integer division anywhere
//!
//! The workspace denies `integer_division` for this module's sake specifically:
//! a truncating division in a quota calculation silently sends more than the
//! operator asked for, and the bug is invisible until a provider suspends the
//! mailbox. Everything here uses `checked_div`, `div_ceil` or explicit
//! saturating arithmetic, and every function that cannot produce a correct
//! answer returns [`DomainError::Arithmetic`] instead of guessing.

use crate::error::DomainError;

/// Multiplier on the evenly-spread hourly rate. `[PRODUCT]`
///
/// `hourly = ceil(daily / window_hours × 1.5)`. The 1.5 exists because sending
/// is not uniform inside a window — replies and follow-ups cluster — and a
/// perfectly flat hourly cap turns an ordinary busy hour into a deferral.
pub const HOURLY_BURST_MULTIPLIER: f64 = 1.5;

/// The default workspace-wide per-minute ceiling is
/// `min(WORKSPACE_PER_MINUTE_CEILING, mailboxes × WORKSPACE_PER_MINUTE_PER_MAILBOX)`.
/// `[PRODUCT]`
pub const WORKSPACE_PER_MINUTE_CEILING: u32 = 20;

/// Per-mailbox contribution to the workspace per-minute ceiling. `[PRODUCT]`
pub const WORKSPACE_PER_MINUTE_PER_MAILBOX: u32 = 2;

/// Rolling-window burst cap: no more than `ceil(hourly / 6)` sends in any
/// ten-minute window. `[PRODUCT]`
pub const BURST_WINDOW_DIVISOR: u32 = 6;

/// The rolling window the burst cap applies to, in minutes. `[PRODUCT]`
pub const BURST_WINDOW_MINUTES: u32 = 10;

/// Minimum seconds between two sends from one mailbox. `[PRODUCT]`
pub const DEFAULT_MIN_GAP_SECONDS: u32 = 90;

/// Jitter applied to the computed gap, as a fraction. `[PRODUCT]`
///
/// A deterministic cadence — one send every 180.0 seconds — is a machine
/// fingerprint, and it synchronises bursts across mailboxes at window open.
pub const DEFAULT_JITTER: f64 = 0.40;

/// One mailbox's configured ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxLimits {
    /// Sends per day.
    pub daily_cap: u32,
    /// Sends per hour. `None` derives it from the daily cap and the window.
    pub hourly_cap: Option<u32>,
    /// Minimum seconds between sends.
    pub min_gap_seconds: u32,
    /// Hours in the mailbox's daily sending window.
    pub window_hours: u32,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        Self {
            daily_cap: 50,
            hourly_cap: None,
            min_gap_seconds: DEFAULT_MIN_GAP_SECONDS,
            window_hours: 8,
        }
    }
}

impl MailboxLimits {
    /// The hourly cap in force: the configured one, or the derived default.
    pub fn effective_hourly_cap(&self) -> Result<u32, DomainError> {
        match self.hourly_cap {
            Some(cap) => Ok(cap),
            None => derive_hourly_cap(self.daily_cap, self.window_hours),
        }
    }

    /// The most sends permitted in any rolling ten-minute window.
    pub fn burst_cap(&self) -> Result<u32, DomainError> {
        let hourly = self.effective_hourly_cap()?;
        Ok(hourly.div_ceil(BURST_WINDOW_DIVISOR).max(1))
    }
}

/// `ceil(daily / window_hours × burst_multiplier)`.
///
/// Returns an error rather than a number when the window is zero: a mailbox
/// with no sending window has no hourly rate, and inventing one — `daily`, say,
/// or `1` — is exactly the sort of quiet default that empties a domain's
/// reputation over a lunch break.
pub fn derive_hourly_cap(daily_cap: u32, window_hours: u32) -> Result<u32, DomainError> {
    if window_hours == 0 {
        return Err(DomainError::arithmetic(
            "hourly cap derivation",
            "the sending window is zero hours, so there is no hourly rate to derive",
        ));
    }
    let per_hour = f64::from(daily_cap) / f64::from(window_hours) * HOURLY_BURST_MULTIPLIER;
    if !per_hour.is_finite() {
        return Err(DomainError::arithmetic(
            "hourly cap derivation",
            "the computed hourly rate is not a finite number",
        ));
    }
    let rounded = per_hour.ceil().max(0.0);
    if rounded > f64::from(u32::MAX) {
        return Err(DomainError::arithmetic(
            "hourly cap derivation",
            "the computed hourly rate does not fit in a u32",
        ));
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "bounded immediately above: non-negative, finite, and checked against u32::MAX"
    )]
    let hourly = rounded as u32;
    Ok(hourly.clamp(1, daily_cap.max(1)))
}

/// The workspace-wide per-minute ceiling for `mailbox_count` mailboxes.
#[must_use]
pub fn workspace_per_minute_cap(mailbox_count: u32) -> u32 {
    mailbox_count
        .saturating_mul(WORKSPACE_PER_MINUTE_PER_MAILBOX)
        .clamp(1, WORKSPACE_PER_MINUTE_CEILING)
}

/// What a mailbox has already used today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(
    clippy::struct_field_names,
    reason = "every field is a count of sends over a different window; dropping the prefix makes `today` and `last_hour` read as instants"
)]
pub struct Usage {
    /// Sends today.
    pub sent_today: u32,
    /// Sends in the last hour.
    pub sent_last_hour: u32,
    /// Sends in the last [`BURST_WINDOW_MINUTES`].
    pub sent_last_burst_window: u32,
}

/// The sending domain's own ceiling, shared across its mailboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainAllowance {
    /// The domain's daily cap.
    pub daily_cap: u32,
    /// What the domain has already sent today, across every mailbox on it.
    pub sent_today: u32,
}

/// Which ceiling is currently the binding one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingLimit {
    /// The mailbox's daily cap.
    MailboxDaily,
    /// The mailbox's hourly cap.
    MailboxHourly,
    /// The rolling burst cap.
    Burst,
    /// The sending domain's daily cap.
    DomainDaily,
    /// Nothing is binding; the mailbox has room.
    None,
}

impl BindingLimit {
    /// The stable machine name, recorded on the send decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MailboxDaily => "mailbox_daily",
            Self::MailboxHourly => "mailbox_hourly",
            Self::Burst => "burst",
            Self::DomainDaily => "domain_daily",
            Self::None => "none",
        }
    }
}

/// How much this mailbox may still send, and what is stopping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    /// Sends still permitted right now.
    pub remaining: u32,
    /// Which ceiling is binding.
    pub binding: BindingLimit,
    /// Remaining under the daily cap alone.
    pub remaining_today: u32,
    /// Remaining under the hourly cap alone.
    pub remaining_this_hour: u32,
    /// Remaining under the domain's cap alone.
    pub remaining_on_domain: u32,
}

impl Allowance {
    /// May one more message go out?
    #[must_use]
    pub const fn permits_send(&self) -> bool {
        self.remaining > 0
    }
}

/// Compute the effective allowance.
///
/// `warmup_reservation` is subtracted from the daily cap before campaigns see
/// it: warmup is the lowest sending priority and the only one that is
/// *reserved*, because a campaign that starves warmup degrades the mailbox that
/// carries the campaign.
pub fn allowance(
    limits: &MailboxLimits,
    usage: &Usage,
    domain: Option<&DomainAllowance>,
    warmup_reservation: u32,
) -> Result<Allowance, DomainError> {
    let hourly_cap = limits.effective_hourly_cap()?;
    let burst_cap = limits.burst_cap()?;

    let campaign_daily_cap = limits.daily_cap.saturating_sub(warmup_reservation);
    let remaining_today = campaign_daily_cap.saturating_sub(usage.sent_today);
    let remaining_this_hour = hourly_cap.saturating_sub(usage.sent_last_hour);
    let remaining_burst = burst_cap.saturating_sub(usage.sent_last_burst_window);
    let remaining_on_domain = domain.map_or(u32::MAX, |domain| {
        domain.daily_cap.saturating_sub(domain.sent_today)
    });

    let remaining = remaining_today
        .min(remaining_this_hour)
        .min(remaining_burst)
        .min(remaining_on_domain);

    // Report the *first* binding ceiling in priority order, so the reason the
    // UI shows is the one the operator can act on.
    let binding = if remaining > 0 {
        BindingLimit::None
    } else if remaining_today == 0 {
        BindingLimit::MailboxDaily
    } else if remaining_on_domain == 0 {
        BindingLimit::DomainDaily
    } else if remaining_this_hour == 0 {
        BindingLimit::MailboxHourly
    } else {
        BindingLimit::Burst
    };

    Ok(Allowance {
        remaining,
        binding,
        remaining_today,
        remaining_this_hour,
        remaining_on_domain,
    })
}

/// Seconds to wait before the next send, before jitter.
///
/// Spreads the remaining allowance across the remaining window, and never goes
/// below the configured minimum gap.
pub fn base_gap_seconds(
    remaining_sends: u32,
    minutes_left_in_window: u32,
    min_gap_seconds: u32,
) -> Result<u32, DomainError> {
    if remaining_sends == 0 {
        return Err(DomainError::arithmetic(
            "send pacing",
            "there are no sends left to pace",
        ));
    }
    let seconds_left = u64::from(minutes_left_in_window).saturating_mul(60);
    let spread = seconds_left
        .checked_div(u64::from(remaining_sends))
        .unwrap_or(0);
    let spread = u32::try_from(spread).unwrap_or(u32::MAX);
    Ok(spread.max(min_gap_seconds))
}

/// Apply deterministic jitter to a gap.
///
/// `factor` is drawn by the caller from a seeded generator and interpreted as a
/// position in `[0, 1]`, which keeps the schedule reproducible for debugging —
/// "why did it send at 09:14" must have an answer.
#[must_use]
pub fn jittered_gap_seconds(base: u32, jitter: f64, factor: f64) -> u32 {
    let jitter = jitter.clamp(0.0, 0.95);
    let factor = factor.clamp(0.0, 1.0);
    let scale = (1.0 - jitter) + (2.0 * jitter * factor);
    let jittered = f64::from(base) * scale;
    if jittered.is_finite() && jittered >= 0.0 && jittered <= f64::from(u32::MAX) {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "guarded on the line above: finite, non-negative and inside u32"
        )]
        let rounded = jittered.round() as u32;
        rounded.max(1)
    } else {
        base.max(1)
    }
}

/// Clamp an operator-chosen cap to a provider ceiling, reporting whether it was
/// reduced. The UI must show that reduction rather than silently applying it.
#[must_use]
pub fn clamp_to_ceiling(requested: u32, ceiling: Option<u32>) -> (u32, bool) {
    match ceiling {
        Some(ceiling) if requested > ceiling => (ceiling, true),
        _ => (requested, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hourly_cap_is_the_spread_rate_with_headroom() {
        // 50 a day over 8 hours = 6.25/h, × 1.5 = 9.375, ceil = 10.
        assert_eq!(derive_hourly_cap(50, 8).unwrap(), 10);
        assert_eq!(derive_hourly_cap(100, 8).unwrap(), 19);
        assert_eq!(derive_hourly_cap(1, 8).unwrap(), 1);
    }

    #[test]
    fn the_hourly_cap_never_exceeds_the_daily_cap() {
        for daily in [1_u32, 3, 5, 10, 50] {
            let hourly = derive_hourly_cap(daily, 1).unwrap();
            assert!(
                hourly <= daily.max(1),
                "{daily}/day derived an hourly cap of {hourly}"
            );
        }
    }

    #[test]
    fn a_zero_hour_window_is_an_error_rather_than_a_guess() {
        let error = derive_hourly_cap(50, 0).unwrap_err();
        assert!(matches!(error, DomainError::Arithmetic { .. }));
        assert!(error.to_string().contains("window"));
    }

    #[test]
    fn the_workspace_per_minute_cap_is_bounded_at_both_ends() {
        assert_eq!(workspace_per_minute_cap(0), 1);
        assert_eq!(workspace_per_minute_cap(3), 6);
        assert_eq!(workspace_per_minute_cap(200), WORKSPACE_PER_MINUTE_CEILING);
    }

    #[test]
    fn the_allowance_is_the_minimum_of_every_ceiling() {
        let limits = MailboxLimits::default();
        let allowance = allowance(&limits, &Usage::default(), None, 0).unwrap();
        // 50/day, 10/hour, and a rolling ten-minute burst cap of ceil(10/6) = 2.
        // The smallest of the four is what a fresh mailbox may send right now.
        assert_eq!(allowance.remaining, 2);
        assert_eq!(allowance.remaining_this_hour, 10);
        assert_eq!(allowance.remaining_today, 50);
        assert_eq!(allowance.binding, BindingLimit::None);
        assert!(allowance.permits_send());
    }

    #[test]
    fn the_daily_cap_binds_and_is_reported() {
        let limits = MailboxLimits::default();
        let usage = Usage {
            sent_today: 50,
            sent_last_hour: 0,
            sent_last_burst_window: 0,
        };
        let allowance = allowance(&limits, &usage, None, 0).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.binding, BindingLimit::MailboxDaily);
        assert!(!allowance.permits_send());
    }

    #[test]
    fn the_hourly_cap_binds_before_the_daily_one() {
        let limits = MailboxLimits::default();
        let usage = Usage {
            sent_today: 10,
            sent_last_hour: 10,
            sent_last_burst_window: 0,
        };
        let allowance = allowance(&limits, &usage, None, 0).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.binding, BindingLimit::MailboxHourly);
        assert_eq!(allowance.remaining_today, 40, "the day still has room");
    }

    #[test]
    fn the_burst_cap_binds_inside_the_hour() {
        let limits = MailboxLimits::default();
        // hourly 10 → burst cap ceil(10/6) = 2.
        assert_eq!(limits.burst_cap().unwrap(), 2);
        let usage = Usage {
            sent_today: 2,
            sent_last_hour: 2,
            sent_last_burst_window: 2,
        };
        let allowance = allowance(&limits, &usage, None, 0).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.binding, BindingLimit::Burst);
    }

    #[test]
    fn a_shared_domain_cap_binds_across_mailboxes() {
        let limits = MailboxLimits::default();
        let domain = DomainAllowance {
            daily_cap: 100,
            sent_today: 100,
        };
        let allowance = allowance(&limits, &Usage::default(), Some(&domain), 0).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.binding, BindingLimit::DomainDaily);
        assert!(
            allowance.remaining_today > 0,
            "the mailbox is fine; the domain it shares is not"
        );
    }

    #[test]
    fn the_warmup_reservation_comes_off_before_campaigns_see_the_cap() {
        let limits = MailboxLimits {
            daily_cap: 50,
            hourly_cap: Some(50),
            ..MailboxLimits::default()
        };
        let unreserved = allowance(&limits, &Usage::default(), None, 0).unwrap();
        let reserved = allowance(&limits, &Usage::default(), None, 8).unwrap();
        assert_eq!(unreserved.remaining_today, 50);
        assert_eq!(
            reserved.remaining_today, 42,
            "campaigns cannot spend the warmup reservation"
        );
    }

    #[test]
    fn a_reservation_larger_than_the_cap_leaves_nothing_rather_than_underflowing() {
        let limits = MailboxLimits::default();
        let allowance = allowance(&limits, &Usage::default(), None, 500).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.binding, BindingLimit::MailboxDaily);
    }

    #[test]
    fn usage_beyond_the_cap_does_not_wrap() {
        let limits = MailboxLimits::default();
        let usage = Usage {
            sent_today: 5_000,
            sent_last_hour: 5_000,
            sent_last_burst_window: 5_000,
        };
        let allowance = allowance(&limits, &usage, None, 0).unwrap();
        assert_eq!(allowance.remaining, 0);
        assert_eq!(allowance.remaining_today, 0);
    }

    #[test]
    fn pacing_spreads_the_remaining_sends_across_the_window() {
        // 10 sends across 60 minutes = 360s each.
        assert_eq!(
            base_gap_seconds(10, 60, DEFAULT_MIN_GAP_SECONDS).unwrap(),
            360
        );
        // 100 sends across 60 minutes would be 36s, below the floor.
        assert_eq!(
            base_gap_seconds(100, 60, DEFAULT_MIN_GAP_SECONDS).unwrap(),
            DEFAULT_MIN_GAP_SECONDS
        );
        assert!(base_gap_seconds(0, 60, 90).is_err());
    }

    #[test]
    fn jitter_stays_inside_its_band_and_is_deterministic() {
        let base = 200_u32;
        assert_eq!(jittered_gap_seconds(base, 0.40, 0.0), 120);
        assert_eq!(jittered_gap_seconds(base, 0.40, 1.0), 280);
        assert_eq!(jittered_gap_seconds(base, 0.40, 0.5), 200);
        assert_eq!(jittered_gap_seconds(base, 0.0, 0.7), 200);

        for factor in [0.0_f64, 0.1, 0.33, 0.5, 0.9, 1.0] {
            let gap = jittered_gap_seconds(base, DEFAULT_JITTER, factor);
            assert!((120..=280).contains(&gap), "factor {factor} produced {gap}");
            assert_eq!(
                gap,
                jittered_gap_seconds(base, DEFAULT_JITTER, factor),
                "the same factor must always give the same gap"
            );
        }
    }

    #[test]
    fn an_out_of_range_jitter_factor_is_clamped_rather_than_trusted() {
        assert_eq!(jittered_gap_seconds(200, 0.4, -5.0), 120);
        assert_eq!(jittered_gap_seconds(200, 0.4, 5.0), 280);
        assert_eq!(jittered_gap_seconds(200, 9.0, 0.0), 10);
        assert!(jittered_gap_seconds(200, f64::NAN, 0.5) >= 1);
    }

    #[test]
    fn a_cap_above_the_provider_ceiling_is_reduced_visibly() {
        assert_eq!(clamp_to_ceiling(5_000, Some(2_000)), (2_000, true));
        assert_eq!(clamp_to_ceiling(50, Some(2_000)), (50, false));
        assert_eq!(clamp_to_ceiling(5_000, None), (5_000, false));
    }
}
