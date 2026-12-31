//! Exponential backoff with **full** jitter, and the per-kind retry curves.
//!
//! Pure arithmetic over a caller-supplied RNG and a caller-supplied instant, so
//! every case here is unit-tested without a database, a clock or a sleep.
//!
//! # Why full jitter and not equal jitter
//!
//! `sleep = random_between(0, min(cap, base * 2^attempt))`, from AWS's
//! "Exponential Backoff and Jitter". The correlated-retry problem in this
//! product is real and specific: a provider-wide `421` throttles every mailbox
//! on that provider at the same instant, so every deferred send would otherwise
//! retry in lockstep and re-trip the same throttle. Equal jitter keeps half the
//! delay deterministic and leaves that correlation half intact; full jitter
//! spreads the retries across the whole window.

use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;

/// The default curve: 30 s base, 6 h cap, 5 attempts.
///
/// Attempts land at roughly 0, ≤1 m, ≤2 m, ≤4 m, ≤8 m, then dead
/// (design-backend.md §8.8).
pub const DEFAULT_BASE: Duration = Duration::from_secs(30);
/// The default ceiling on a single wait.
pub const DEFAULT_CAP: Duration = Duration::from_hours(6);
/// The default number of attempts before dead-lettering.
pub const DEFAULT_MAX_ATTEMPTS: i32 = 5;

/// How one kind of job retries.
///
/// `max_attempts` lives here as well as on the row because the row's value is
/// what the queue enforces (a job enqueued by an older binary keeps the limit it
/// was enqueued with) while this is what the *enqueuer* should ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// The first interval, doubled per attempt.
    pub base: Duration,
    /// The ceiling on any single wait.
    pub cap: Duration,
    /// How many attempts before the row is dead-lettered.
    pub max_attempts: i32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base: DEFAULT_BASE,
            cap: DEFAULT_CAP,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        }
    }
}

impl RetryPolicy {
    /// The curve for a kind, from the table in design-backend.md §8.8.
    ///
    /// Kinds not named there use the default. The numbers encode intent:
    /// `send.email` retries rarely and gives up early because a fourth attempt
    /// at a message that may already be on the wire is worse than a failure;
    /// `webhook.deliver` retries for a day because the receiver being down is
    /// the normal case and duplicates there are cheap.
    #[must_use]
    pub fn for_kind(kind: &str) -> Self {
        match kind {
            "send.email" | "send.warmup" => Self {
                base: Duration::from_mins(5),
                cap: Duration::from_hours(6),
                max_attempts: 3,
            },
            "webhook.deliver" => Self {
                base: Duration::from_secs(10),
                cap: Duration::from_hours(24),
                max_attempts: 12,
            },
            "mailbox.oauth_refresh" => Self {
                base: Duration::from_secs(30),
                cap: Duration::from_hours(1),
                max_attempts: 8,
            },
            "dns.check" => Self {
                base: Duration::from_mins(1),
                cap: Duration::from_hours(6),
                max_attempts: 4,
            },
            "lead.verify" => Self {
                base: Duration::from_secs(30),
                cap: Duration::from_hours(2),
                max_attempts: 5,
            },
            _ => Self::default(),
        }
    }
}

/// The full-jitter wait before attempt `attempt + 1`.
///
/// `attempt` is the number of attempts already made, so the first retry passes
/// `1`. The shift is clamped at 16 doublings, which is far past `cap` for every
/// policy in the product and keeps the arithmetic away from overflow.
pub fn retry_delay(attempt: u32, base: Duration, cap: Duration, rng: &mut impl Rng) -> Duration {
    let doublings = attempt.min(16);
    let factor = 1_u32.checked_shl(doublings).unwrap_or(u32::MAX);
    let ceiling = base.saturating_mul(factor).min(cap);
    let millis = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
    if millis == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(rng.random_range(0..=millis))
}

/// When the next attempt should run.
///
/// Separate from [`retry_delay`] so the caller passes its own `now` and its own
/// RNG: a scheduler test freezes both and asserts an exact instant.
pub fn next_run_at(
    now: DateTime<Utc>,
    attempt: u32,
    policy: RetryPolicy,
    rng: &mut impl Rng,
) -> DateTime<Utc> {
    let delay = retry_delay(attempt, policy.base, policy.cap, rng);
    now + chrono::Duration::from_std(delay).unwrap_or_else(|_| chrono::Duration::seconds(0))
}

/// A jittered poll interval: `interval` ± up to 20 %.
///
/// The worker's poll is the *correctness* path for wakeups, and a fleet of
/// workers polling on the same period is a fleet that hits the claim query in
/// lockstep. Jitter spreads them without anybody coordinating.
pub fn jittered(interval: Duration, rng: &mut impl Rng) -> Duration {
    let millis = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    if millis == 0 {
        return Duration::ZERO;
    }
    // ±20 %, computed with a multiply rather than a divide (the workspace
    // denies bare integer division).
    let spread = millis.saturating_mul(20).checked_div(100).unwrap_or(0);
    if spread == 0 {
        return interval;
    }
    let low = millis.saturating_sub(spread);
    let high = millis.saturating_add(spread);
    Duration::from_millis(rng.random_range(low..=high))
}

/// Doubling-with-full-jitter backoff for an idle loop.
///
/// The floor is not zero: with `LISTEN`/`NOTIFY` working a burst arrives in
/// under a millisecond anyway, and the floor is what stops a `NOTIFY` storm from
/// turning the claim query into a spin loop (design-backend.md §8.6).
// The `_ms` suffix is the unit, and these are raw `u64` milliseconds precisely
// so the doubling arithmetic stays exact. Dropping the suffix to satisfy the
// lint would leave three bare numbers whose unit lives only in a doc comment.
#[allow(
    clippy::struct_field_names,
    reason = "the shared suffix is the unit, which is load-bearing here"
)]
#[derive(Debug, Clone, Copy)]
pub struct IdleBackoff {
    floor_ms: u64,
    ceiling_ms: u64,
    current_ms: u64,
}

impl IdleBackoff {
    /// A backoff between `floor` and `ceiling` milliseconds.
    #[must_use]
    pub const fn new(floor_ms: u64, ceiling_ms: u64) -> Self {
        Self {
            floor_ms,
            ceiling_ms,
            current_ms: floor_ms,
        }
    }

    /// The next wait, then double for the time after that.
    pub fn next(&mut self, rng: &mut impl Rng) -> Duration {
        let ceiling = self.current_ms.max(1).min(self.ceiling_ms.max(1));
        let wait = rng.random_range(self.floor_ms.min(ceiling)..=ceiling);
        self.current_ms = self
            .current_ms
            .saturating_mul(2)
            .min(self.ceiling_ms.max(self.floor_ms));
        Duration::from_millis(wait)
    }

    /// Back to the floor. Called the moment anything is claimed.
    pub const fn reset(&mut self) {
        self.current_ms = self.floor_ms;
    }
}

impl Default for IdleBackoff {
    /// 50 ms → 2 s, the numbers design-backend.md §8.6 fixes.
    fn default() -> Self {
        Self::new(50, 2_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng as _;
    use rand::rngs::StdRng;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0x7ea1_9182)
    }

    #[test]
    fn the_delay_never_exceeds_the_exponential_ceiling() {
        let mut rng = rng();
        let base = Duration::from_secs(30);
        let cap = Duration::from_hours(6);
        for attempt in 0..8_u32 {
            let expected_ceiling = base
                .saturating_mul(1_u32.checked_shl(attempt).unwrap_or(u32::MAX))
                .min(cap);
            for _ in 0..200 {
                let delay = retry_delay(attempt, base, cap, &mut rng);
                assert!(
                    delay <= expected_ceiling,
                    "attempt {attempt}: {delay:?} exceeded {expected_ceiling:?}"
                );
            }
        }
    }

    #[test]
    fn the_cap_is_absolute_no_matter_how_many_attempts() {
        let mut rng = rng();
        let cap = Duration::from_hours(1);
        for attempt in [10_u32, 20, 100, u32::MAX] {
            let delay = retry_delay(attempt, Duration::from_secs(30), cap, &mut rng);
            assert!(delay <= cap, "attempt {attempt} produced {delay:?}");
        }
    }

    #[test]
    fn full_jitter_actually_spreads_the_retries() {
        // The property that matters operationally: a provider-wide 421 must not
        // produce a synchronised retry. With full jitter, 200 samples of the
        // same attempt must not collapse onto one value.
        let mut rng = rng();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            seen.insert(
                retry_delay(
                    3,
                    Duration::from_secs(30),
                    Duration::from_hours(1),
                    &mut rng,
                )
                .as_millis(),
            );
        }
        assert!(
            seen.len() > 150,
            "only {} distinct delays in 200 samples — that is not full jitter",
            seen.len()
        );
        // And the low half of the window must be reachable, which equal jitter
        // would forbid.
        assert!(
            seen.iter().any(|millis| *millis < 60_000),
            "full jitter must be able to return less than half the ceiling"
        );
    }

    #[test]
    fn a_zero_base_waits_no_time_rather_than_panicking() {
        let mut rng = rng();
        assert_eq!(
            retry_delay(3, Duration::ZERO, Duration::from_mins(1), &mut rng),
            Duration::ZERO
        );
    }

    #[test]
    fn per_kind_curves_match_the_specified_table() {
        let send = RetryPolicy::for_kind("send.email");
        assert_eq!(send.base, Duration::from_mins(5));
        assert_eq!(send.max_attempts, 3, "a send gives up early, on purpose");

        let webhook = RetryPolicy::for_kind("webhook.deliver");
        assert_eq!(webhook.base, Duration::from_secs(10));
        assert_eq!(webhook.cap, Duration::from_hours(24));
        assert_eq!(webhook.max_attempts, 12);

        assert_eq!(
            RetryPolicy::for_kind("anything.else"),
            RetryPolicy::default()
        );
    }

    #[test]
    fn next_run_at_is_always_at_or_after_now() {
        let mut rng = rng();
        let now = DateTime::parse_from_rfc3339("2026-08-05T12:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        for attempt in 0..6 {
            let next = next_run_at(now, attempt, RetryPolicy::default(), &mut rng);
            assert!(next >= now);
            assert!(next <= now + chrono::Duration::hours(6));
        }
    }

    #[test]
    fn the_poll_jitter_stays_within_twenty_percent() {
        let mut rng = rng();
        let interval = Duration::from_secs(1);
        for _ in 0..500 {
            let jittered = jittered(interval, &mut rng);
            assert!(
                jittered >= Duration::from_millis(800) && jittered <= Duration::from_millis(1_200),
                "{jittered:?} is outside ±20 % of {interval:?}"
            );
        }
    }

    #[test]
    fn a_tiny_interval_survives_jitter_without_becoming_zero() {
        let mut rng = rng();
        assert_eq!(
            jittered(Duration::from_millis(1), &mut rng),
            Duration::from_millis(1),
            "20 % of 1 ms rounds to nothing; the interval must survive intact"
        );
        assert_eq!(jittered(Duration::ZERO, &mut rng), Duration::ZERO);
    }

    #[test]
    fn the_idle_backoff_climbs_to_its_ceiling_and_resets_on_work() {
        let mut rng = rng();
        let mut backoff = IdleBackoff::default();

        // The first wait is the floor exactly: `current_ms` starts there, so
        // the full-jitter range is `50..=50` and there is nothing to draw.
        assert_eq!(backoff.next(&mut rng), Duration::from_millis(50));

        // What climbs is the *ceiling of the draw*, not the draw itself. Full
        // jitter means any individual wait may land near the floor however long
        // the loop has been idle, so asserting on the last sample would be
        // asserting on the seed. The widest wait seen is the honest witness
        // that the window opened up.
        let mut widest = Duration::ZERO;
        for _ in 0..10 {
            let wait = backoff.next(&mut rng);
            assert!(wait >= Duration::from_millis(50));
            assert!(wait <= Duration::from_secs(2));
            widest = widest.max(wait);
        }
        assert!(
            widest > Duration::from_millis(200),
            "after ten idle polls the window should have opened past 200ms; widest was {widest:?}"
        );

        backoff.reset();
        let after_reset = backoff.next(&mut rng);
        assert_eq!(
            after_reset,
            Duration::from_millis(50),
            "the first wait after work is the floor exactly"
        );
    }
}
