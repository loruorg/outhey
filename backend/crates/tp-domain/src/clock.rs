//! Time, behind a trait.
//!
//! Everything in this product that decides *when* — the sending scheduler, the
//! warmup ramp, session expiry, retry backoff, rate-limit windows — reads the
//! clock through [`Clock`]. Nothing calls `Utc::now()` directly outside the
//! implementation below.
//!
//! The reason is testing. A scheduler test that says "a campaign with a
//! 09:00–17:00 Europe/Lisbon window and a 3-day step delay produces sends on
//! these exact minutes" is only writable if the test controls the clock. With
//! `Utc::now()` sprinkled through the code, the same test has to sleep, or
//! assert on a range, or be deleted — and the scheduler is the part of this
//! product where a wrong answer sends a stranger an email at 3 a.m.
//!
//! [`TestClock`] therefore is not a testing convenience bolted on afterwards;
//! it is the reason the trait exists (design-backend.md §17.4).

use core::fmt;
use std::sync::Mutex;
use std::sync::PoisonError;

use chrono::{DateTime, Duration, TimeZone as _, Utc};

/// The source of "now".
///
/// `Send + Sync` because it is stored in `AppCtx` and shared across every
/// worker task; `Debug` because every struct in this codebase derives `Debug`
/// and a `dyn Clock` field would otherwise block that.
pub trait Clock: fmt::Debug + Send + Sync + 'static {
    /// The current instant, in UTC.
    ///
    /// Always UTC. Local time enters this product in exactly two places — a
    /// campaign schedule window and a lead's inferred timezone — and both
    /// convert from UTC at the point of use with an explicit IANA zone. A
    /// clock that returned local time would make that conversion invisible.
    fn now(&self) -> DateTime<Utc>;

    /// Milliseconds since the Unix epoch.
    ///
    /// Provided so callers that need a numeric timestamp (metrics, jitter
    /// seeds, cache keys) do not each re-derive it slightly differently.
    fn now_millis(&self) -> i64 {
        self.now().timestamp_millis()
    }
}

/// The real clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// A clock the test drives by hand.
///
/// Starts frozen. `now()` returns the same instant until something moves it,
/// which is what makes an assertion on an exact send minute possible. Interior
/// mutability so a `&self` shared through `Arc<dyn Clock>` can still be
/// advanced by the test that owns it.
#[derive(Debug)]
pub struct TestClock {
    at: Mutex<DateTime<Utc>>,
}

impl TestClock {
    /// A clock frozen at `at`.
    #[must_use]
    pub fn at(at: DateTime<Utc>) -> Self {
        Self { at: Mutex::new(at) }
    }

    /// A clock frozen at a fixed, arbitrary, readable instant:
    /// 2026-01-05T09:00:00Z — a Monday morning, chosen because most schedule
    /// tests want a weekday inside business hours as their starting point.
    ///
    /// Falls back to the Unix epoch if that literal is ever edited into
    /// something invalid, so this constructor cannot panic.
    #[must_use]
    pub fn frozen() -> Self {
        let default = Utc
            .with_ymd_and_hms(2026, 1, 5, 9, 0, 0)
            .single()
            .unwrap_or(DateTime::UNIX_EPOCH);
        Self::at(default)
    }

    /// Parse an RFC 3339 instant and freeze there.
    ///
    /// Convenience for tests that want to name the moment in the assertion
    /// they are writing.
    pub fn parse(rfc3339: &str) -> Result<Self, chrono::ParseError> {
        Ok(Self::at(
            DateTime::parse_from_rfc3339(rfc3339)?.with_timezone(&Utc),
        ))
    }

    /// Move the clock forward (or backward, with a negative duration).
    ///
    /// Returns the new instant so a test can assert on it inline.
    pub fn advance(&self, by: Duration) -> DateTime<Utc> {
        let mut guard = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        // Saturating: a test that advances by a century should stop at the
        // representable maximum rather than wrap into the past, which would
        // make a scheduler test pass for entirely the wrong reason.
        *guard = guard
            .checked_add_signed(by)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        *guard
    }

    /// Jump to an exact instant.
    pub fn set(&self, to: DateTime<Utc>) {
        let mut guard = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = to;
    }
}

impl Default for TestClock {
    fn default() -> Self {
        Self::frozen()
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// A shared clock is the normal shape (`Arc<dyn Clock>` in `AppCtx`), so make
// the indirection transparent rather than forcing every call site through a
// manual deref.
impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now(&self) -> DateTime<Utc> {
        (**self).now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_clock_moves_forward() {
        let clock = SystemClock;
        let first = clock.now();
        let second = clock.now();
        assert!(second >= first);
        assert_eq!(clock.now_millis(), clock.now().timestamp_millis());
    }

    #[test]
    fn a_test_clock_is_frozen_until_moved() {
        let clock = TestClock::frozen();
        let a = clock.now();
        let b = clock.now();
        assert_eq!(a, b, "a frozen clock must not drift between reads");
    }

    #[test]
    fn advance_moves_by_exactly_the_requested_amount() {
        let clock = TestClock::parse("2026-03-01T08:00:00Z").expect("valid instant");
        let after = clock.advance(Duration::minutes(90));
        assert_eq!(after.to_rfc3339(), "2026-03-01T09:30:00+00:00");
        assert_eq!(clock.now(), after);
    }

    #[test]
    fn advance_backwards_works_for_clock_skew_tests() {
        let clock = TestClock::parse("2026-03-01T08:00:00Z").expect("valid instant");
        let after = clock.advance(Duration::hours(-2));
        assert_eq!(after.to_rfc3339(), "2026-03-01T06:00:00+00:00");
    }

    #[test]
    fn advance_saturates_rather_than_wrapping() {
        let clock = TestClock::at(DateTime::<Utc>::MAX_UTC);
        let after = clock.advance(Duration::days(365));
        assert_eq!(after, DateTime::<Utc>::MAX_UTC);
    }

    #[test]
    fn set_jumps_to_an_exact_instant() {
        let clock = TestClock::frozen();
        let target = DateTime::parse_from_rfc3339("2027-12-25T00:00:00Z")
            .expect("valid instant")
            .with_timezone(&Utc);
        clock.set(target);
        assert_eq!(clock.now(), target);
    }

    #[test]
    fn the_default_frozen_instant_is_a_weekday_morning() {
        let clock = TestClock::frozen();
        let now = clock.now();
        assert_eq!(now.to_rfc3339(), "2026-01-05T09:00:00+00:00");
    }

    #[test]
    fn a_shared_clock_is_still_a_clock() {
        // The shape `AppCtx` actually stores.
        let shared: std::sync::Arc<dyn Clock> = std::sync::Arc::new(TestClock::frozen());
        assert_eq!(shared.now().to_rfc3339(), "2026-01-05T09:00:00+00:00");
    }

    #[test]
    fn parse_rejects_a_non_instant() {
        assert!(TestClock::parse("yesterday").is_err());
    }
}
