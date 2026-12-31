//! Login lockout: how long a subject is barred after repeated failures.
//!
//! Pure arithmetic over the `login_lockout` row
//! (`0003_identity_tokens.sql`), so the escalation ladder is testable without
//! a clock, a database or a login.
//!
//! # Two subjects, counted separately
//!
//! design-backend.md §11.1: "Failed attempts are counted per `(account, ip)`
//! … **Counted, not blocked at the connection level, so a shared corporate NAT
//! cannot lock out a whole company.**" The schema has one row per
//! `(subject_kind, subject)`, and both an account row and an IP row are
//! updated on every failure. The account limit is tighter than the IP limit for
//! exactly the NAT reason: fifty people behind one address will collectively
//! fail more often than any one of them.
//!
//! # The ladder
//!
//! design-ops-security.md §10.5.3: doubling per consecutive lockout, 15 min →
//! 24 h cap. `consecutive_lockouts` counts how many times this subject has been
//! locked without an intervening success, and it is what makes a patient
//! attacker's tenth lockout cost a day rather than a quarter of an hour.

use chrono::{DateTime, Duration, Utc};

/// Which counter a failure lands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectKind {
    /// The normalised email address that was submitted, whether or not it
    /// names a real user. An attack on a non-existent account is still an
    /// attack, and the row exists so it is visible.
    Account,
    /// The client address, as text.
    Ip,
}

impl SubjectKind {
    /// The `login_lockout.subject_kind` column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Ip => "ip",
        }
    }
}

/// The lockout policy in force.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// `TP_LOGIN_MAX_ATTEMPTS` — failures inside the window before a lock.
    pub max_attempts: u32,
    /// `TP_LOGIN_ATTEMPT_WINDOW` — how far back failures are counted.
    pub window: Duration,
    /// `TP_LOGIN_LOCKOUT_DURATION` — the first lock's length.
    pub base_duration: Duration,
    /// The ceiling the doubling stops at.
    pub max_duration: Duration,
}

impl Default for Policy {
    /// The documented defaults: 10 failures in 15 minutes, 15-minute first
    /// lock, doubling to a 24-hour cap.
    fn default() -> Self {
        Self {
            max_attempts: 10,
            window: Duration::minutes(15),
            base_duration: Duration::minutes(15),
            max_duration: Duration::hours(24),
        }
    }
}

/// The `login_lockout` row, as far as this decision is concerned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct State {
    /// `failure_count`.
    pub failure_count: u32,
    /// `first_failure_at`. `None` for a subject that has never failed.
    pub first_failure_at: Option<DateTime<Utc>>,
    /// `last_failure_at`.
    pub last_failure_at: Option<DateTime<Utc>>,
    /// `locked_until`.
    pub locked_until: Option<DateTime<Utc>>,
    /// `consecutive_lockouts`.
    pub consecutive_lockouts: u32,
}

impl State {
    /// Is this subject barred right now?
    #[must_use]
    pub fn is_locked(&self, now: DateTime<Utc>) -> bool {
        self.locked_until.is_some_and(|until| until > now)
    }

    /// Seconds until the lock lifts, for `Retry-After`.
    ///
    /// Rounded up, so a `Retry-After: 0` never tells a client to try again
    /// immediately into a refusal.
    #[must_use]
    pub fn retry_after_seconds(&self, now: DateTime<Utc>) -> Option<u64> {
        let until = self.locked_until?;
        if until <= now {
            return None;
        }
        let remaining = until - now;
        let seconds = remaining.num_seconds();
        let rounded = if remaining.subsec_nanos() > 0 {
            seconds.saturating_add(1)
        } else {
            seconds
        };
        u64::try_from(rounded).ok().filter(|value| *value > 0)
    }
}

impl Policy {
    /// The state after one more failure.
    ///
    /// Pure: the caller writes the result back. A failure inside an existing
    /// lock does **not** extend it — otherwise an attacker who keeps trying
    /// keeps a legitimate user locked out for as long as they care to, which
    /// turns a brute-force defence into a denial-of-service tool.
    #[must_use]
    pub fn on_failure(&self, state: State, now: DateTime<Utc>) -> State {
        if state.is_locked(now) {
            return state;
        }

        // A failure outside the window starts a fresh count. Without this,
        // ten typos spread over a year eventually lock an account.
        let window_expired = state
            .last_failure_at
            .is_none_or(|last| now - last > self.window);

        let failure_count = if window_expired {
            1
        } else {
            state.failure_count.saturating_add(1)
        };

        let mut next = State {
            failure_count,
            first_failure_at: if window_expired {
                Some(now)
            } else {
                state.first_failure_at.or(Some(now))
            },
            last_failure_at: Some(now),
            locked_until: None,
            consecutive_lockouts: state.consecutive_lockouts,
        };

        if failure_count >= self.max_attempts {
            next.consecutive_lockouts = state.consecutive_lockouts.saturating_add(1);
            next.locked_until = Some(now + self.duration_for(next.consecutive_lockouts));
            // The count resets with the lock: the next failure after it lifts
            // starts a new run toward the next, longer lock.
            next.failure_count = 0;
            next.first_failure_at = None;
        }

        next
    }

    /// The state after a successful authentication: everything cleared.
    ///
    /// Associated rather than a method: nothing about the policy shapes the
    /// answer, and pretending otherwise would suggest an operator could
    /// configure their way out of a clean slate.
    ///
    /// design-backend.md §11.1: "cleared on success". A user who gets in has
    /// demonstrably not been brute-forced, and carrying the escalation forward
    /// would punish them for an attacker's failures against their address.
    #[must_use]
    pub const fn on_success() -> State {
        State {
            failure_count: 0,
            first_failure_at: None,
            last_failure_at: None,
            locked_until: None,
            consecutive_lockouts: 0,
        }
    }

    /// How long the `n`-th consecutive lock lasts.
    ///
    /// `base * 2^(n-1)`, capped. `n = 0` is treated as the first lock.
    #[must_use]
    pub fn duration_for(&self, consecutive_lockouts: u32) -> Duration {
        let doublings = consecutive_lockouts.saturating_sub(1).min(24);
        let multiplier = 1_i64.checked_shl(doublings).unwrap_or(i64::MAX);
        let seconds = self
            .base_duration
            .num_seconds()
            .checked_mul(multiplier)
            .unwrap_or(i64::MAX);
        let capped = seconds.min(self.max_duration.num_seconds());
        Duration::seconds(capped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minute: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + minute * 60, 0).expect("valid instant")
    }

    #[test]
    fn a_fresh_subject_is_not_locked() {
        let state = State::default();
        assert!(!state.is_locked(at(0)));
        assert_eq!(state.retry_after_seconds(at(0)), None);
    }

    #[test]
    fn nine_failures_do_not_lock_and_the_tenth_does() {
        let policy = Policy::default();
        let mut state = State::default();
        for attempt in 1..policy.max_attempts {
            state = policy.on_failure(state, at(0));
            assert!(!state.is_locked(at(0)), "locked after {attempt} failures");
            assert_eq!(state.failure_count, attempt);
        }
        state = policy.on_failure(state, at(0));
        assert!(state.is_locked(at(0)));
        assert_eq!(state.consecutive_lockouts, 1);
        assert_eq!(state.locked_until, Some(at(15)));
    }

    #[test]
    fn the_lock_lifts_on_its_own() {
        let policy = Policy::default();
        let mut state = State::default();
        for _ in 0..policy.max_attempts {
            state = policy.on_failure(state, at(0));
        }
        assert!(state.is_locked(at(14)));
        assert!(!state.is_locked(at(15)));
        assert!(!state.is_locked(at(16)));
    }

    #[test]
    fn failures_outside_the_window_do_not_accumulate() {
        // Ten typos over a year must not lock anybody out.
        let policy = Policy::default();
        let mut state = State::default();
        for day in 0..20 {
            state = policy.on_failure(state, at(day * 24 * 60));
            assert_eq!(state.failure_count, 1);
            assert!(!state.is_locked(at(day * 24 * 60)));
        }
    }

    #[test]
    fn a_failure_during_a_lock_does_not_extend_it() {
        // Otherwise an attacker who keeps trying keeps the real user out for
        // as long as they care to — a brute-force defence turned into a
        // denial-of-service tool.
        let policy = Policy::default();
        let mut state = State::default();
        for _ in 0..policy.max_attempts {
            state = policy.on_failure(state, at(0));
        }
        let locked_until = state.locked_until;
        for minute in 1..15 {
            state = policy.on_failure(state, at(minute));
            assert_eq!(state.locked_until, locked_until);
            assert_eq!(state.consecutive_lockouts, 1);
        }
    }

    #[test]
    fn each_consecutive_lockout_doubles_up_to_the_cap() {
        let policy = Policy::default();
        assert_eq!(policy.duration_for(1), Duration::minutes(15));
        assert_eq!(policy.duration_for(2), Duration::minutes(30));
        assert_eq!(policy.duration_for(3), Duration::hours(1));
        assert_eq!(policy.duration_for(4), Duration::hours(2));
        assert_eq!(policy.duration_for(5), Duration::hours(4));
        assert_eq!(policy.duration_for(6), Duration::hours(8));
        assert_eq!(policy.duration_for(7), Duration::hours(16));
        // Capped, and it stays capped no matter how patient the attacker is.
        assert_eq!(policy.duration_for(8), Duration::hours(24));
        assert_eq!(policy.duration_for(100), Duration::hours(24));
        assert_eq!(policy.duration_for(u32::MAX), Duration::hours(24));
        // A zero is treated as the first lock rather than as no lock at all.
        assert_eq!(policy.duration_for(0), Duration::minutes(15));
    }

    #[test]
    fn the_ladder_is_walked_by_repeated_runs_of_failures() {
        let policy = Policy::default();
        let mut state = State::default();
        let mut minute = 0_i64;

        for expected in [15_i64, 30, 60, 120] {
            for _ in 0..policy.max_attempts {
                state = policy.on_failure(state, at(minute));
            }
            assert_eq!(
                state.locked_until,
                Some(at(minute + expected)),
                "lockout {} should last {expected} minutes",
                state.consecutive_lockouts
            );
            // Wait it out, then attack again.
            minute += expected;
        }
    }

    #[test]
    fn a_success_clears_everything_including_the_escalation() {
        let policy = Policy::default();
        let mut state = State::default();
        for _ in 0..(policy.max_attempts * 3) {
            state = policy.on_failure(state, at(0));
        }
        let cleared = Policy::on_success();
        assert_eq!(cleared, State::default());
        assert!(!cleared.is_locked(at(0)));
        assert_eq!(cleared.consecutive_lockouts, 0);
    }

    #[test]
    fn retry_after_is_rounded_up_and_never_zero() {
        let policy = Policy::default();
        let mut state = State::default();
        for _ in 0..policy.max_attempts {
            state = policy.on_failure(state, at(0));
        }
        assert_eq!(state.retry_after_seconds(at(0)), Some(900));
        assert_eq!(state.retry_after_seconds(at(14)), Some(60));
        assert_eq!(state.retry_after_seconds(at(15)), None);

        // A fraction of a second remaining must not become `Retry-After: 0`.
        let almost = at(15) - Duration::milliseconds(1);
        assert_eq!(state.retry_after_seconds(almost), Some(1));
    }

    #[test]
    fn the_account_counter_and_the_ip_counter_are_distinct_rows() {
        // The NAT case: the policy object is the same, the state is not, and
        // an operator may configure a looser IP limit precisely so that fifty
        // people behind one address do not lock each other out.
        assert_eq!(SubjectKind::Account.as_str(), "account");
        assert_eq!(SubjectKind::Ip.as_str(), "ip");

        let account = Policy::default();
        let ip = Policy {
            max_attempts: 50,
            ..Policy::default()
        };
        let mut account_state = State::default();
        let mut ip_state = State::default();
        for _ in 0..account.max_attempts {
            account_state = account.on_failure(account_state, at(0));
            ip_state = ip.on_failure(ip_state, at(0));
        }
        assert!(account_state.is_locked(at(0)));
        assert!(!ip_state.is_locked(at(0)));
    }
}
