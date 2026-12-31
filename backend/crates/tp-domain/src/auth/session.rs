//! Session lifetime arithmetic: expiry, sliding renewal, step-up windows, and
//! the rotation reasons.
//!
//! `session` carries **two** deadlines (`0005_identity_session.sql`), and both
//! matter:
//!
//! - `idle_expires_at` — pushed forward by activity. A laptop closed for a
//!   fortnight has to log in again.
//! - `absolute_expires_at` — never moves. A session that has been alive for a
//!   month has to log in again no matter how busy its owner was.
//!
//! The schema enforces `absolute_expires_at >= idle_expires_at`, so
//! [`Lifetime::renew`] clamps rather than assuming.

use chrono::{DateTime, Duration, Utc};

/// How often `last_seen_at` may be written.
///
/// design-ops-security.md §10.3.3: "at most once every 5 minutes per session,
/// so an active user does not generate a write per request." The session table
/// is on the hot path of every authenticated request; a write per request would
/// make it the busiest table in the product for no product reason.
pub const TOUCH_INTERVAL: Duration = Duration::minutes(5);

/// How long a step-up re-authentication lasts.
///
/// design-backend.md §11.4. Fifteen minutes is long enough to finish creating
/// an API key and short enough that a walked-away-from laptop is not a
/// workspace deletion.
pub const ELEVATION_WINDOW: Duration = Duration::minutes(15);

/// Why a session row was replaced by a new one.
///
/// Every value here exists in the `rotation_reason` check constraint. A new
/// variant needs a migration, which is the point: "why was this session
/// rotated" must be answerable from the row in an incident, and a free-text
/// column would answer it with whatever the handler felt like writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationReason {
    /// A fresh login. The id is **always** new — a pre-auth row is never
    /// promoted, which is what closes session fixation.
    Login,
    /// The password changed.
    PasswordChange,
    /// A factor was enrolled or removed.
    MfaChange,
    /// The email address changed.
    EmailChange,
    /// A step-up re-authentication.
    Reauth,
    /// The user's role changed, or they were removed from a workspace.
    PrivilegeChange,
}

impl RotationReason {
    /// The `session.rotation_reason` column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::PasswordChange => "password_change",
            Self::MfaChange => "mfa_change",
            Self::EmailChange => "email_change",
            Self::Reauth => "reauth",
            Self::PrivilegeChange => "privilege_change",
        }
    }

    /// Should the other sessions belonging to this user be revoked too?
    ///
    /// design-ops-security.md §10.3.3: a password change, an MFA change and an
    /// email change all end every other session, because each of them is what
    /// somebody does when they think they have been compromised. A step-up
    /// re-auth does not — the user is proving who they are, not disowning
    /// their other devices.
    #[must_use]
    pub const fn revokes_siblings(self) -> bool {
        match self {
            Self::PasswordChange | Self::MfaChange | Self::EmailChange => true,
            Self::Login | Self::Reauth | Self::PrivilegeChange => false,
        }
    }

    /// The matching `session.revocation_reason` for the sessions this rotation
    /// ends. `None` when it ends none.
    #[must_use]
    pub const fn sibling_revocation_reason(self) -> Option<&'static str> {
        match self {
            Self::PasswordChange => Some("password_change"),
            Self::MfaChange => Some("mfa_change"),
            Self::EmailChange => Some("email_change"),
            Self::Login | Self::Reauth | Self::PrivilegeChange => None,
        }
    }
}

/// Why a session ended.
///
/// Every value exists in the `revocation_reason` check constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    /// The user signed out of this device.
    Logout,
    /// The user signed out everywhere.
    LogoutAll,
    /// A password change ended it.
    PasswordChange,
    /// An MFA change ended it.
    MfaChange,
    /// An email change ended it.
    EmailChange,
    /// An administrator ended it.
    AdminRevoked,
    /// The user was removed from the workspace.
    MemberRemoved,
    /// The user was suspended.
    UserSuspended,
    /// `TP_SESSION_MAX_PER_USER` evicted the oldest.
    MaxSessionsExceeded,
    /// Idle past `idle_expires_at`.
    IdleExpired,
    /// Older than `absolute_expires_at`.
    AbsoluteExpired,
}

impl RevocationReason {
    /// The `session.revocation_reason` column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::LogoutAll => "logout_all",
            Self::PasswordChange => "password_change",
            Self::MfaChange => "mfa_change",
            Self::EmailChange => "email_change",
            Self::AdminRevoked => "admin_revoked",
            Self::MemberRemoved => "member_removed",
            Self::UserSuspended => "user_suspended",
            Self::MaxSessionsExceeded => "max_sessions_exceeded",
            Self::IdleExpired => "idle_expired",
            Self::AbsoluteExpired => "absolute_expired",
        }
    }
}

/// The two configured session timeouts.
#[derive(Debug, Clone, Copy)]
pub struct Lifetime {
    /// `TP_SESSION_IDLE_TIMEOUT`.
    pub idle: Duration,
    /// `TP_SESSION_ABSOLUTE_TIMEOUT`.
    pub absolute: Duration,
}

impl Default for Lifetime {
    /// The shipped defaults: 7-day idle, 30-day absolute.
    fn default() -> Self {
        Self {
            idle: Duration::days(7),
            absolute: Duration::days(30),
        }
    }
}

/// The two deadlines on a session row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadlines {
    /// `idle_expires_at`.
    pub idle_expires_at: DateTime<Utc>,
    /// `absolute_expires_at`.
    pub absolute_expires_at: DateTime<Utc>,
}

/// Why a session is no longer usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// Untouched for longer than the idle timeout.
    Idle,
    /// Older than the absolute timeout.
    Absolute,
}

impl Expiry {
    /// The revocation reason to record.
    #[must_use]
    pub const fn revocation_reason(self) -> RevocationReason {
        match self {
            Self::Idle => RevocationReason::IdleExpired,
            Self::Absolute => RevocationReason::AbsoluteExpired,
        }
    }
}

impl Lifetime {
    /// The deadlines for a session created now.
    #[must_use]
    pub fn issue(&self, now: DateTime<Utc>) -> Deadlines {
        let absolute_expires_at = now + self.absolute;
        Deadlines {
            // The schema's `session_absolute_after_idle` check: the idle
            // deadline can never be later than the absolute one, so an
            // operator who sets a 30-day idle and a 7-day absolute gets a
            // consistent row rather than a constraint violation at 2 a.m.
            idle_expires_at: (now + self.idle).min(absolute_expires_at),
            absolute_expires_at,
        }
    }

    /// The deadlines after activity on an existing session.
    ///
    /// The absolute deadline never moves. That is the whole point of having
    /// two.
    #[must_use]
    pub fn renew(&self, current: Deadlines, now: DateTime<Utc>) -> Deadlines {
        Deadlines {
            idle_expires_at: (now + self.idle).min(current.absolute_expires_at),
            absolute_expires_at: current.absolute_expires_at,
        }
    }
}

impl Deadlines {
    /// Has this session expired, and if so, which deadline caught it?
    ///
    /// The absolute deadline is checked first: when both have passed, the
    /// truthful reason is the one that could not have been avoided by using
    /// the product more.
    #[must_use]
    pub fn expired(&self, now: DateTime<Utc>) -> Option<Expiry> {
        if now >= self.absolute_expires_at {
            Some(Expiry::Absolute)
        } else if now >= self.idle_expires_at {
            Some(Expiry::Idle)
        } else {
            None
        }
    }

    /// The `expires_at` the API reports.
    ///
    /// design-api.md §4.1.3 exposes one deadline, and the honest one to expose
    /// is the earlier: it is when the user will actually be asked to log in.
    #[must_use]
    pub fn effective_expires_at(&self) -> DateTime<Utc> {
        self.idle_expires_at.min(self.absolute_expires_at)
    }
}

/// Should `last_seen_at` be written on this request?
///
/// The guard that keeps the session table off the write path of every request.
#[must_use]
pub fn should_touch(last_seen_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    now - last_seen_at >= TOUCH_INTERVAL
}

/// Is this session inside its step-up window?
#[must_use]
pub fn is_elevated(elevated_until: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    elevated_until.is_some_and(|until| until > now)
}

/// Was the second factor satisfied recently enough for a sensitive action?
///
/// design-api.md §2.6: when the workspace enforces 2FA, `members:write`,
/// `api_keys:write`, `mailboxes:connect`, `billing:write` and workspace
/// deletion all require `mfa_satisfied_at` within 15 minutes.
#[must_use]
pub fn mfa_is_fresh(mfa_satisfied_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    mfa_satisfied_at.is_some_and(|at| now - at < ELEVATION_WINDOW && at <= now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(days: i64, minutes: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + days * 86_400 + minutes * 60, 0)
            .expect("valid instant")
    }

    #[test]
    fn a_new_session_gets_both_deadlines() {
        let lifetime = Lifetime::default();
        let issued = lifetime.issue(at(0, 0));
        assert_eq!(issued.idle_expires_at, at(7, 0));
        assert_eq!(issued.absolute_expires_at, at(30, 0));
        assert_eq!(issued.effective_expires_at(), at(7, 0));
    }

    #[test]
    fn the_idle_deadline_never_exceeds_the_absolute_one() {
        // 0005_identity_session.sql:
        //   constraint session_absolute_after_idle check (absolute >= idle)
        // An operator setting a 30-day idle and a 7-day absolute must get a
        // consistent row, not a constraint violation.
        let inverted = Lifetime {
            idle: Duration::days(30),
            absolute: Duration::days(7),
        };
        let issued = inverted.issue(at(0, 0));
        assert_eq!(issued.idle_expires_at, issued.absolute_expires_at);
        assert!(issued.absolute_expires_at >= issued.idle_expires_at);
    }

    #[test]
    fn activity_pushes_the_idle_deadline_and_never_the_absolute_one() {
        let lifetime = Lifetime::default();
        let mut deadlines = lifetime.issue(at(0, 0));
        for day in 1..25 {
            deadlines = lifetime.renew(deadlines, at(day, 0));
            assert_eq!(
                deadlines.absolute_expires_at,
                at(30, 0),
                "the absolute deadline moved on day {day}"
            );
            assert!(deadlines.expired(at(day, 0)).is_none());
        }
    }

    #[test]
    fn a_busy_user_is_still_logged_out_at_the_absolute_deadline() {
        let lifetime = Lifetime::default();
        let mut deadlines = lifetime.issue(at(0, 0));
        for day in 1..40 {
            deadlines = lifetime.renew(deadlines, at(day, 0));
        }
        // Renewal clamped every idle deadline to the absolute one.
        assert_eq!(deadlines.idle_expires_at, at(30, 0));
        assert_eq!(deadlines.expired(at(30, 0)), Some(Expiry::Absolute));
        assert_eq!(
            deadlines.expired(at(30, 0)).map(Expiry::revocation_reason),
            Some(RevocationReason::AbsoluteExpired)
        );
    }

    #[test]
    fn a_closed_laptop_expires_on_idle() {
        let lifetime = Lifetime::default();
        let deadlines = lifetime.issue(at(0, 0));
        assert!(deadlines.expired(at(6, 0)).is_none());
        assert_eq!(deadlines.expired(at(7, 0)), Some(Expiry::Idle));
        assert_eq!(
            deadlines.expired(at(8, 0)).map(Expiry::revocation_reason),
            Some(RevocationReason::IdleExpired)
        );
    }

    #[test]
    fn when_both_deadlines_have_passed_the_absolute_one_is_reported() {
        let lifetime = Lifetime::default();
        let deadlines = lifetime.issue(at(0, 0));
        assert_eq!(deadlines.expired(at(31, 0)), Some(Expiry::Absolute));
    }

    #[test]
    fn last_seen_is_written_at_most_once_every_five_minutes() {
        let last = at(0, 0);
        assert!(!should_touch(last, at(0, 0)));
        assert!(!should_touch(last, at(0, 4)));
        assert!(should_touch(last, at(0, 5)));
        assert!(should_touch(last, at(1, 0)));
    }

    #[test]
    fn the_step_up_window_is_fifteen_minutes_and_closes() {
        assert!(!is_elevated(None, at(0, 0)));
        let until = at(0, 0) + ELEVATION_WINDOW;
        assert!(is_elevated(Some(until), at(0, 14)));
        assert!(!is_elevated(Some(until), at(0, 15)));
        assert!(!is_elevated(Some(until), at(0, 16)));
    }

    #[test]
    fn a_second_factor_goes_stale_after_fifteen_minutes() {
        assert!(!mfa_is_fresh(None, at(0, 0)));
        assert!(mfa_is_fresh(Some(at(0, 0)), at(0, 14)));
        assert!(!mfa_is_fresh(Some(at(0, 0)), at(0, 15)));
        // A timestamp in the future is not freshness, it is a broken clock.
        assert!(!mfa_is_fresh(Some(at(1, 0)), at(0, 0)));
    }

    #[test]
    fn rotation_reasons_match_the_column_check_constraint() {
        // 0005_identity_session.sql lists exactly these six.
        let names: Vec<&str> = [
            RotationReason::Login,
            RotationReason::PasswordChange,
            RotationReason::MfaChange,
            RotationReason::EmailChange,
            RotationReason::Reauth,
            RotationReason::PrivilegeChange,
        ]
        .iter()
        .map(|reason| reason.as_str())
        .collect();
        assert_eq!(
            names,
            [
                "login",
                "password_change",
                "mfa_change",
                "email_change",
                "reauth",
                "privilege_change"
            ]
        );
    }

    #[test]
    fn the_rotations_that_mean_i_think_i_was_compromised_end_every_other_session() {
        for reason in [
            RotationReason::PasswordChange,
            RotationReason::MfaChange,
            RotationReason::EmailChange,
        ] {
            assert!(reason.revokes_siblings(), "{}", reason.as_str());
            assert_eq!(
                reason.sibling_revocation_reason(),
                Some(reason.as_str()),
                "the revocation reason must name the same event"
            );
        }
        for reason in [
            RotationReason::Login,
            RotationReason::Reauth,
            RotationReason::PrivilegeChange,
        ] {
            assert!(!reason.revokes_siblings(), "{}", reason.as_str());
            assert_eq!(reason.sibling_revocation_reason(), None);
        }
    }

    #[test]
    fn revocation_reasons_match_the_column_check_constraint() {
        for (reason, expected) in [
            (RevocationReason::Logout, "logout"),
            (RevocationReason::LogoutAll, "logout_all"),
            (RevocationReason::PasswordChange, "password_change"),
            (RevocationReason::MfaChange, "mfa_change"),
            (RevocationReason::EmailChange, "email_change"),
            (RevocationReason::AdminRevoked, "admin_revoked"),
            (RevocationReason::MemberRemoved, "member_removed"),
            (RevocationReason::UserSuspended, "user_suspended"),
            (
                RevocationReason::MaxSessionsExceeded,
                "max_sessions_exceeded",
            ),
            (RevocationReason::IdleExpired, "idle_expired"),
            (RevocationReason::AbsoluteExpired, "absolute_expired"),
        ] {
            assert_eq!(reason.as_str(), expected);
        }
    }
}
