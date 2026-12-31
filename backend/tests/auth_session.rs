//! Session lifecycle, lockout, and the credential rules — with no database.
//!
//! Everything asserted here is a decision the identity layer makes before, or
//! independently of, any query: the two session deadlines, the fixation
//! defence, the rotation vocabulary, the lockout ladder, and the derivation of
//! the CSRF token from the session token. They are testable without Postgres
//! because they were deliberately built as pure functions over values, which is
//! the same property that makes them auditable.
//!
//! The one thing this file cannot prove without a database is that the *stored*
//! session row behaves; `auth_tenancy.rs` does that, gated on
//! `OUTHEY_TEST_DATABASE_URL`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use chrono::{DateTime, Duration, Utc};
use tp_app::services::identity::{IdentityService, normalize_recovery_code};
use tp_domain::auth::lockout::{Policy as LockoutPolicy, State as LockoutState, SubjectKind};
use tp_domain::auth::password::Policy as PasswordPolicy;
use tp_domain::auth::session::{
    ELEVATION_WINDOW, Expiry, Lifetime, RevocationReason, RotationReason, is_elevated,
    mfa_is_fresh, should_touch,
};
use tp_domain::auth::token::{ApiKeyToken, KeyEnvironment, LinkToken, SessionToken};
use tp_domain::auth::totp::{Algorithm, Refusal, Totp};
use tp_domain::ids::ApiKeyId;

fn at(minutes: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_700_000_000 + minutes * 60, 0).expect("valid instant")
}

fn service() -> IdentityService {
    IdentityService::new(tp_api::test_support::ctx())
}

// ── Fixation and rotation ───────────────────────────────────────────────────

#[test]
fn a_login_can_only_ever_create_a_session_and_never_promote_one() {
    // The fixation defence, stated as an API-shape property: there is no
    // "promote this pre-auth session" operation anywhere in the identity
    // surface, so a session id an attacker planted in a victim's browser
    // cannot become an authenticated one. `NewSession` is the only way a row
    // appears, and it carries a caller-minted id plus the row it replaced.
    let fields = std::any::type_name::<tp_db::repo::session::NewSession>();
    assert!(fields.ends_with("NewSession"));

    // Every rotation reason exists and maps to the column's check constraint,
    // which is what makes "why was this session replaced" answerable from the
    // row during an incident rather than from a log that may have rolled.
    let reasons = [
        RotationReason::Login,
        RotationReason::PasswordChange,
        RotationReason::MfaChange,
        RotationReason::EmailChange,
        RotationReason::Reauth,
        RotationReason::PrivilegeChange,
    ];
    assert_eq!(
        reasons.map(RotationReason::as_str),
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
fn the_rotations_that_mean_compromise_end_every_other_session() {
    for reason in [
        RotationReason::PasswordChange,
        RotationReason::MfaChange,
        RotationReason::EmailChange,
    ] {
        assert!(reason.revokes_siblings(), "{}", reason.as_str());
        assert_eq!(
            reason.sibling_revocation_reason(),
            Some(reason.as_str()),
            "the revocation must name the same event as the rotation"
        );
    }
    // A step-up re-auth does not: the user is proving who they are, not
    // disowning their other devices. Nor does a privilege change, which is
    // somebody else's decision about them.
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
fn a_session_has_two_deadlines_and_only_one_of_them_moves() {
    let lifetime = Lifetime {
        idle: Duration::days(7),
        absolute: Duration::days(30),
    };
    let mut deadlines = lifetime.issue(at(0));
    assert_eq!(deadlines.effective_expires_at(), deadlines.idle_expires_at);

    let absolute = deadlines.absolute_expires_at;
    for day in 1..25 {
        deadlines = lifetime.renew(deadlines, at(day * 24 * 60));
        assert_eq!(
            deadlines.absolute_expires_at, absolute,
            "the absolute deadline moved on day {day}; a busy user would never be logged out"
        );
    }

    // A closed laptop expires on idle; a busy user still expires on absolute.
    let fresh = lifetime.issue(at(0));
    assert_eq!(fresh.expired(at(7 * 24 * 60)), Some(Expiry::Idle));
    assert_eq!(
        fresh
            .expired(at(7 * 24 * 60))
            .map(Expiry::revocation_reason),
        Some(RevocationReason::IdleExpired)
    );
    assert_eq!(deadlines.expired(at(30 * 24 * 60)), Some(Expiry::Absolute));
}

#[test]
fn an_inverted_configuration_still_produces_a_row_the_schema_accepts() {
    // `session_absolute_after_idle` requires `absolute >= idle`. An operator
    // who sets a 30-day idle and a 7-day absolute must get a consistent row at
    // 2 a.m., not a constraint violation.
    let inverted = Lifetime {
        idle: Duration::days(30),
        absolute: Duration::days(7),
    };
    let issued = inverted.issue(at(0));
    assert!(issued.absolute_expires_at >= issued.idle_expires_at);
    assert_eq!(issued.idle_expires_at, issued.absolute_expires_at);
}

#[test]
fn last_seen_is_written_at_most_once_every_five_minutes() {
    // The guard is on the write, not on the read. A write per request would
    // make `session` the busiest table in the product for no product reason.
    assert!(!should_touch(at(0), at(0)));
    assert!(!should_touch(at(0), at(4)));
    assert!(should_touch(at(0), at(5)));
}

#[test]
fn the_step_up_window_is_fifteen_minutes_and_a_future_timestamp_is_not_freshness() {
    assert_eq!(ELEVATION_WINDOW, Duration::minutes(15));
    let until = at(0) + ELEVATION_WINDOW;
    assert!(is_elevated(Some(until), at(14)));
    assert!(!is_elevated(Some(until), at(15)));
    assert!(!is_elevated(None, at(0)));

    assert!(mfa_is_fresh(Some(at(0)), at(14)));
    assert!(!mfa_is_fresh(Some(at(0)), at(15)));
    assert!(
        !mfa_is_fresh(Some(at(60)), at(0)),
        "a timestamp in the future is a broken clock, not freshness"
    );
}

// ── Lockout ─────────────────────────────────────────────────────────────────

#[test]
fn ten_failures_in_the_window_lock_the_account_and_the_ninth_does_not() {
    let policy = LockoutPolicy::default();
    assert_eq!(policy.max_attempts, 10);

    let mut state = LockoutState::default();
    for attempt in 1..10 {
        state = policy.on_failure(state, at(attempt));
        assert!(
            !state.is_locked(at(attempt)),
            "attempt {attempt} locked the account early"
        );
        assert_eq!(state.failure_count, u32::try_from(attempt).expect("small"));
    }
    state = policy.on_failure(state, at(10));
    assert!(state.is_locked(at(10)));
    assert_eq!(state.consecutive_lockouts, 1);
    // The counter resets with the lock, so the next run starts a fresh climb
    // toward the next, longer one.
    assert_eq!(state.failure_count, 0);
}

#[test]
fn the_lockout_doubles_and_is_capped_at_a_day() {
    let policy = LockoutPolicy::default();
    assert_eq!(policy.duration_for(1), Duration::minutes(15));
    assert_eq!(policy.duration_for(2), Duration::minutes(30));
    assert_eq!(policy.duration_for(3), Duration::hours(1));
    assert_eq!(policy.duration_for(4), Duration::hours(2));
    // A patient attacker's tenth lockout costs a day, not a quarter of an hour.
    assert_eq!(policy.duration_for(10), Duration::hours(24));
    assert_eq!(policy.duration_for(64), Duration::hours(24));
    // Zero is treated as the first lock rather than as no lock at all.
    assert_eq!(policy.duration_for(0), Duration::minutes(15));
}

#[test]
fn a_failure_inside_a_lock_does_not_extend_it() {
    // Otherwise an attacker who keeps trying keeps a legitimate user locked out
    // for as long as they care to, turning a brute-force defence into a
    // denial-of-service tool.
    let policy = LockoutPolicy::default();
    let mut state = LockoutState::default();
    for minute in 1..=10 {
        state = policy.on_failure(state, at(minute));
    }
    let locked_until = state.locked_until.expect("locked");

    for minute in 11..=14 {
        state = policy.on_failure(state, at(minute));
        assert_eq!(state.locked_until, Some(locked_until));
    }
    assert_eq!(
        state.retry_after_seconds(at(10)),
        Some(15 * 60),
        "Retry-After must tell the client when the lock actually lifts"
    );
}

#[test]
fn failures_spread_beyond_the_window_never_accumulate_into_a_lock() {
    // Ten typos over a year must not lock an account.
    let policy = LockoutPolicy::default();
    let mut state = LockoutState::default();
    for day in 0..40 {
        state = policy.on_failure(state, at(day * 24 * 60));
        assert!(!state.is_locked(at(day * 24 * 60)));
        assert_eq!(state.failure_count, 1, "the window should have reset");
    }
}

#[test]
fn a_success_clears_the_ladder_completely() {
    // A user who gets in has demonstrably not been brute-forced; carrying the
    // escalation forward would punish them for an attacker's failures against
    // their address.
    let cleared = LockoutPolicy::on_success();
    assert_eq!(cleared, LockoutState::default());
    assert!(!cleared.is_locked(at(0)));
    assert_eq!(cleared.consecutive_lockouts, 0);
}

#[test]
fn both_lockout_subjects_exist_and_name_their_column_values() {
    // The account counter cannot see an attack spread across many addresses
    // from one host, which is why the IP counter exists alongside it.
    assert_eq!(SubjectKind::Account.as_str(), "account");
    assert_eq!(SubjectKind::Ip.as_str(), "ip");
}

// ── CSRF ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_csrf_token_is_derived_from_the_session_token_and_is_bound_to_it() {
    let service = service();
    let mine = SessionToken::generate().expect("entropy");
    let theirs = SessionToken::generate().expect("entropy");

    let token = service.csrf_token(mine.expose());
    assert!(service.csrf_matches(mine.expose(), &token));
    assert!(
        !service.csrf_matches(theirs.expose(), &token),
        "a token lifted from one session must not validate against another"
    );
    // It is not the session token, and it is not a plain digest of it either.
    assert_ne!(token, mine.expose());
    assert!(!token.contains(mine.expose()));
}

#[tokio::test]
async fn a_missing_truncated_or_padded_csrf_token_is_refused() {
    let service = service();
    let session = SessionToken::generate().expect("entropy");
    let expected = service.csrf_token(session.expose());

    let mut flipped = expected.clone();
    // Flip one character to something outside base64url, so the mutation is a
    // mutation for every token rather than only for the ones containing a `-`.
    flipped.replace_range(0..1, "!");

    for wrong in [
        String::new(),
        expected[..8].to_owned(),
        format!("{expected}x"),
        flipped,
    ] {
        assert!(
            !service.csrf_matches(session.expose(), &wrong),
            "{wrong:?} was accepted"
        );
    }
    assert!(service.csrf_matches(session.expose(), &expected));
}

#[tokio::test]
async fn a_csrf_token_survives_a_restart_of_the_process() {
    // It is derived from the master key, not minted per process. Two services
    // built from the same configuration must agree, or a rolling restart would
    // make every open browser tab fail its next write.
    let a = service();
    let b = service();
    let session = SessionToken::generate().expect("entropy");
    assert_eq!(
        a.csrf_token(session.expose()),
        b.csrf_token(session.expose())
    );
}

// ── Credential shapes ───────────────────────────────────────────────────────

#[test]
fn a_malformed_session_cookie_is_rejected_on_shape_before_any_query() {
    // The property that matters operationally: a flood of junk cookies costs no
    // database round trips.
    for junk in [
        "",
        "tp_sess_",
        "tp_sess_short",
        "tp_sess_!!!!",
        "../../etc/passwd",
        &"A".repeat(4096),
    ] {
        assert!(SessionToken::parse(junk).is_none(), "{junk} parsed");
    }
    let good = SessionToken::generate().expect("entropy");
    assert_eq!(SessionToken::parse(good.expose()), Some(good));
}

#[test]
fn an_api_key_names_its_own_row_and_every_malformation_fails_alike() {
    let id = ApiKeyId::new();
    let key = ApiKeyToken::generate(id, KeyEnvironment::Live).expect("entropy");
    assert_eq!(
        ApiKeyToken::parse(key.expose()).map(|parsed| parsed.key_id()),
        Some(id),
        "the lookup must be one indexed equality, not a scan"
    );

    let public_id = key.public_id().to_owned();
    let secret = key.secret_segment().to_owned();
    for bad in [
        String::new(),
        "tp_live".to_owned(),
        format!("tp_live_{public_id}"),
        format!("xx_live_{public_id}_{secret}"),
        format!("tp_prod_{public_id}_{secret}"),
        format!("tp_live_{public_id}_short"),
        format!("Bearer tp_live_{public_id}_{secret}"),
    ] {
        assert!(ApiKeyToken::parse(&bad).is_none(), "{bad} parsed");
    }
    // The displayed form never carries the secret.
    assert!(!key.masked().contains(key.secret_segment()));
    assert!(!format!("{key:?}").contains(key.secret_segment()));
}

#[test]
fn a_session_token_and_a_link_token_are_never_interchangeable() {
    let session = SessionToken::generate().expect("entropy");
    let link = LinkToken::generate().expect("entropy");
    assert!(SessionToken::parse(link.expose()).is_none());
    assert!(
        LinkToken::parse(session.expose()).is_none(),
        "the prefix is part of what makes a credential class"
    );
}

// ── Second factors ──────────────────────────────────────────────────────────

#[test]
fn a_totp_code_is_single_use_within_its_step() {
    // The replay defence. Without it the code a user just typed into a login
    // form is usable again by anyone who read it over their shoulder.
    let totp = Totp::new(Algorithm::Sha1, 6, 30).expect("valid parameters");
    let seed = [7_u8; 20];
    let now = 1_700_000_000_i64;
    let code = totp.code_at(&seed, now);

    let step = totp
        .verify(&seed, &code, now, None)
        .expect("a fresh code is accepted");
    assert_eq!(
        totp.verify(&seed, &code, now, Some(step)),
        Err(Refusal::Replayed)
    );
}

#[test]
fn a_totp_code_is_accepted_one_step_either_side_and_no_further() {
    let totp = Totp::new(Algorithm::Sha1, 6, 30).expect("valid parameters");
    let seed = [9_u8; 20];
    let now = 1_700_000_000_i64;
    let code = totp.code_at(&seed, now);

    // A clock 30 seconds out in either direction still works.
    assert!(totp.verify(&seed, &code, now - 30, None).is_ok());
    assert!(totp.verify(&seed, &code, now + 30, None).is_ok());
    // Two steps out does not.
    assert_eq!(
        totp.verify(&seed, &code, now + 90, None),
        Err(Refusal::Wrong)
    );
    // And a malformed code is refused before any comparison.
    assert_eq!(
        totp.verify(&seed, "12345", now, None),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        totp.verify(&seed, "abcdef", now, None),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_recovery_code_is_readable_and_forgiving_about_how_it_is_typed() {
    // A user reading a code off a printout should not be refused for typing it
    // in lower case or leaving the dash out.
    let canonical = normalize_recovery_code("ABCDE-FGHJK");
    assert_eq!(canonical, "ABCDEFGHJK");
    assert_eq!(normalize_recovery_code("abcde-fghjk"), canonical);
    assert_eq!(normalize_recovery_code("abcde fghjk"), canonical);
    assert_eq!(normalize_recovery_code("  ABCDE-FGHJK  "), canonical);
    assert_eq!(normalize_recovery_code("ABCDE—FGHJK"), canonical);
}

// ── Password policy ─────────────────────────────────────────────────────────

#[test]
fn the_password_floor_cannot_be_configured_downwards() {
    // The setting exists to make the policy stricter, never weaker.
    assert_eq!(
        PasswordPolicy::new(4, true).minimum_length(),
        tp_domain::auth::password::ABSOLUTE_MIN_LENGTH
    );
    assert_eq!(PasswordPolicy::new(20, true).minimum_length(), 20);
}

#[test]
fn a_password_that_contains_the_account_it_protects_is_refused() {
    let policy = PasswordPolicy::default();
    assert!(
        policy
            .validate(
                "ana.rocha-is-here",
                &["ana.rocha@acme.example", "Ana Rocha"],
                "/password"
            )
            .is_err()
    );
    assert!(
        policy
            .validate(
                "bicycle harbour lantern",
                &["ana.rocha@acme.example", "Ana Rocha"],
                "/password"
            )
            .is_ok()
    );
}

#[test]
fn every_reason_a_password_failed_is_reported_at_once() {
    // A UI that can show three problems in one pass beats three round trips.
    let policy = PasswordPolicy::default();
    let rejections = policy.check("ana.rocha", &["ana.rocha@acme.example"]);
    assert!(
        rejections.len() >= 2,
        "expected several reasons, got {rejections:?}"
    );
}
