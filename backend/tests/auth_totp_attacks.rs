//! TOTP against the attacks that actually get used, at the layer that decides
//! them.
//!
//! `tp-domain/src/auth/totp.rs` carries the RFC 6238 vectors and its own unit
//! tests. This file does not repeat them. It asks the adversarial questions
//! those tests do not: given a code an attacker has *seen*, or a window they can
//! *shift*, or a digit budget they can *spend*, what does this implementation
//! actually allow?
//!
//! Everything here is pure — a counter, an HMAC and a truncation, with the
//! instant injected. No clock is read and no database is touched, which is why
//! these can assert exact step numbers rather than "roughly now". The paths that
//! need Postgres to mean anything (the replay floor being *persisted*, the
//! per-factor failure count) are asserted in `auth_totp_surface.rs`, which skips
//! loudly.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;

use tp_domain::auth::totp::{
    Algorithm, DRIFT_STEPS, Refusal, SECRET_BYTES, Totp, decode_base32, encode_base32,
    generate_secret,
};

/// A stable seed, so a failure here is a logic change and never a flake.
const SEED: &[u8] = b"12345678901234567890";

/// An arbitrary but fixed instant. `1_700_000_000` is divisible by 30, which
/// places it exactly on a step boundary — the least forgiving position, because
/// any off-by-one in the window arithmetic shows up immediately.
const NOW: i64 = 1_700_000_000;

// ── Replay: a code seen over the shoulder is dead ───────────────────────────

/// The property the whole `last_accepted_step` column exists for.
///
/// Not merely "the same code twice fails" — the unit tests cover that. This
/// asserts the stronger and more useful thing: once step *n* is accepted, **no
/// step at or below n** is reachable, including the drift-window neighbour an
/// attacker would reach for next.
#[test]
fn accepting_a_step_kills_every_step_at_or_below_it() {
    let totp = Totp::default();
    let current = totp.step_at(NOW);

    let accepted = totp
        .verify(SEED, &totp.code_at(SEED, NOW), NOW, None)
        .expect("the live code is accepted the first time");
    assert_eq!(accepted, current);

    // Everything in the window that is not strictly newer must now be refused,
    // and refused as a *replay* rather than as merely wrong — the distinction is
    // what the audit log and the metrics read.
    for offset in -DRIFT_STEPS..=0 {
        let step = current + offset;
        let code = totp.code_at_step(SEED, step);
        assert_eq!(
            totp.verify(SEED, &code, NOW, Some(accepted)),
            Err(Refusal::Replayed),
            "step {step} is at or below the accepted floor {accepted} and must be refused"
        );
    }
}

/// The floor must not brick the account: the next step still works.
///
/// A replay defence that also refuses the *next* code is an account-lockout
/// bug wearing a security hat, and it is the obvious way to get this wrong.
#[test]
fn the_replay_floor_does_not_lock_the_account_out() {
    let totp = Totp::default();
    let current = totp.step_at(NOW);
    let next = current + 1;

    assert_eq!(
        totp.verify(SEED, &totp.code_at_step(SEED, next), NOW, Some(current)),
        Ok(next),
        "the code after the accepted one must still work, or a user is locked out by using MFA"
    );
}

/// A shoulder-surfed code is worth nothing even inside its own 30 seconds.
///
/// The attack: an attacker reads the six digits off a screen while the victim
/// is logging in. The code is still "current" by the clock for up to 30 more
/// seconds. It must not be usable.
#[test]
fn a_code_observed_during_a_real_login_is_already_spent() {
    let totp = Totp::default();
    let victim_code = totp.code_at(SEED, NOW);
    let floor = totp
        .verify(SEED, &victim_code, NOW, None)
        .expect("the victim's own login succeeds");

    // The attacker replays one second later — the same timestep, well within the
    // code's nominal validity.
    assert_eq!(
        totp.verify(SEED, &victim_code, NOW + 1, Some(floor)),
        Err(Refusal::Replayed)
    );
    // And at the last moment the code is still nominally live.
    assert_eq!(
        totp.verify(SEED, &victim_code, NOW + 29, Some(floor)),
        Err(Refusal::Replayed)
    );
}

// ── Drift: exactly one step either way, and no more ─────────────────────────

/// The accepted window is exactly three steps wide and centred on now.
///
/// Stated as an exhaustive sweep rather than three spot checks, because the
/// failure that matters is a window that is quietly *wider* than intended, and
/// a spot check at ±2 would miss a window of ±5.
#[test]
fn the_drift_window_is_exactly_three_steps_wide() {
    let totp = Totp::default();
    let current = totp.step_at(NOW);

    let mut accepted = Vec::new();
    for offset in -10_i64..=10 {
        let step = current + offset;
        if totp
            .verify(SEED, &totp.code_at_step(SEED, step), NOW, None)
            .is_ok()
        {
            accepted.push(offset);
        }
    }

    assert_eq!(
        accepted,
        vec![-1, 0, 1],
        "the accepted window must be exactly ±1 step; a wider one multiplies the \
         brute-force surface and lengthens the life of a glimpsed code"
    );
    assert_eq!(DRIFT_STEPS, 1, "the constant and the behaviour must agree");
}

/// ±1 step of 30 seconds is a 90-second window, not a longer one.
///
/// Checked in *seconds* rather than steps, because that is the unit the risk is
/// actually stated in and the unit a reviewer reasons about.
#[test]
fn the_window_is_ninety_seconds_in_wall_clock_terms() {
    let totp = Totp::default();
    let code = totp.code_at(SEED, NOW);

    // A code minted at NOW is accepted from one step before to one step after.
    assert!(totp.verify(SEED, &code, NOW - 30, None).is_ok());
    assert!(totp.verify(SEED, &code, NOW + 30, None).is_ok());
    // But not two steps out in either direction.
    assert_eq!(
        totp.verify(SEED, &code, NOW - 60, None),
        Err(Refusal::Wrong)
    );
    assert_eq!(
        totp.verify(SEED, &code, NOW + 60, None),
        Err(Refusal::Wrong)
    );
}

// ── Brute force: the digit space, and what a window costs ───────────────────

/// A wrong code of the right shape is `Wrong`, never `Malformed`.
///
/// This is what makes the per-attempt counter meaningful. `AuthError` maps both
/// to the same 401 for the client, but only a genuine guess should be *charged*
/// — and the handler decides that from this distinction.
#[test]
fn a_plausible_guess_is_a_guess_and_not_a_parse_error() {
    let totp = Totp::default();
    let real = totp.code_at(SEED, NOW);

    let mut guesses = 0_u32;
    for candidate in 0..2_000_u32 {
        let code = format!("{candidate:06}");
        if code == real {
            continue;
        }
        match totp.verify(SEED, &code, NOW, None) {
            Err(Refusal::Wrong) => guesses += 1,
            Err(Refusal::Replayed) => {}
            other => panic!("a six-digit guess {code} should be Wrong, got {other:?}"),
        }
    }
    assert!(
        guesses > 1_900,
        "the sweep should have been counted as guesses"
    );
}

/// The window widens the guess space by exactly the number of steps in it.
///
/// The concrete cost of ±1: three codes are live at any instant instead of one,
/// so a blind guess is three times likelier to land. That is the number the
/// per-attempt limiter has to be sized against, and it is why ±1 is the ceiling
/// rather than a starting point.
#[test]
fn a_wider_window_would_multiply_the_live_codes() {
    let totp = Totp::default();
    let current = totp.step_at(NOW);

    let live: HashSet<String> = (-DRIFT_STEPS..=DRIFT_STEPS)
        .map(|offset| totp.code_at_step(SEED, current + offset))
        .collect();

    assert_eq!(
        live.len(),
        3,
        "three distinct codes are live at once; at ±2 it would be five, which is \
         a 66% larger target for the same number of guesses"
    );
    for code in &live {
        assert!(totp.verify(SEED, code, NOW, None).is_ok());
    }
}

/// Every refusal is one of the four named kinds — never a silent accept.
///
/// The fail-closed property. Junk input, an empty secret and a wrong length must
/// all land somewhere explicit; a `verify` that returned `Ok` for any of these
/// would be an authentication bypass.
#[test]
fn nothing_malformed_ever_verifies() {
    let totp = Totp::default();
    for junk in [
        "",
        " ",
        "12345",
        "1234567",
        "abcdef",
        "12345a",
        "٠١٢٣٤٥",
        "000000\n",
        "+12345",
        "1e5",
        "-00001",
    ] {
        assert!(
            totp.verify(SEED, junk, NOW, None).is_err(),
            "{junk:?} must not verify"
        );
    }
    // An empty secret is a row that lost its seed. It must verify nothing at all,
    // rather than matching whatever HMAC-of-empty-key happens to produce.
    for candidate in 0..500_u32 {
        assert_eq!(
            totp.verify(&[], &format!("{candidate:06}"), NOW, None),
            Err(Refusal::BadParameters)
        );
    }
}

// ── Enrolment binding ───────────────────────────────────────────────────────

/// A mis-scanned QR cannot confirm an enrolment.
///
/// The lockout this prevents: a user whose authenticator holds a *different*
/// secret confirms anyway, the factor goes live, and every future login fails
/// against a seed nobody has. Confirmation must be gated on a code computed
/// from the seed the server stored.
#[test]
fn a_code_from_a_different_secret_cannot_confirm_an_enrolment() {
    let totp = Totp::default();
    let enrolled = generate_secret().expect("entropy");
    let what_the_app_actually_scanned = generate_secret().expect("entropy");
    assert_ne!(enrolled, what_the_app_actually_scanned);

    let code = totp.code_at(&what_the_app_actually_scanned, NOW);
    assert_eq!(
        totp.verify(&enrolled, &code, NOW, None),
        Err(Refusal::Wrong),
        "confirming against the wrong secret would lock the user out permanently"
    );

    // And the right secret does confirm, so the gate is not simply always-closed.
    assert!(
        totp.verify(&enrolled, &totp.code_at(&enrolled, NOW), NOW, None)
            .is_ok()
    );
}

/// The confirming code's own step must be usable as the initial replay floor.
///
/// `confirm_totp_factor` writes this value. If confirmation did not set it, the
/// very code that enrolled the factor would still be usable to *log in* with,
/// which is a free replay handed to anyone watching the enrolment.
#[test]
fn the_confirming_code_is_spent_by_confirming() {
    let totp = Totp::default();
    let secret = generate_secret().expect("entropy");

    let floor = totp
        .verify(&secret, &totp.code_at(&secret, NOW), NOW, None)
        .expect("enrolment is confirmed by a valid code");

    // Simulating the login that immediately follows, with the floor persisted.
    assert_eq!(
        totp.verify(&secret, &totp.code_at(&secret, NOW), NOW, Some(floor)),
        Err(Refusal::Replayed)
    );
}

// ── The secret itself ───────────────────────────────────────────────────────

/// 160 bits, from the OS, distinct every time.
///
/// A weak or repeated seed is the one failure that no amount of replay and
/// drift discipline can compensate for.
#[test]
fn generated_secrets_are_full_entropy_and_never_repeat() {
    let mut seen = HashSet::new();
    for _ in 0..256 {
        let secret = generate_secret().expect("entropy");
        assert_eq!(secret.len(), SECRET_BYTES);
        assert_eq!(SECRET_BYTES * 8, 160);
        assert!(
            secret.iter().any(|byte| *byte != 0),
            "an all-zero seed means the RNG did not run"
        );
        assert!(seen.insert(secret), "a seed repeated within 256 draws");
    }
}

/// What a user types back must decode to what was issued.
///
/// The manual-entry path is not a nicety: it is the fallback when a camera
/// cannot focus, and a base32 round-trip bug turns into "the code never works"
/// with no diagnostic.
#[test]
fn the_manual_entry_string_round_trips_exactly() {
    for _ in 0..64 {
        let secret = generate_secret().expect("entropy");
        let shown = encode_base32(&secret);
        assert_eq!(shown.len(), 32, "160 bits is 32 unpadded base32 characters");
        assert!(
            shown
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        );

        // As shown, lowercased, and grouped into fours the way a person retypes it.
        let grouped = shown
            .as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        for variant in [shown.clone(), shown.to_lowercase(), grouped] {
            assert_eq!(
                decode_base32(&variant).as_deref(),
                Some(&secret[..]),
                "{variant} must decode back to the issued seed"
            );
        }
    }
}

/// The enrolment URI never leaks anything but the secret it is for, and stays
/// parseable whatever the workspace is called.
#[test]
fn the_otpauth_uri_survives_a_hostile_account_name() {
    let totp = Totp::default();
    let secret = generate_secret().expect("entropy");
    let uri = totp.otpauth_uri(&secret, "Acme / EU?x=1", "a b&c@example.com");

    // Exactly one query separator: an unescaped '?' or '&' in the label would
    // silently truncate the secret parameter and produce a factor that never
    // verifies.
    assert_eq!(uri.matches('?').count(), 1);
    assert_eq!(uri.matches('&').count(), 4);
    assert!(uri.contains(&format!("secret={}", encode_base32(&secret))));
    assert!(uri.starts_with("otpauth://totp/"));
    assert!(!uri.contains(' '));
}

/// The default parameters are the ones every authenticator app actually
/// implements. SHA-1 here is not weakness — HMAC-SHA-1 is unbroken, and Google
/// Authenticator ignores the `algorithm` parameter entirely, so offering
/// SHA-256 would produce enrolments that never verify.
#[test]
fn the_defaults_are_what_authenticator_apps_implement() {
    let totp = Totp::default();
    assert_eq!(totp.algorithm, Algorithm::Sha1);
    assert_eq!(totp.digits, 6);
    assert_eq!(totp.step_seconds, 30);
    assert!(
        totp.otpauth_uri(SEED, "outhey", "a@b.c")
            .contains("period=30")
    );
}
