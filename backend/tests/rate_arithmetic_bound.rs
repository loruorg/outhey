//! The bounce rate is a rate: what the threshold is compared against, and why
//! it cannot exceed 1.
//!
//! # The defect this file pins
//!
//! `alert_evaluate` divided a **time-range** count of `bounce` rows by a
//! **count-limited** window of `sent` events, with no clamp. The two sides
//! counted different things in two independent ways:
//!
//! * **grain** — a `bounce` row is a fact about one *recipient*
//!   (`services::send::in_band_refusals` iterates `outcome.rejected`), while a
//!   `sent` event is one *transmission*, so one multi-recipient refusal moved
//!   the numerator by several and the denominator by one;
//! * **window** — a DSN carries the report's own arrival time
//!   (`jobs::bounce_dsn`, `occurred_at: received`), so a report landing today
//!   for a send older than the window entered the numerator while its attempt
//!   sat outside the denominator.
//!
//! With a backlog of older sends the ratio was unbounded relative to a fixed
//! `N`. A rail that can report 300% pauses healthy campaigns, and shows an
//! operator a number that cannot be real on the incident's frozen evidence.
//!
//! # The fix asserted here
//!
//! Not a clamp — a clamp hides the disagreement and leaves it to be rediscovered.
//! The numerator now counts **members of the denominator**: transmissions in the
//! window that carry at least one hard bounce. Subset by construction, therefore
//! `<= 1` by construction. `tests/rate_arithmetic_window.rs` holds the query
//! shape; this file holds the arithmetic sitting on top of it.
//!
//! # And the lower bound that was written and never called
//!
//! `tp_domain::bounce::wilson` is real, tested, and until now had exactly one
//! consumer — `bounce::policy::ProtectionRule::evaluate` — which itself had
//! zero. The shipped evaluator compared a bare ratio against the threshold with
//! nothing but `min_sample = 100` between an unlucky sample and a paused
//! domain. It now compares the **Wilson lower bound**, which is what design
//! §6.6 mandates.
//!
//! Most of this file is arithmetic and source shape and executes with no
//! database in reach. Nothing here proves the SQL returns those counts; only a
//! Postgres can, and there is none in this environment.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    clippy::cast_precision_loss
)]

use tp_domain::bounce::wilson::{Z_95, lower_bound};

const EVALUATE: &str = include_str!("../crates/tp-app/src/jobs/alert_evaluate.rs");

// ── the bound, as arithmetic ────────────────────────────────────────────────

/// A subset numerator over its own denominator is a rate, at every size.
///
/// This is the property the query is arranged to guarantee, stated where it can
/// actually be executed: for every `k <= n`, the observed ratio is in `[0, 1]`
/// and the Wilson lower bound never rises above it.
#[test]
fn a_subset_numerator_can_never_produce_a_ratio_above_one() {
    for n in [1_u64, 2, 7, 25, 100, 328, 1_000, 10_000] {
        for k in [
            0,
            1,
            n.div_euclid(3),
            n.div_euclid(2),
            n.saturating_sub(1),
            n,
        ] {
            if k > n {
                continue;
            }
            let observed = (k as f64) / (n as f64);
            assert!(
                (0.0..=1.0).contains(&observed),
                "{k}/{n} left the unit interval"
            );
            let low = lower_bound(k, n, Z_95);
            assert!(
                low <= observed + 1e-12,
                "the lower bound {low} rose above the observation {observed} at {k}/{n}"
            );
            assert!((0.0..=1.0).contains(&low));
        }
    }
}

/// What the old arithmetic could produce, kept as the thing being prevented.
///
/// 900 hard bounces reported against a 300-send window is not a hypothetical:
/// it is one backlog of DSNs landing for sends that rolled out of the window,
/// which is the *normal* case for a mailbox that has been sending for a week.
/// The old expression yields 3.0. Nothing downstream rejected it — the
/// threshold comparison is `value >= act_threshold`, and 3.0 clears every
/// threshold in the registry.
#[test]
fn the_unaligned_expression_is_the_one_that_could_report_three_hundred_percent() {
    let unaligned = 900.0_f64 / 300.0_f64;
    assert_eq!(unaligned, 3.0, "this is the number the rail could print");
    assert!(unaligned >= 0.05, "and it clears every seeded threshold");

    // Aligned, the same evidence is at most "every one of the 300 bounced".
    let aligned = 300.0_f64 / 300.0_f64;
    assert!(aligned <= 1.0);
    // The other 600 do not vanish: they are `hard_bounce_spill`, carried on the
    // evidence. See `rate_arithmetic_window.rs`.
}

/// The false pause the lower bound exists to prevent.
///
/// Five hard bounces in a hundred sends is a 5% point estimate, which is
/// exactly the seeded mailbox pause threshold, and it is also entirely
/// consistent with a true rate under 3%. `min_sample = 100` does not help: the
/// sample *is* 100.
#[test]
fn a_bare_ratio_at_the_minimum_sample_would_pause_on_evidence_that_does_not_support_it() {
    let observed = 5.0 / 100.0;
    let low = lower_bound(5, 100, Z_95);

    assert!(observed >= 0.05, "the bare ratio trips the 5% threshold");
    assert!(
        low < 0.05,
        "and the honest reading of the same sample does not: {low}"
    );

    // A genuinely bad rate at the same sample still trips it, so this is not a
    // rail that has been turned off.
    assert!(lower_bound(12, 100, Z_95) > 0.05);
}

// ── the wiring, as source shape ─────────────────────────────────────────────

/// The evaluator compares the threshold against the bound, not the ratio.
#[test]
fn the_threshold_is_compared_against_the_wilson_lower_bound() {
    assert!(
        EVALUATE.contains("use tp_domain::bounce::wilson;"),
        "alert_evaluate no longer imports the Wilson bound; the module is back to having no \
         shipped consumer, which is the state this test exists to end"
    );
    assert!(
        EVALUATE.contains("decide_on: wilson::lower_bound(k, n, wilson::Z_95)"),
        "the rate measurement no longer derives its decision value from the Wilson lower bound"
    );
    assert!(
        EVALUATE.contains("act.is_some_and(|threshold| measurement.decide_on >= threshold)"),
        "the act threshold is no longer compared against the lower bound"
    );
    assert!(
        EVALUATE.contains("warn.is_some_and(|threshold| measurement.decide_on >= threshold)"),
        "the warn threshold is no longer compared against the lower bound"
    );
}

/// A binary state and a lag in seconds are not proportions.
///
/// `AUTH-BROKEN` measures "the check failed" and `ROLLUP-LAG` measures seconds.
/// Feeding either through a binomial interval would be arithmetic applied to
/// something that is not a count of successes in trials — and for the binary
/// rules it would silently disarm them, because the lower bound of 1/1 is 0.21
/// and every consecutive-checks rule compares against 1.
#[test]
fn the_non_proportion_signals_are_decided_on_their_own_value() {
    assert!(
        EVALUATE.contains("const fn state(value: f64, numerator: i64) -> Self")
            && EVALUATE.contains("decide_on: value,"),
        "the binary and lag signals no longer bypass the binomial bound"
    );
    // The arithmetic that makes this necessary, so the reason is executable.
    assert!(
        lower_bound(1, 1, Z_95) < 1.0,
        "if this were 1.0 the guard above would be unnecessary"
    );
}

/// Clearing reads the observation; breaching reads the bound.
///
/// A rule that cleared on its own lower bound would resume sending on a thin
/// sample — the exact evidence the bound exists to distrust — so the two sides
/// deliberately read different numbers, and both directions are conservative.
#[test]
fn the_clear_side_reads_the_observed_value() {
    assert!(
        EVALUATE.contains("} else if measurement.value <= clear {"),
        "the clear condition moved off the observed value"
    );
}

/// No clamp was added, because the alignment is the bound.
///
/// If a clamp is ever needed here again it means the numerator has stopped
/// being a subset of the denominator, and the right response is to fix that,
/// not to flatten the symptom into a plausible-looking 1.0.
#[test]
fn the_observed_ratio_is_not_clamped() {
    let rate = EVALUATE
        .find("fn rate(numerator: i64, sample: i64")
        .expect("Measurement::rate still exists");
    let rest = &EVALUATE[rate..];
    let end = rest.find("\n    /// ").expect("another item follows rate");
    let body = &rest[..end];
    assert!(
        !body.contains(".clamp(") && !body.contains(".min(1.0)"),
        "a clamp appeared in the rate constructor; the alignment is incomplete if one is needed"
    );
    assert!(
        body.contains("(k as f64) / (n as f64)"),
        "the observed ratio is no longer the plain quotient"
    );
}

/// The evidence carries the number that was compared, not only the one observed.
///
/// An incident whose evidence shows a 4% observation next to a 5% threshold and
/// a pause is unreadable. Both numbers are frozen onto it.
#[test]
fn the_frozen_evidence_records_what_was_compared_and_what_spilled() {
    for key in [
        "\"compared\": measurement.decide_on",
        "\"grain\": \"transmissions\"",
        "\"hard_bounce_spill\"",
    ] {
        assert!(
            EVALUATE.contains(key),
            "the evidence snapshot no longer carries {key}"
        );
    }
}

// ── what did not run ────────────────────────────────────────────────────────

/// Everything above is arithmetic over literals and assertions about source
/// text. **No SQL in this change has been executed**: there is no Postgres in
/// this environment, `query!` is banned so nothing in `measure_rule_window` is
/// compile-checked either, and the counts the query returns are therefore
/// unverified. The live checks are at the foot of
/// `tests/rate_arithmetic_window.rs` and skip loudly when
/// `OUTHEY_TEST_DATABASE_URL` is unset.
#[test]
fn nothing_in_this_file_touches_a_database() {
    assert!(!EVALUATE.is_empty());
}
