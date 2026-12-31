//! Wilson score interval — the lower bound every rate threshold uses.
//!
//! research-deliverability.md §6.6:
//!
//! > *"Trigger on `wilson_lower(hard_bounces, sends) > threshold` so 2 bounces
//! > out of 10 sends does not pause a campaign."*
//!
//! # Why not the naive ratio
//!
//! The naive ratio `k / n` is the maximum-likelihood estimate, and at small `n`
//! it is wildly overconfident. Two bounces in ten sends is a 20% point
//! estimate, which is four times the 5% auto-pause threshold — and it is also
//! entirely consistent with a true rate of 3%. Auto-pausing a campaign on that
//! evidence is a false positive that costs the operator a morning.
//!
//! The Wilson score interval (Wilson 1927) inverts the score test for a
//! binomial proportion. Its lower bound answers the question the product
//! actually asks: *"what is the smallest true rate that is still plausible
//! given what we have seen?"* Pausing only when even the optimistic reading
//! exceeds the threshold means a pause is always defensible to the operator.
//!
//! Wilson is used instead of the textbook Wald interval because Wald is
//! degenerate at the extremes — with `k = 0` it produces the interval
//! `[0, 0]`, claiming certainty from no evidence — and Wilson stays sensible
//! there. It is also the interval Google's Postmaster Tools reports its
//! spam-ratio bounds with, so our arithmetic and theirs are comparable.

/// z for a one-sided 95% bound (two-sided 90%).
///
/// This is the value research-deliverability.md §6.6 writes into its pseudocode
/// as `z=1.96`. Strictly, 1.96 is the *two-sided* 95% quantile and the
/// one-sided 95% quantile is 1.645; the document's choice of 1.96 is the more
/// conservative one — it produces a *lower* lower-bound, so a campaign is
/// paused later, never earlier. We keep it, and name it honestly. `[PRODUCT]`
pub const Z_95: f64 = 1.96;

/// z for a one-sided 99% bound, for the rare threshold that wants more
/// evidence before acting. `[PRODUCT]`
pub const Z_99: f64 = 2.576;

/// The lower bound of the Wilson score interval for `k` successes in `n`
/// trials.
///
/// Returns a value in `[0, 1]`. `n == 0` returns `0.0`: no evidence supports no
/// action, which is the safe direction for a rule that pauses sending.
///
/// ```
/// use tp_domain::bounce::wilson::{exceeds, lower_bound, Z_95};
///
/// // Two bounces in ten sends is a 20% point estimate — four times the 5%
/// // auto-pause threshold.
/// assert!(2.0 / 10.0 > 0.05);
/// // Read honestly it is 5.7%, so the bound alone still clears the threshold;
/// // it is the minimum-sample gate that stops the pause. See `exceeds`.
/// assert!(lower_bound(2, 10, Z_95) < 0.06);
/// assert!(!exceeds(2, 10, 0.05, 25, Z_95));
/// ```
#[must_use]
pub fn lower_bound(k: u64, n: u64, z: f64) -> f64 {
    interval(k, n, z).0
}

/// The upper bound of the Wilson score interval.
///
/// Used for the honest UI statement "the bounce rate is between X and Y", which
/// is the only defensible thing to display at a sample size of 12.
#[must_use]
pub fn upper_bound(k: u64, n: u64, z: f64) -> f64 {
    interval(k, n, z).1
}

/// Both bounds at once.
///
/// The maths, with `p = k/n`:
///
/// ```text
/// centre = p + z²/2n
/// spread = z · √( p(1-p)/n + z²/4n² )
/// divisor = 1 + z²/n
/// bounds = (centre ∓ spread) / divisor
/// ```
// Same reasoning as `bounce::policy::ratio`: `k` and `n` are message counters,
// exact in f64 below 2^53 and never near it.
#[allow(
    clippy::cast_precision_loss,
    reason = "message counters cannot reach 2^53"
)]
#[must_use]
pub fn interval(k: u64, n: u64, z: f64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 0.0);
    }
    // A `k` above `n` is a caller bug; clamping is better than a NaN that
    // silently disables a safety rail.
    let k = k.min(n);

    let n_f = n as f64;
    let p = (k as f64) / n_f;
    let z2 = z * z;

    let divisor = 1.0 + z2 / n_f;
    let centre = p + z2 / (2.0 * n_f);
    let spread = z * (p * (1.0 - p) / n_f + z2 / (4.0 * n_f * n_f)).sqrt();

    let low = (centre - spread) / divisor;
    let high = (centre + spread) / divisor;

    (low.clamp(0.0, 1.0), high.clamp(0.0, 1.0))
}

/// Whether the evidence supports acting on a threshold.
///
/// The complete rule from research-deliverability.md §6.6, in one place so no
/// caller reimplements half of it:
///
/// * below `min_sample`, never act — the interval is too wide to mean anything;
/// * otherwise act when the **lower** bound exceeds `threshold`.
#[must_use]
pub fn exceeds(k: u64, n: u64, threshold: f64, min_sample: u64, z: f64) -> bool {
    n >= min_sample && lower_bound(k, n, z) > threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Comparison helper: the workspace denies `float_cmp`, and it is right to.
    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn zero_trials_is_zero_not_nan() {
        let (low, high) = interval(0, 0, Z_95);
        assert!(close(low, 0.0));
        assert!(close(high, 0.0));
        assert!(!lower_bound(0, 0, Z_95).is_nan());
    }

    #[test]
    fn zero_successes_gives_a_zero_lower_bound_and_a_useful_upper_bound() {
        let (low, high) = interval(0, 20, Z_95);
        assert!(close(low, 0.0));
        // The rule of three: 0/20 is consistent with a true rate near 15%.
        assert!(high > 0.10 && high < 0.20, "upper bound was {high}");
    }

    #[test]
    fn all_successes_gives_an_upper_bound_of_one() {
        let (low, high) = interval(20, 20, Z_95);
        assert!(close(high, 1.0));
        assert!(low > 0.80 && low < 1.0, "lower bound was {low}");
    }

    /// The scenario research-deliverability.md §6.6 names explicitly:
    /// *"so 2 bounces out of 10 sends does not pause a campaign"*.
    ///
    /// Worth being precise about, because the document implies the Wilson
    /// bound alone achieves it and it does not. With `z = 1.96` the bound at
    /// 2/10 is **5.67%**, still above the 5% mailbox threshold. What actually
    /// prevents the pause is the `min_sample` gate of 25 sends, which is the
    /// other half of the same table in §6.6. Both halves are required, and
    /// [`exceeds`] is the only function that applies both — which is why
    /// nothing outside this module should call [`lower_bound`] and compare by
    /// hand.
    #[test]
    fn two_bounces_in_ten_sends_does_not_trip_a_five_percent_pause() {
        let naive = 2.0 / 10.0;
        let low = lower_bound(2, 10, Z_95);

        assert!(naive > 0.05, "the naive ratio would have paused");
        assert!(low < naive / 3.0, "wilson barely moderates it: {low}");
        assert!(
            low > 0.05,
            "the bound alone does not clear the threshold here: {low}"
        );

        // The complete rule does not pause, which is what §6.6 promises.
        assert!(!exceeds(2, 10, 0.05, 25, Z_95));
    }

    #[test]
    fn a_genuinely_bad_rate_at_a_real_sample_size_does_trip() {
        // 12 hard bounces in 100 sends: a 12% rate. Even pessimistically read
        // this is well over 5%.
        let low = lower_bound(12, 100, Z_95);
        assert!(low > 0.05, "wilson lower bound was {low}");
        assert!(exceeds(12, 100, 0.05, 25, Z_95));
    }

    #[test]
    fn the_minimum_sample_gate_is_enforced_before_the_bound() {
        // 24 bounces in 24 sends is a catastrophic rate, but the rule says the
        // mailbox scope needs 25 sends before it acts.
        assert!(lower_bound(24, 24, Z_95) > 0.05);
        assert!(!exceeds(24, 24, 0.05, 25, Z_95));
        assert!(exceeds(25, 25, 0.05, 25, Z_95));
    }

    #[test]
    fn the_bound_tightens_as_evidence_accumulates() {
        // Same 10% observed rate at increasing sample sizes: the lower bound
        // must rise monotonically toward 0.10.
        let mut previous = 0.0;
        for n in [10u64, 50, 100, 500, 1000, 10_000] {
            let k = n.div_euclid(10);
            let low = lower_bound(k, n, Z_95);
            assert!(
                low > previous,
                "lower bound did not tighten at n={n}: {low} <= {previous}"
            );
            assert!(
                low < 0.10,
                "lower bound overshot the point estimate at n={n}"
            );
            previous = low;
        }
        assert!(previous > 0.09, "converged to {previous}, expected ~0.10");
    }

    #[test]
    fn bounds_are_ordered_and_bracket_the_point_estimate() {
        for (k, n) in [(0u64, 1u64), (1, 2), (3, 7), (17, 200), (999, 1000)] {
            let (low, high) = interval(k, n, Z_95);
            #[allow(
                clippy::cast_precision_loss,
                reason = "test fixtures are three-digit counts"
            )]
            let p = (k as f64) / (n as f64);
            assert!(low <= high, "unordered at {k}/{n}");
            assert!(low <= p + 1e-12, "lower bound above p at {k}/{n}");
            assert!(high >= p - 1e-12, "upper bound below p at {k}/{n}");
            assert!((0.0..=1.0).contains(&low));
            assert!((0.0..=1.0).contains(&high));
        }
    }

    #[test]
    fn a_wider_z_gives_a_lower_lower_bound() {
        let at_95 = lower_bound(50, 500, Z_95);
        let at_99 = lower_bound(50, 500, Z_99);
        assert!(at_99 < at_95, "{at_99} should be below {at_95}");
    }

    #[test]
    fn k_greater_than_n_is_clamped_rather_than_producing_nan() {
        let (low, high) = interval(30, 10, Z_95);
        assert!(!low.is_nan() && !high.is_nan());
        assert!(close(high, 1.0));
    }

    /// Reference values computed from the closed form, so a refactor that
    /// changes the arithmetic is caught rather than merely re-derived.
    #[test]
    fn known_values() {
        let cases: [(u64, u64, f64); 5] = [
            (1, 10, 0.017_875_749_5),
            (5, 100, 0.021_543_361_5),
            (30, 1000, 0.021_093_603_2),
            (3, 200, 0.005_114_145_2),
            (12, 100, 0.069_993_373_7),
        ];
        for (k, n, expected) in cases {
            let got = lower_bound(k, n, Z_95);
            assert!(
                (got - expected).abs() < 1e-6,
                "wilson_lower({k}, {n}) = {got}, expected {expected}"
            );
        }
    }

    #[test]
    fn the_complaint_thresholds_from_the_spec_behave_sensibly() {
        // Gmail's enforcement threshold is 0.30% [VENDOR]. One complaint in
        // 300 sends is a 0.33% point estimate and must NOT trip it.
        assert!(!exceeds(1, 300, 0.0030, 100, Z_95));
        // Thirty complaints in 3000 sends is the same 1% rate at real volume,
        // and must trip it.
        assert!(exceeds(30, 3000, 0.0030, 100, Z_95));
    }
}
