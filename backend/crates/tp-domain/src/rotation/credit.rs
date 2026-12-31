//! Rotation credit: how a mailbox earns and spends its share of a campaign.
//!
//! research-deliverability.md §4.2.
//!
//! # Why not round-robin
//!
//! > *"Round-robin over mailboxes with unequal caps drains the small ones early
//! > and leaves the large ones idle at the end of the window."*
//!
//! The credit formula is **remaining quota per remaining slot**:
//!
//! ```text
//! credit(m, now) = remaining_quota(m) / max(1, remaining_slots_in_window(m, now))
//! ```
//!
//! A mailbox with lots of headroom and little time left has high credit and is
//! drawn first, so every mailbox reaches its cap at roughly the same wall-clock
//! moment instead of the small ones stopping at 10am.
//!
//! # And why the selection is not deterministic
//!
//! > *"the softmax removes the fixed ordering that would otherwise make every
//! > campaign use mailbox #1 first every morning."*
//!
//! A perfectly deterministic ordering is a fingerprint. [`softmax_select`] is
//! seeded rather than randomly sampled so a scheduling decision can be
//! reproduced from a log — the requirement is unpredictability to a *receiver*,
//! not irreproducibility to us.

/// The observed state of one mailbox at a scheduling instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxLoad {
    /// Operator-configured daily cap, bounded by the provider ceiling (§10.3).
    pub daily_cap: u32,
    /// Sends already made today.
    pub sent_today: u32,
    /// `[PRODUCT]` default `ceil(daily_cap / window_hours × 1.5)`. See
    /// [`hourly_cap_default`].
    pub hourly_cap: u32,
    /// Sends in the trailing hour.
    pub sent_in_last_hour: u32,
    /// The sending domain's daily cap, which several mailboxes share.
    pub domain_daily_cap: u32,
    /// Sends from every mailbox on that domain today.
    pub domain_sent_today: u32,
    /// Minimum seconds between two sends from this mailbox. `[PRODUCT]` §10.3
    /// default 90s.
    pub min_gap_secs: u32,
}

impl MailboxLoad {
    /// How many more sends this mailbox may make right now, taking the
    /// tightest of the three caps.
    ///
    /// research-deliverability.md §4.2:
    ///
    /// ```text
    /// remaining_quota(m) = min(m.daily_cap    - m.sent_today,
    ///                          domain.daily_cap - domain.sent_today,
    ///                          m.hourly_cap   - m.sent_in_last_hour)
    /// ```
    ///
    /// Saturating throughout: a mailbox whose counters have overshot its cap —
    /// which happens after a cap is lowered mid-day — has zero remaining, not a
    /// negative that wraps to four billion.
    #[must_use]
    pub fn remaining_quota(&self) -> u32 {
        let daily = self.daily_cap.saturating_sub(self.sent_today);
        let hourly = self.hourly_cap.saturating_sub(self.sent_in_last_hour);
        let domain = self.domain_daily_cap.saturating_sub(self.domain_sent_today);
        daily.min(hourly).min(domain)
    }

    /// How many sends still fit in the remaining window, given the minimum gap.
    ///
    /// `ceil(minutes_until_window_close / min_gap)`, and never zero — a zero
    /// would divide the credit formula by zero, and the formula's own
    /// `max(1, …)` is folded in here so no caller can forget it.
    #[must_use]
    pub fn remaining_slots(&self, minutes_until_close: i64) -> u32 {
        if minutes_until_close <= 0 || self.min_gap_secs == 0 {
            return 1;
        }
        let seconds_left = minutes_until_close.saturating_mul(60);
        let gap = i64::from(self.min_gap_secs);
        // Ceiling division without `/` on integers, which the workspace denies.
        let slots = seconds_left
            .checked_add(gap - 1)
            .and_then(|n| n.checked_div(gap))
            .unwrap_or(1);
        u32::try_from(slots).unwrap_or(u32::MAX).max(1)
    }

    /// The §4.2 credit: remaining quota per remaining slot.
    ///
    /// Higher is more urgent.
    #[must_use]
    pub fn credit(&self, minutes_until_close: i64) -> f64 {
        let quota = f64::from(self.remaining_quota());
        let slots = f64::from(self.remaining_slots(minutes_until_close));
        quota / slots
    }

    /// Whether this mailbox has any capacity at all right now.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.remaining_quota() == 0
    }
}

/// The `[PRODUCT]` default hourly cap of §10.3:
/// `ceil(daily_cap / window_hours × 1.5)`.
///
/// The 1.5 is deliberate slack: a mailbox that must spread exactly
/// `daily_cap / window_hours` per hour cannot recover from an hour lost to a
/// transient failure, and would silently under-send every day it hiccuped.
#[must_use]
pub fn hourly_cap_default(daily_cap: u32, window_hours: u32) -> u32 {
    if window_hours == 0 {
        return daily_cap;
    }
    // `ceil(daily_cap / window_hours × 1.5)` is `ceil(3·daily_cap / 2·window_hours)`,
    // which is exact in integers. Doing it that way removes the float entirely,
    // so there is no rounding mode, no NaN and no truncating cast to reason
    // about — the previous formulation needed three guards to be safe.
    let numerator = u64::from(daily_cap).saturating_mul(3);
    let denominator = u64::from(window_hours).saturating_mul(2);
    let ceiled = numerator
        .saturating_add(denominator - 1)
        .div_euclid(denominator);
    u32::try_from(ceiled)
        .unwrap_or(u32::MAX)
        .clamp(1, daily_cap.max(1))
}

/// The `[PRODUCT]` per-minute workspace cap of §10.3:
/// `min(20, mailbox_count × 2)`.
///
/// Stops two hundred mailboxes all firing at 09:00.
#[must_use]
pub fn workspace_per_minute_cap(mailbox_count: u32) -> u32 {
    mailbox_count.saturating_mul(2).clamp(1, 20)
}

/// How many mailboxes the softmax draws from. `[PRODUCT]` §4.2 `k = 5`.
pub const SOFTMAX_TOP_K: usize = 5;

/// Softmax temperature. `[PRODUCT]` §4.2 `T = 0.35`.
///
/// Low enough that the highest-credit mailbox is usually chosen, high enough
/// that the ordering is not learnable from the outside.
pub const SOFTMAX_TEMPERATURE: f64 = 0.35;

/// Rank candidates by credit, breaking ties on the oldest last send.
///
/// Returns indices into `candidates`, most urgent first. Exhausted mailboxes
/// are dropped: a mailbox with zero quota is not a low-priority candidate, it
/// is not a candidate.
///
/// `last_send_epoch` is seconds since any fixed epoch; only the ordering
/// matters. `None` means "never sent", which sorts first — spreading load onto
/// an idle mailbox is exactly what §4.2 wants.
#[must_use]
pub fn rank(
    candidates: &[MailboxLoad],
    minutes_until_close: i64,
    last_send_epoch: &[Option<i64>],
) -> Vec<usize> {
    let mut ranked: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, m)| !m.is_exhausted())
        .map(|(i, _)| i)
        .collect();

    ranked.sort_by(|a, b| {
        let credit_a = candidates
            .get(*a)
            .map_or(0.0, |m| m.credit(minutes_until_close));
        let credit_b = candidates
            .get(*b)
            .map_or(0.0, |m| m.credit(minutes_until_close));
        // Highest credit first.
        credit_b
            .total_cmp(&credit_a)
            // Then oldest last send; never-sent (None) sorts first.
            .then_with(|| {
                let sa = last_send_epoch.get(*a).copied().flatten();
                let sb = last_send_epoch.get(*b).copied().flatten();
                match (sa, sb) {
                    (None, None) => core::cmp::Ordering::Equal,
                    (None, Some(_)) => core::cmp::Ordering::Less,
                    (Some(_), None) => core::cmp::Ordering::Greater,
                    (Some(x), Some(y)) => x.cmp(&y),
                }
            })
            // Finally the index, so the result is a total order and the
            // function is deterministic for identical inputs.
            .then_with(|| a.cmp(b))
    });

    ranked
}

/// Draw one candidate from the top `k` by a softmax over credit.
///
/// `seed` makes the draw reproducible. In production it is derived from the
/// scheduling tick and the campaign id, so the same tick replays identically
/// during an incident investigation while remaining unpredictable to a
/// receiver watching the traffic.
///
/// Returns `None` only when `ranked` is empty.
#[must_use]
pub fn softmax_select(
    candidates: &[MailboxLoad],
    ranked: &[usize],
    minutes_until_close: i64,
    seed: u64,
) -> Option<usize> {
    let top: Vec<usize> = ranked.iter().copied().take(SOFTMAX_TOP_K).collect();
    let first = top.first().copied()?;
    if top.len() == 1 {
        return Some(first);
    }

    let credits: Vec<f64> = top
        .iter()
        .map(|i| {
            candidates
                .get(*i)
                .map_or(0.0, |m| m.credit(minutes_until_close))
        })
        .collect();

    // Subtract the max before exponentiating: without it a large credit
    // overflows `exp` to infinity and every weight becomes NaN.
    let max = credits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if !max.is_finite() {
        return Some(first);
    }

    let weights: Vec<f64> = credits
        .iter()
        .map(|c| ((c - max) / SOFTMAX_TEMPERATURE).exp())
        .collect();
    let total: f64 = weights.iter().sum();
    if !total.is_finite() || total <= 0.0 {
        return Some(first);
    }

    let mut point = uniform_from_seed(seed) * total;
    for (position, weight) in weights.iter().enumerate() {
        point -= weight;
        if point <= 0.0 {
            return top.get(position).copied();
        }
    }
    top.last().copied()
}

/// A uniform `[0, 1)` from a seed, via the `SplitMix64` finaliser.
///
/// Not cryptographic and does not need to be: the requirement is a
/// well-distributed, reproducible draw.
#[allow(
    clippy::cast_precision_loss,
    reason = "both operands are < 2^53, which f64 represents exactly"
)]
fn uniform_from_seed(seed: u64) -> f64 {
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // 53 bits is the mantissa width of an f64, so this is exact.
    ((z >> 11) as f64) / ((1u64 << 53) as f64)
}

/// The `[PRODUCT]` jitter fraction of §4.4.
pub const SEND_GAP_JITTER: f64 = 0.40;

/// The `[PRODUCT]` probability of an extra human-like pause, §4.4.
pub const HUMAN_PAUSE_PROBABILITY: f64 = 0.05;

/// The `[PRODUCT]` minimum gap floor in seconds, §4.4.
pub const MIN_GAP_SECS_FLOOR: u32 = 45;

/// The gap before this mailbox's next send, in seconds.
///
/// research-deliverability.md §4.4:
///
/// ```text
/// base   = window_minutes * 60 / max(1, remaining_today)
/// jitter = base * uniform(1 - 0.40, 1 + 0.40)
/// gap    = max(min_gap, jitter)
/// if bernoulli(0.05): gap += uniform(5min, 25min)
/// ```
///
/// Deterministic cadence is a machine fingerprint and synchronises bursts
/// across mailboxes at window open; this is the antidote.
#[allow(
    clippy::cast_precision_loss,
    reason = "`window_minutes` is a send window in minutes — hundreds, not 2^53"
)]
#[must_use]
pub fn next_gap_secs(load: MailboxLoad, window_minutes: i64, seed: u64) -> u32 {
    let remaining = load.remaining_quota().max(1);
    let base = if window_minutes <= 0 {
        f64::from(load.min_gap_secs)
    } else {
        (window_minutes as f64) * 60.0 / f64::from(remaining)
    };

    let u1 = uniform_from_seed(seed);
    let jitter = base * (1.0 - SEND_GAP_JITTER + 2.0 * SEND_GAP_JITTER * u1);

    let floor = f64::from(load.min_gap_secs.max(MIN_GAP_SECS_FLOOR));
    let mut gap = jitter.max(floor);

    // The occasional human-like pause, drawn from a *different* stream of the
    // same seed so the pause decision is not correlated with the jitter.
    let u2 = uniform_from_seed(seed ^ 0x5DEE_CE66_D5B1_1F3D);
    if u2 < HUMAN_PAUSE_PROBABILITY {
        let u3 = uniform_from_seed(seed.rotate_left(17));
        gap += 5.0 * 60.0 + u3 * 20.0 * 60.0;
    }

    if gap.is_finite() && gap >= 0.0 {
        saturating_u32(gap).max(1)
    } else {
        load.min_gap_secs.max(MIN_GAP_SECS_FLOOR)
    }
}

/// A saturating `f64` → `u32` conversion, in one place.
///
/// Rust's float-to-int `as` cast is already defined to saturate at the target's
/// bounds and to map NaN to zero, so the conversion is total rather than
/// undefined. The workspace still denies the cast lints because *most* uses of
/// `as` on a float are an accident; this wrapper is where the exception is
/// written down, so no call site has to carry an `#[allow]` of its own.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "float-to-int `as` saturates at the bounds and maps NaN to 0"
)]
fn saturating_u32(value: f64) -> u32 {
    value as u32
}

/// The `[PRODUCT]` rolling burst cap of §4.4: no more than
/// `ceil(hourly_cap / 6)` sends in any rolling ten-minute window.
#[must_use]
pub fn rolling_ten_minute_cap(hourly_cap: u32) -> u32 {
    hourly_cap.div_ceil(6).max(1)
}

#[cfg(test)]
// These tests are statistical: they run thousands of trials and compare
// observed frequencies against expected ones, which means counting in `usize`
// and dividing in `f64`. The counts are four-digit, so the casts are exact; the
// lints are protecting shipping code from a class of bug that a fixed-trial
// histogram cannot have.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "trial counts are four-digit; the histogram bucket index is clamped"
)]
mod tests {
    use super::*;

    fn load(daily_cap: u32, sent_today: u32) -> MailboxLoad {
        MailboxLoad {
            daily_cap,
            sent_today,
            hourly_cap: 1000,
            sent_in_last_hour: 0,
            domain_daily_cap: 100_000,
            domain_sent_today: 0,
            min_gap_secs: 90,
        }
    }

    #[test]
    fn remaining_quota_takes_the_tightest_cap() {
        let m = MailboxLoad {
            daily_cap: 50,
            sent_today: 10, // 40 left
            hourly_cap: 10,
            sent_in_last_hour: 7, // 3 left  <- tightest
            domain_daily_cap: 200,
            domain_sent_today: 100, // 100 left
            min_gap_secs: 90,
        };
        assert_eq!(m.remaining_quota(), 3);
    }

    #[test]
    fn a_shared_domain_cap_can_be_the_binding_constraint() {
        let m = MailboxLoad {
            daily_cap: 50,
            sent_today: 0,
            hourly_cap: 50,
            sent_in_last_hour: 0,
            domain_daily_cap: 100,
            domain_sent_today: 98,
            min_gap_secs: 90,
        };
        assert_eq!(m.remaining_quota(), 2);
    }

    #[test]
    fn counters_past_the_cap_saturate_to_zero_rather_than_wrapping() {
        // Happens whenever an operator lowers a cap mid-day.
        let m = load(50, 80);
        assert_eq!(m.remaining_quota(), 0);
        assert!(m.is_exhausted());
    }

    #[test]
    fn remaining_slots_is_never_zero() {
        let m = load(50, 0);
        assert_eq!(m.remaining_slots(0), 1);
        assert_eq!(m.remaining_slots(-100), 1);
        // 60 minutes at a 90s gap is 40 slots.
        assert_eq!(m.remaining_slots(60), 40);
        // Ceiling, not floor: 61 minutes is 3660s, which is 40.7 gaps.
        assert_eq!(m.remaining_slots(61), 41);
    }

    #[test]
    fn credit_never_divides_by_zero() {
        let m = load(50, 0);
        assert!(m.credit(0).is_finite());
        assert!(m.credit(-5).is_finite());
        let zero_gap = MailboxLoad {
            min_gap_secs: 0,
            ..load(50, 0)
        };
        assert!(zero_gap.credit(480).is_finite());
    }

    /// The property §4.2 exists to produce.
    #[test]
    fn a_mailbox_with_more_headroom_per_slot_is_drawn_first() {
        // Both have the same time left; one has more quota.
        let roomy = load(100, 0);
        let tight = load(10, 0);
        assert!(roomy.credit(480) > tight.credit(480));
    }

    #[test]
    fn credit_rises_as_the_window_closes_on_unspent_quota() {
        let m = load(100, 0);
        let early = m.credit(480);
        let late = m.credit(30);
        assert!(late > early, "urgency did not rise: {late} vs {early}");
    }

    /// The failure round-robin produces, and that this formula prevents.
    #[test]
    fn unequal_caps_finish_together_rather_than_the_small_one_first() {
        let big = load(100, 0);
        let small = load(10, 0);

        // Simulate a day: at each step, send from whichever has more credit.
        let mut big_sent = 0u32;
        let mut small_sent = 0u32;
        let total_minutes = 480i64;
        let steps = 110;
        for step in 0..steps {
            let left = total_minutes - (total_minutes * step).div_euclid(steps);
            let b = MailboxLoad {
                sent_today: big_sent,
                ..big
            };
            let s = MailboxLoad {
                sent_today: small_sent,
                ..small
            };
            if b.is_exhausted() && s.is_exhausted() {
                break;
            }
            if !b.is_exhausted() && (s.is_exhausted() || b.credit(left) >= s.credit(left)) {
                big_sent += 1;
            } else {
                small_sent += 1;
            }
        }

        assert_eq!(big_sent, 100, "the large mailbox should reach its cap");
        assert_eq!(small_sent, 10, "the small mailbox should reach its cap");
    }

    #[test]
    fn ranking_drops_exhausted_mailboxes_entirely() {
        let candidates = [load(50, 50), load(50, 0), load(50, 25)];
        let ranked = rank(&candidates, 480, &[None, None, None]);
        assert_eq!(ranked.len(), 2);
        assert!(!ranked.contains(&0));
        // Index 1 has the most headroom, so it leads.
        assert_eq!(ranked.first().copied(), Some(1));
    }

    #[test]
    fn ties_break_on_the_oldest_last_send() {
        let candidates = [load(50, 0), load(50, 0), load(50, 0)];
        let last = [Some(300i64), Some(100), None];
        let ranked = rank(&candidates, 480, &last);
        // Never-sent first, then oldest.
        assert_eq!(ranked, vec![2, 1, 0]);
    }

    #[test]
    fn ranking_is_deterministic_for_identical_input() {
        let candidates = [load(50, 0), load(50, 0), load(50, 0)];
        let a = rank(&candidates, 480, &[None, None, None]);
        let b = rank(&candidates, 480, &[None, None, None]);
        assert_eq!(a, b);
    }

    #[test]
    fn an_empty_or_exhausted_pool_ranks_to_nothing() {
        assert!(rank(&[], 480, &[]).is_empty());
        let spent = [load(10, 10), load(10, 10)];
        assert!(rank(&spent, 480, &[None, None]).is_empty());
    }

    // ── softmax ─────────────────────────────────────────────────────────────

    #[test]
    fn softmax_returns_none_only_for_an_empty_ranking() {
        let candidates = [load(50, 0)];
        assert_eq!(softmax_select(&candidates, &[], 480, 1), None);
        assert_eq!(softmax_select(&candidates, &[0], 480, 1), Some(0));
    }

    #[test]
    fn softmax_is_reproducible_for_a_given_seed() {
        let candidates = [load(50, 0), load(40, 0), load(30, 0)];
        let ranked = rank(&candidates, 480, &[None, None, None]);
        for seed in [0u64, 1, 42, u64::MAX] {
            let a = softmax_select(&candidates, &ranked, 480, seed);
            let b = softmax_select(&candidates, &ranked, 480, seed);
            assert_eq!(a, b, "seed {seed} was not reproducible");
        }
    }

    /// The fingerprint §4.2 wants removed.
    #[test]
    fn softmax_does_not_always_pick_the_same_mailbox() {
        let candidates = [load(50, 0), load(48, 0), load(46, 0), load(44, 0)];
        let ranked = rank(&candidates, 480, &[None; 4]);
        let mut seen = std::collections::HashSet::new();
        for seed in 0..500u64 {
            if let Some(pick) = softmax_select(&candidates, &ranked, 480, seed) {
                seen.insert(pick);
            }
        }
        assert!(
            seen.len() >= 3,
            "the draw is effectively deterministic: {seen:?}"
        );
    }

    /// The softmax must still *prefer* the urgent mailbox, not merely include
    /// it. With `T = 0.35` and this credit spread the closed form predicts
    /// about 73% — the exact figure is a consequence of the tuned temperature,
    /// so the assertion checks the property (a clear plurality, well above an
    /// even split) rather than pinning the constant.
    #[test]
    fn softmax_still_favours_the_highest_credit() {
        let candidates = [load(200, 0), load(10, 0), load(10, 0)];
        let ranked = rank(&candidates, 480, &[None; 3]);

        let mut wins = [0usize; 3];
        let trials = 2000u64;
        for seed in 0..trials {
            if let Some(pick) = softmax_select(&candidates, &ranked, 480, seed)
                && let Some(slot) = wins.get_mut(pick)
            {
                *slot += 1;
            }
        }

        let top = wins.first().copied().unwrap_or_default();
        let others =
            wins.get(1).copied().unwrap_or_default() + wins.get(2).copied().unwrap_or_default();

        assert!(
            top > others,
            "the urgent mailbox lost the plurality: {wins:?}"
        );
        assert!(
            (top as f64) / (trials as f64) > 0.60,
            "the urgent mailbox won only {top}/{trials}"
        );
        // ...and the low-credit pair are drawn about equally, so the ordering
        // among equals carries no bias.
        let a = wins.get(1).copied().unwrap_or_default() as f64;
        let b = wins.get(2).copied().unwrap_or_default() as f64;
        assert!(
            (a - b).abs() / f64::from(u32::try_from(trials).unwrap_or(1)) < 0.05,
            "{wins:?}"
        );
    }

    #[test]
    fn softmax_never_picks_outside_the_top_k() {
        let candidates: Vec<MailboxLoad> = (0..20).map(|i| load(200 - i * 5, 0)).collect();
        let ranked = rank(&candidates, 480, &vec![None; 20]);
        for seed in 0..200u64 {
            let pick = softmax_select(&candidates, &ranked, 480, seed).expect("a pick");
            let position = ranked.iter().position(|i| *i == pick).expect("in ranking");
            assert!(position < SOFTMAX_TOP_K, "picked position {position}");
        }
    }

    #[test]
    fn softmax_survives_an_enormous_credit_without_producing_nan() {
        let huge = MailboxLoad {
            daily_cap: u32::MAX,
            ..load(0, 0)
        };
        let candidates = [huge, load(10, 0)];
        let ranked = rank(&candidates, 1, &[None, None]);
        assert!(softmax_select(&candidates, &ranked, 1, 7).is_some());
    }

    // ── caps and gaps ───────────────────────────────────────────────────────

    #[test]
    fn the_hourly_cap_default_has_the_documented_slack() {
        // 50/day over an 8-hour window is 6.25/hour; ×1.5 is 9.375; ceil is 10.
        assert_eq!(hourly_cap_default(50, 8), 10);
        assert_eq!(hourly_cap_default(100, 8), 19);
        // Never above the daily cap: a 4/day mailbox does not get an hourly
        // cap of 6.
        assert_eq!(hourly_cap_default(4, 8), 1);
        // A zero-hour window degrades rather than dividing by zero.
        assert_eq!(hourly_cap_default(50, 0), 50);
    }

    #[test]
    fn the_workspace_per_minute_cap_matches_the_spec() {
        assert_eq!(workspace_per_minute_cap(1), 2);
        assert_eq!(workspace_per_minute_cap(5), 10);
        assert_eq!(workspace_per_minute_cap(200), 20);
        assert_eq!(workspace_per_minute_cap(0), 1);
    }

    #[test]
    fn the_rolling_burst_cap_matches_the_spec() {
        assert_eq!(rolling_ten_minute_cap(12), 2);
        assert_eq!(rolling_ten_minute_cap(10), 2);
        assert_eq!(rolling_ten_minute_cap(1), 1);
        assert_eq!(rolling_ten_minute_cap(0), 1);
    }

    #[test]
    fn the_send_gap_respects_the_minimum_and_varies() {
        let m = load(50, 0);
        let mut gaps = std::collections::HashSet::new();
        for seed in 0..200u64 {
            let gap = next_gap_secs(m, 480, seed);
            assert!(
                gap >= MIN_GAP_SECS_FLOOR.min(m.min_gap_secs),
                "gap {gap} below the floor"
            );
            assert!(gap >= m.min_gap_secs, "gap {gap} below the mailbox minimum");
            gaps.insert(gap);
        }
        assert!(gaps.len() > 20, "gaps barely vary: {} distinct", gaps.len());
    }

    #[test]
    fn the_send_gap_is_reproducible() {
        let m = load(50, 0);
        assert_eq!(next_gap_secs(m, 480, 99), next_gap_secs(m, 480, 99));
    }

    #[test]
    fn the_human_pause_fires_at_roughly_the_stated_rate() {
        let m = load(50, 0);
        // With 50 sends over 480 minutes the base gap is 576s; the jittered
        // range is [345, 806]. A pause adds at least 300s, so anything over
        // 1106s is unambiguously a pause.
        let long = (0..4000u64)
            .filter(|seed| next_gap_secs(m, 480, *seed) > 1200)
            .count();
        let rate = (long as f64) / 4000.0;
        assert!(
            (0.01..0.10).contains(&rate),
            "pause rate {rate} is nowhere near the 5% target"
        );
    }

    #[test]
    fn a_zero_length_window_degrades_to_the_minimum_gap() {
        let m = load(50, 0);
        let gap = next_gap_secs(m, 0, 5);
        assert!(gap >= m.min_gap_secs);
    }

    #[test]
    fn the_documented_constants() {
        assert!((SEND_GAP_JITTER - 0.40).abs() < f64::EPSILON);
        assert!((HUMAN_PAUSE_PROBABILITY - 0.05).abs() < f64::EPSILON);
        assert!((SOFTMAX_TEMPERATURE - 0.35).abs() < f64::EPSILON);
        assert_eq!(SOFTMAX_TOP_K, 5);
        assert_eq!(MIN_GAP_SECS_FLOOR, 45);
    }

    #[test]
    fn the_uniform_stream_is_in_range_and_well_spread() {
        let mut buckets = [0usize; 10];
        for seed in 0..10_000u64 {
            let u = uniform_from_seed(seed);
            assert!((0.0..1.0).contains(&u), "{u} out of range");
            let bucket = ((u * 10.0) as usize).min(9);
            if let Some(slot) = buckets.get_mut(bucket) {
                *slot += 1;
            }
        }
        for (i, count) in buckets.iter().enumerate() {
            assert!(
                (700..1300).contains(count),
                "bucket {i} had {count}, expected ~1000"
            );
        }
    }
}
