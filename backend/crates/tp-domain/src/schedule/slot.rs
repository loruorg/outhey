//! Turning a window plus a time gap into concrete send instants.
//!
//! research-deliverability.md §5.3. This is the module where the two DST
//! anomalies are resolved, and it is the reason the rest of the scheduler can
//! treat time as a plain `DateTime<Utc>`.
//!
//! # The two anomalies
//!
//! A local wall-clock time is not a function of a date and a zone. Twice a year
//! it is either **not a time at all** or **two different instants**:
//!
//! * **Spring forward.** On 2026-03-29 in `Europe/Berlin` the clocks jump
//!   01:59:59 → 03:00:00. `02:30` does not exist. A campaign whose window
//!   starts at 02:30 has a start instant of `None`, and a scheduler that
//!   unwraps it panics; one that treats `None` as "no window today" silently
//!   drops a day of sending for every lead in that zone. `[PRODUCT]` We shift
//!   **forward** to the first instant that does exist.
//!
//! * **Fall back.** On 2026-10-25 in `Europe/Berlin` the clocks go
//!   02:59:59 → 02:00:00, so `02:30` happens twice, an hour apart.
//!   `[PRODUCT]` We take the **earlier** instant, which keeps the window as
//!   long as possible and never moves a send later than the operator asked.
//!
//! Both rules are applied by [`to_instant`], which is the only place in the
//! codebase permitted to turn a local date and time into an instant.
//!
//! # And the rule that prevents the whole class of bug
//!
//! > *"Never do timezone arithmetic by adding a fixed UTC offset."*
//!
//! Adding 24 hours to cross a day boundary is wrong on 2 days a year in every
//! DST zone. Day arithmetic here is done on `NaiveDate` and re-localised.

use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;

use super::window::{LocalMinute, Schedule, SendWindow};

/// How many days ahead [`next_slot`] will look before giving up. `[PRODUCT]`
/// research-deliverability.md §5.3 `max_lookahead_days`.
pub const MAX_LOOKAHEAD_DAYS: i64 = 30;

/// How a local wall-clock time was mapped onto an instant.
///
/// Surfaced rather than swallowed because "your 02:30 window started at 03:00
/// on the clock-change day" is a thing an operator should be able to see in a
/// send log, and because a test that cannot observe which branch ran is not
/// testing the branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DstAdjustment {
    /// The local time existed exactly once. The overwhelmingly common case.
    None,
    /// The local time did not exist (spring forward); the result was shifted
    /// forward to the first valid instant.
    SkippedForward,
    /// The local time occurred twice (fall back); the earlier instant was
    /// taken.
    AmbiguousTookEarlier,
}

/// An instant plus how DST was resolved to reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instant {
    /// The UTC instant.
    pub at: DateTime<Utc>,
    /// Which DST rule, if any, was applied.
    pub adjustment: DstAdjustment,
}

/// Turn a local date and wall-clock time in `tz` into a UTC instant, resolving
/// both DST anomalies.
///
/// Returns `None` only when the date itself is unrepresentable, which for a
/// `NaiveDate` that already exists means never in practice — but it is returned
/// rather than unwrapped because the workspace denies `unwrap`, and because an
/// arithmetic overflow at the edge of the `DateTime` range should degrade to
/// "no slot" rather than a panic in the scheduler.
///
/// ```
/// use chrono::NaiveDate;
/// use chrono_tz::Europe::Berlin;
/// use tp_domain::schedule::slot::{to_instant, DstAdjustment};
/// use tp_domain::schedule::window::LocalMinute;
///
/// // 02:30 does not exist on the spring-forward date.
/// let date = NaiveDate::from_ymd_opt(2026, 3, 29).expect("date");
/// let half_two = LocalMinute::new(2, 30).expect("time");
/// let got = to_instant(date, half_two, Berlin).expect("resolved");
/// assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
/// ```
#[must_use]
pub fn to_instant(date: NaiveDate, time: LocalMinute, tz: Tz) -> Option<Instant> {
    // `LocalMinute::end_of_day` has no `NaiveTime`; it means "the first instant
    // of the next day", which is exactly how the exclusive end bound of a
    // window should be resolved.
    let Some(naive_time) = time.as_naive_time() else {
        let next = date.succ_opt()?;
        return to_instant(next, LocalMinute::new(0, 0)?, tz);
    };

    let naive = date.and_time(naive_time);

    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Some(Instant {
            at: dt.with_timezone(&Utc),
            adjustment: DstAdjustment::None,
        }),

        // Fall back: two instants an hour (or 30 minutes, in Lord Howe) apart.
        // `[PRODUCT]` take the earlier.
        LocalResult::Ambiguous(earlier, later) => {
            debug_assert!(earlier <= later);
            Some(Instant {
                at: earlier.with_timezone(&Utc),
                adjustment: DstAdjustment::AmbiguousTookEarlier,
            })
        }

        // Spring forward: the local time does not exist. `[PRODUCT]` shift
        // forward to the first instant that does.
        //
        // Stepping a minute at a time and re-localising is the only correct
        // way: the size of the gap is not fixed (most zones jump an hour,
        // Lord Howe jumps 30 minutes, and historical transitions have been
        // stranger still), so adding a hardcoded hour would land inside the
        // gap in some zones and past the intended time in others. The loop is
        // bounded by the largest transition ever recorded in tzdata.
        LocalResult::None => {
            for step in 1..=MAX_DST_GAP_MINUTES {
                let candidate = naive.checked_add_signed(Duration::minutes(step))?;
                match tz.from_local_datetime(&candidate) {
                    LocalResult::Single(dt) => {
                        return Some(Instant {
                            at: dt.with_timezone(&Utc),
                            adjustment: DstAdjustment::SkippedForward,
                        });
                    }
                    LocalResult::Ambiguous(earlier, _) => {
                        return Some(Instant {
                            at: earlier.with_timezone(&Utc),
                            adjustment: DstAdjustment::SkippedForward,
                        });
                    }
                    LocalResult::None => {}
                }
            }
            None
        }
    }
}

/// Upper bound on a DST gap, in minutes.
///
/// The largest forward transition in the IANA database is 24 hours
/// (Pacific/Kiritimati skipped 1994-12-31 entirely when it moved across the
/// date line). 1440 minutes covers it with no assumption that today's zones
/// only ever jump an hour.
const MAX_DST_GAP_MINUTES: i64 = 24 * 60;

/// Why no slot could be found.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SlotError {
    /// Every day in the lookahead was excluded by the weekday flags, holidays,
    /// or the exclusion list.
    #[error("no send window within {days} days of {from}")]
    NoSlotWithinLookahead {
        /// The lookahead used.
        days: i64,
        /// Where the search started.
        from: DateTime<Utc>,
    },
    /// Date arithmetic left the representable range.
    #[error("date arithmetic overflowed while searching for a slot")]
    Overflow,
}

/// Everything the search needs beyond the schedule itself.
#[derive(Debug, Clone, Copy)]
pub struct SlotContext<'a> {
    /// The zone the windows are read in — the lead's, or the campaign's fixed
    /// zone. Resolving which is [`super::timezone`]'s job.
    pub tz: Tz,
    /// Dates the campaign excludes outright.
    pub exclude_dates: &'a [NaiveDate],
    /// Local dates that are holidays in the relevant country set. Only consulted
    /// when the schedule has `skip_holidays`.
    pub holidays: &'a [NaiveDate],
    /// How far ahead to look.
    pub max_lookahead_days: i64,
}

impl SlotContext<'_> {
    /// A context with no exclusions and the default lookahead.
    #[must_use]
    pub const fn plain(tz: Tz) -> Self {
        Self {
            tz,
            exclude_dates: &[],
            holidays: &[],
            max_lookahead_days: MAX_LOOKAHEAD_DAYS,
        }
    }
}

/// The first instant at or after `not_before` that falls inside the schedule.
///
/// research-deliverability.md §5.3, implemented as written: walk forward one
/// local date at a time, skip days the schedule excludes, and inside a day take
/// the first window that has not already ended.
///
/// Returns the instant plus which DST rule applied, so a caller that wants to
/// log "shifted out of a skipped hour" can.
pub fn next_slot(
    schedule: &Schedule,
    ctx: SlotContext<'_>,
    not_before: DateTime<Utc>,
) -> Result<Instant, SlotError> {
    let start_local_date = not_before.with_timezone(&ctx.tz).date_naive();

    for offset in 0..=ctx.max_lookahead_days {
        let date = start_local_date
            .checked_add_signed(Duration::days(offset))
            .ok_or(SlotError::Overflow)?;

        if !schedule.days().contains(date.weekday()) {
            continue;
        }
        if ctx.exclude_dates.contains(&date) {
            continue;
        }
        if schedule.skips_holidays() && ctx.holidays.contains(&date) {
            continue;
        }

        for window in schedule.windows() {
            let Some(start) = to_instant(date, window.start(), ctx.tz) else {
                continue;
            };
            let Some(end) = to_instant(date, window.end(), ctx.tz) else {
                continue;
            };

            // A window can collapse to zero real length: a 02:00–02:59 window
            // on a spring-forward date has both bounds land on 03:00. There is
            // no instant inside it, so returning `start` here would hand the
            // dispatcher a send time that `is_within` immediately rejects, and
            // the job would spin. Skip the day instead.
            if end.at <= start.at {
                continue;
            }

            // A window whose end has already passed is behind us. Compared on
            // instants, not on local times, which is what makes this correct
            // across a transition.
            if end.at <= not_before {
                continue;
            }

            if not_before <= start.at {
                return Ok(start);
            }
            // We are already inside the window: send now.
            return Ok(Instant {
                at: not_before,
                adjustment: DstAdjustment::None,
            });
        }
    }

    Err(SlotError::NoSlotWithinLookahead {
        days: ctx.max_lookahead_days,
        from: not_before,
    })
}

/// Whether an instant falls inside the schedule.
///
/// Used for constraint C4 of §4.1 at dispatch time — a job that was enqueued
/// inside the window can be claimed after it closed.
#[must_use]
pub fn is_within(schedule: &Schedule, ctx: SlotContext<'_>, at: DateTime<Utc>) -> bool {
    let local = at.with_timezone(&ctx.tz);
    let date = local.date_naive();

    if !schedule.days().contains(date.weekday()) {
        return false;
    }
    if ctx.exclude_dates.contains(&date) {
        return false;
    }
    if schedule.skips_holidays() && ctx.holidays.contains(&date) {
        return false;
    }

    schedule.windows().iter().any(|w| {
        let (Some(start), Some(end)) = (
            to_instant(date, w.start(), ctx.tz),
            to_instant(date, w.end(), ctx.tz),
        ) else {
            return false;
        };
        start.at <= at && at < end.at
    })
}

/// The real length of a window on a given date, in minutes.
///
/// **Not** `window.duration_minutes()`. On a spring-forward date a nominal
/// 8-hour window that contains the transition is only 7 hours of wall time, and
/// pacing a day's sends across the nominal length would try to fit an hour of
/// sends into no time at all. On a fall-back date it is 9 hours.
#[must_use]
pub fn actual_window_minutes(window: SendWindow, date: NaiveDate, tz: Tz) -> Option<i64> {
    let start = to_instant(date, window.start(), tz)?;
    let end = to_instant(date, window.end(), tz)?;
    Some((end.at - start.at).num_minutes())
}

/// Minutes remaining in the current or next window on this local date.
///
/// Feeds `remaining_slots_in_window` in the rotation credit formula (§4.2).
/// Returns `0` when the day's windows are all behind us.
#[must_use]
pub fn minutes_until_window_close(
    schedule: &Schedule,
    ctx: SlotContext<'_>,
    now: DateTime<Utc>,
) -> i64 {
    let date = now.with_timezone(&ctx.tz).date_naive();
    if !schedule.days().contains(date.weekday()) {
        return 0;
    }
    schedule
        .windows()
        .iter()
        .filter_map(|w| {
            let end = to_instant(date, w.end(), ctx.tz)?;
            let start = to_instant(date, w.start(), ctx.tz)?;
            if end.at <= now {
                None
            } else if start.at > now {
                // A later window today: its whole length is still available.
                Some((end.at - start.at).num_minutes())
            } else {
                Some((end.at - now).num_minutes())
            }
        })
        .sum()
}

/// A deterministic per-mailbox offset into the start of the window.
///
/// research-deliverability.md §4.4: *"each mailbox's effective window start is
/// offset by `uniform(0, 20) minutes`, deterministically seeded from
/// `hash(mailbox_id, date)` so it is stable within a day and reproducible for
/// debugging."* `[PRODUCT]`
///
/// Without this, every mailbox in the workspace fires its first send in the
/// same second at 09:00, which is both a burst and a fingerprint.
#[must_use]
pub fn window_open_offset_minutes(mailbox_seed: u64, date: NaiveDate, max_minutes: u32) -> u32 {
    if max_minutes == 0 {
        return 0;
    }
    // SplitMix64 finaliser: a cheap, well-distributed avalanche over the two
    // inputs. Not cryptographic and does not need to be — the requirement is
    // "unpredictable to a receiver, identical across restarts".
    let mut z = mailbox_seed
        ^ u64::from(date.num_days_from_ce().cast_unsigned()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // The remainder is below `max_minutes`, which is a `u32`, so this always
    // fits; the fallback exists to keep the conversion total.
    u32::try_from(z % u64::from(max_minutes)).unwrap_or(0)
}

/// The default cap on that offset, in minutes. `[PRODUCT]` §4.4.
pub const WINDOW_OPEN_JITTER_MINUTES: u32 = 20;

/// Convenience: the local wall-clock time of an instant in a zone.
#[must_use]
pub fn local_time_of(at: DateTime<Utc>, tz: Tz) -> LocalMinute {
    LocalMinute::from_naive_time(at.with_timezone(&tz).time())
}

/// Convenience: build a UTC instant from parts, for tests and fixtures.
#[must_use]
pub fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> Option<DateTime<Utc>> {
    let date = NaiveDate::from_ymd_opt(y, m, d)?;
    let time = NaiveTime::from_hms_opt(hh, mm, 0)?;
    Some(Utc.from_utc_datetime(&date.and_time(time)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::window::{DaySet, TimezoneMode};
    use chrono_tz::America::{New_York, Santiago};
    use chrono_tz::Australia::Lord_Howe;
    use chrono_tz::Europe::Berlin;
    use chrono_tz::Pacific::Chatham;
    use chrono_tz::UTC;

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).expect("valid date")
    }

    fn lm(h: u8, m: u8) -> LocalMinute {
        LocalMinute::new(h, m).expect("valid time")
    }

    fn schedule(start: &str, end: &str) -> Schedule {
        Schedule::new(
            TimezoneMode::Fixed,
            DaySet::all(),
            vec![SendWindow::parse(start, end).expect("valid window")],
            false,
        )
        .expect("valid schedule")
    }

    // ── The ordinary case ───────────────────────────────────────────────────

    #[test]
    fn an_ordinary_local_time_maps_to_one_instant() {
        let got = to_instant(date(2026, 6, 15), lm(9, 0), Berlin).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::None);
        // Berlin is UTC+2 in June.
        assert_eq!(got.at, utc(2026, 6, 15, 7, 0).expect("utc"));
    }

    #[test]
    fn utc_has_no_anomalies_at_all() {
        for month in 1..=12u32 {
            let got = to_instant(date(2026, month, 15), lm(2, 30), UTC).expect("resolved");
            assert_eq!(got.adjustment, DstAdjustment::None);
        }
    }

    // ── Spring forward: the skipped hour ────────────────────────────────────

    /// The bug the brief names: *"a window that starts inside a skipped hour is
    /// a real bug"*.
    #[test]
    fn a_window_starting_inside_the_skipped_hour_shifts_forward() {
        // Berlin 2026-03-29: 02:00 local jumps straight to 03:00.
        let got = to_instant(date(2026, 3, 29), lm(2, 30), Berlin).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
        // 03:00 local, which is 01:00 UTC (CEST is UTC+2).
        assert_eq!(got.at, utc(2026, 3, 29, 1, 0).expect("utc"));

        // ...and the whole gap behaves the same way.
        for minute in [0u8, 1, 15, 30, 45, 59] {
            let got = to_instant(date(2026, 3, 29), lm(2, minute), Berlin).expect("resolved");
            assert_eq!(
                got.adjustment,
                DstAdjustment::SkippedForward,
                "02:{minute:02} should have been skipped"
            );
            assert_eq!(got.at, utc(2026, 3, 29, 1, 0).expect("utc"));
        }
    }

    #[test]
    fn a_campaign_whose_window_is_entirely_inside_the_gap_still_sends() {
        // The pathological case: a 02:00–02:59 window on the spring-forward
        // date. Both bounds collapse onto 03:00, so the window is empty *that
        // day* and the search must move to the next day rather than returning
        // an instant inside a window of zero length.
        let s = schedule("02:00", "02:59");
        let ctx = SlotContext::plain(Berlin);
        let from = utc(2026, 3, 28, 23, 0).expect("utc");
        let got = next_slot(&s, ctx, from).expect("a slot exists");

        // 2026-03-30 02:00 CEST = 2026-03-30 00:00 UTC.
        assert_eq!(got.at, utc(2026, 3, 30, 0, 0).expect("utc"));
    }

    #[test]
    fn new_york_spring_forward_skips_0230() {
        // 2026-03-08: 02:00 EST → 03:00 EDT.
        let got = to_instant(date(2026, 3, 8), lm(2, 30), New_York).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
        assert_eq!(got.at, utc(2026, 3, 8, 7, 0).expect("utc"));
    }

    #[test]
    fn a_thirty_minute_gap_zone_is_handled_without_a_hardcoded_hour() {
        // Lord Howe Island shifts by 30 minutes, not 60. A resolver that added
        // a fixed hour would overshoot; one that stepped by an hour would work
        // by luck. Stepping a minute at a time lands exactly on 02:30.
        // 2026-10-04: 02:00 → 02:30.
        let got = to_instant(date(2026, 10, 4), lm(2, 15), Lord_Howe).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
        let local = got.at.with_timezone(&Lord_Howe);
        assert_eq!(local.format("%H:%M").to_string(), "02:30");
    }

    #[test]
    fn chatham_islands_quarter_hour_offset_is_handled() {
        // Chatham is UTC+12:45 / +13:45 and transitions at 02:45 local.
        let got = to_instant(date(2026, 9, 27), lm(3, 0), Chatham).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
    }

    #[test]
    fn a_southern_hemisphere_transition_goes_the_other_way_in_march() {
        // Santiago springs forward in September, not March.
        let got = to_instant(date(2026, 9, 6), lm(0, 30), Santiago).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::SkippedForward);
    }

    // ── Fall back: the doubled hour ─────────────────────────────────────────

    #[test]
    fn an_ambiguous_local_time_takes_the_earlier_instant() {
        // Berlin 2026-10-25: 03:00 CEST → 02:00 CET, so 02:30 happens twice.
        let got = to_instant(date(2026, 10, 25), lm(2, 30), Berlin).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::AmbiguousTookEarlier);
        // The earlier 02:30 is still CEST (UTC+2) → 00:30 UTC.
        assert_eq!(got.at, utc(2026, 10, 25, 0, 30).expect("utc"));

        // The later one would have been 01:30 UTC. Assert we did not take it.
        assert_ne!(got.at, utc(2026, 10, 25, 1, 30).expect("utc"));
    }

    #[test]
    fn new_york_fall_back_takes_the_earlier_instant() {
        // 2026-11-01: 02:00 EDT → 01:00 EST.
        let got = to_instant(date(2026, 11, 1), lm(1, 30), New_York).expect("resolved");
        assert_eq!(got.adjustment, DstAdjustment::AmbiguousTookEarlier);
        // Earlier 01:30 is EDT (UTC-4) → 05:30 UTC.
        assert_eq!(got.at, utc(2026, 11, 1, 5, 30).expect("utc"));
    }

    // ── Window length across a transition ───────────────────────────────────

    #[test]
    fn a_nominal_eight_hour_window_is_seven_hours_on_the_spring_forward_day() {
        let window = SendWindow::parse("00:00", "08:00").expect("valid");
        assert_eq!(window.duration_minutes(), 480);
        let actual = actual_window_minutes(window, date(2026, 3, 29), Berlin).expect("computed");
        assert_eq!(actual, 420, "the transition ate an hour");
    }

    #[test]
    fn a_nominal_eight_hour_window_is_nine_hours_on_the_fall_back_day() {
        let window = SendWindow::parse("00:00", "08:00").expect("valid");
        let actual = actual_window_minutes(window, date(2026, 10, 25), Berlin).expect("computed");
        assert_eq!(actual, 540, "the transition added an hour");
    }

    #[test]
    fn a_window_away_from_the_transition_is_its_nominal_length() {
        let window = SendWindow::parse("09:00", "17:00").expect("valid");
        for d in [date(2026, 3, 29), date(2026, 10, 25), date(2026, 6, 1)] {
            assert_eq!(
                actual_window_minutes(window, d, Berlin),
                Some(480),
                "{d} should be unaffected"
            );
        }
    }

    // ── next_slot ───────────────────────────────────────────────────────────

    #[test]
    fn a_time_before_the_window_waits_for_the_window() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(UTC);
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 6, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 15, 9, 0).expect("utc"));
    }

    #[test]
    fn a_time_inside_the_window_sends_now() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(UTC);
        let now = utc(2026, 6, 15, 11, 22).expect("utc");
        assert_eq!(next_slot(&s, ctx, now).expect("slot").at, now);
    }

    #[test]
    fn a_time_after_the_window_waits_for_tomorrow() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(UTC);
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 18, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 16, 9, 0).expect("utc"));
    }

    #[test]
    fn weekend_days_are_skipped_for_a_weekday_schedule() {
        let s = Schedule::business_hours_default();
        let ctx = SlotContext::plain(UTC);
        // 2026-06-20 is a Saturday.
        let got = next_slot(&s, ctx, utc(2026, 6, 20, 10, 0).expect("utc")).expect("slot");
        // Monday 2026-06-22 at 09:00.
        assert_eq!(got.at, utc(2026, 6, 22, 9, 0).expect("utc"));
    }

    #[test]
    fn a_split_window_takes_the_first_open_one() {
        let s = Schedule::new(
            TimezoneMode::Fixed,
            DaySet::all(),
            vec![
                SendWindow::parse("08:00", "11:00").expect("valid"),
                SendWindow::parse("13:00", "16:00").expect("valid"),
            ],
            false,
        )
        .expect("valid");
        let ctx = SlotContext::plain(UTC);

        // In the lunch gap: the afternoon window.
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 12, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 15, 13, 0).expect("utc"));

        // Before both: the morning window.
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 7, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 15, 8, 0).expect("utc"));

        // After both: tomorrow morning.
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 17, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 16, 8, 0).expect("utc"));
    }

    #[test]
    fn holidays_and_excluded_dates_are_skipped() {
        let s = Schedule::new(
            TimezoneMode::Fixed,
            DaySet::all(),
            vec![SendWindow::parse("09:00", "17:00").expect("valid")],
            true,
        )
        .expect("valid");

        let holidays = [date(2026, 6, 15)];
        let excluded = [date(2026, 6, 16)];
        let ctx = SlotContext {
            tz: UTC,
            exclude_dates: &excluded,
            holidays: &holidays,
            max_lookahead_days: MAX_LOOKAHEAD_DAYS,
        };

        let got = next_slot(&s, ctx, utc(2026, 6, 15, 6, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 17, 9, 0).expect("utc"));
    }

    #[test]
    fn holidays_are_ignored_when_the_schedule_does_not_skip_them() {
        let s = schedule("09:00", "17:00");
        let holidays = [date(2026, 6, 15)];
        let ctx = SlotContext {
            tz: UTC,
            exclude_dates: &[],
            holidays: &holidays,
            max_lookahead_days: MAX_LOOKAHEAD_DAYS,
        };
        let got = next_slot(&s, ctx, utc(2026, 6, 15, 6, 0).expect("utc")).expect("slot");
        assert_eq!(got.at, utc(2026, 6, 15, 9, 0).expect("utc"));
    }

    #[test]
    fn a_schedule_with_every_day_excluded_gives_up_rather_than_looping() {
        let s = schedule("09:00", "17:00");
        let excluded: Vec<NaiveDate> = (0..40)
            .filter_map(|i| date(2026, 6, 1).checked_add_signed(Duration::days(i)))
            .collect();
        let ctx = SlotContext {
            tz: UTC,
            exclude_dates: &excluded,
            holidays: &[],
            max_lookahead_days: MAX_LOOKAHEAD_DAYS,
        };
        let err = next_slot(&s, ctx, utc(2026, 6, 1, 0, 0).expect("utc")).expect_err("no slot");
        assert!(matches!(err, SlotError::NoSlotWithinLookahead { .. }));
    }

    /// The slot search must be correct across a transition, not just the
    /// `to_instant` primitive.
    #[test]
    fn next_slot_crosses_a_spring_forward_boundary_correctly() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(Berlin);
        // Saturday 2026-03-28 18:00 Berlin = 17:00 UTC (CET, UTC+1).
        let from = utc(2026, 3, 28, 17, 0).expect("utc");
        let got = next_slot(&s, ctx, from).expect("slot");
        // Sunday 2026-03-29 09:00 Berlin is CEST (UTC+2) = 07:00 UTC.
        // A naive "+24h from yesterday's 09:00 UTC instant" would say 08:00 UTC
        // and send an hour late in local terms.
        assert_eq!(got.at, utc(2026, 3, 29, 7, 0).expect("utc"));
        assert_eq!(
            got.at.with_timezone(&Berlin).format("%H:%M").to_string(),
            "09:00"
        );
    }

    #[test]
    fn next_slot_crosses_a_fall_back_boundary_correctly() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(Berlin);
        let from = utc(2026, 10, 24, 16, 0).expect("utc");
        let got = next_slot(&s, ctx, from).expect("slot");
        // 2026-10-25 09:00 Berlin is CET (UTC+1) = 08:00 UTC.
        assert_eq!(got.at, utc(2026, 10, 25, 8, 0).expect("utc"));
        assert_eq!(
            got.at.with_timezone(&Berlin).format("%H:%M").to_string(),
            "09:00"
        );
    }

    #[test]
    fn a_slot_is_never_before_not_before() {
        let s = Schedule::business_hours_default();
        let ctx = SlotContext::plain(New_York);
        for hour in 0..24u32 {
            for day in [15u32, 20, 21, 22] {
                let from = utc(2026, 6, day, hour, 0).expect("utc");
                if let Ok(got) = next_slot(&s, ctx, from) {
                    assert!(got.at >= from, "{got:?} is before {from}");
                    assert!(
                        is_within(&s, ctx, got.at),
                        "{got:?} is outside the schedule"
                    );
                }
            }
        }
    }

    // ── is_within ───────────────────────────────────────────────────────────

    #[test]
    fn membership_matches_the_search() {
        let s = Schedule::business_hours_default();
        let ctx = SlotContext::plain(UTC);
        assert!(is_within(&s, ctx, utc(2026, 6, 15, 9, 0).expect("utc")));
        assert!(is_within(&s, ctx, utc(2026, 6, 15, 16, 59).expect("utc")));
        assert!(!is_within(&s, ctx, utc(2026, 6, 15, 17, 0).expect("utc")));
        assert!(!is_within(&s, ctx, utc(2026, 6, 15, 8, 59).expect("utc")));
        // Saturday.
        assert!(!is_within(&s, ctx, utc(2026, 6, 20, 12, 0).expect("utc")));
    }

    // ── remaining time ──────────────────────────────────────────────────────

    #[test]
    fn minutes_until_close_shrinks_through_the_day() {
        let s = schedule("09:00", "17:00");
        let ctx = SlotContext::plain(UTC);
        assert_eq!(
            minutes_until_window_close(&s, ctx, utc(2026, 6, 15, 9, 0).expect("utc")),
            480
        );
        assert_eq!(
            minutes_until_window_close(&s, ctx, utc(2026, 6, 15, 16, 30).expect("utc")),
            30
        );
        assert_eq!(
            minutes_until_window_close(&s, ctx, utc(2026, 6, 15, 18, 0).expect("utc")),
            0
        );
        // Before the window opens, the whole window is still ahead.
        assert_eq!(
            minutes_until_window_close(&s, ctx, utc(2026, 6, 15, 7, 0).expect("utc")),
            480
        );
    }

    #[test]
    fn remaining_minutes_account_for_a_transition_inside_the_window() {
        let s = schedule("00:00", "08:00");
        let ctx = SlotContext::plain(Berlin);
        // 2026-03-28 23:00 UTC = 2026-03-29 00:00 CET, start of the window.
        let at_open = utc(2026, 3, 28, 23, 0).expect("utc");
        assert_eq!(minutes_until_window_close(&s, ctx, at_open), 420);
    }

    // ── window-open jitter ──────────────────────────────────────────────────

    #[test]
    fn window_open_offset_is_stable_within_a_day_and_moves_between_days() {
        let seed = 0x1234_5678_9abc_def0;
        let a = window_open_offset_minutes(seed, date(2026, 6, 15), 20);
        let b = window_open_offset_minutes(seed, date(2026, 6, 15), 20);
        assert_eq!(a, b, "must be stable within a day");
        assert!(a < 20);

        let mut distinct = std::collections::HashSet::new();
        for day in 1..=28u32 {
            distinct.insert(window_open_offset_minutes(seed, date(2026, 6, day), 20));
        }
        assert!(
            distinct.len() > 5,
            "offsets barely vary across days: {distinct:?}"
        );
    }

    #[test]
    fn different_mailboxes_get_different_offsets() {
        let d = date(2026, 6, 15);
        let mut distinct = std::collections::HashSet::new();
        for seed in 0..40u64 {
            distinct.insert(window_open_offset_minutes(seed, d, 20));
        }
        assert!(
            distinct.len() > 10,
            "mailboxes are not being desynchronised: {distinct:?}"
        );
    }

    #[test]
    fn a_zero_jitter_cap_is_not_a_division_by_zero() {
        assert_eq!(window_open_offset_minutes(7, date(2026, 6, 15), 0), 0);
    }

    #[test]
    fn the_documented_jitter_default() {
        assert_eq!(WINDOW_OPEN_JITTER_MINUTES, 20);
    }

    #[test]
    fn local_time_helper() {
        let at = utc(2026, 6, 15, 7, 30).expect("utc");
        assert_eq!(local_time_of(at, Berlin), lm(9, 30));
        assert_eq!(local_time_of(at, UTC), lm(7, 30));
    }
}
