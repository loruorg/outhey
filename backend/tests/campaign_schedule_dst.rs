//! Send-window arithmetic across daylight-saving anomalies.
//!
//! # Why this file exists
//!
//! A local wall-clock time is not a function of an instant. Twice a year it is
//! either missing or doubled, and a scheduler that assumes otherwise either
//! panics, silently falls back to UTC, or loses an hour of a sending day.
//! Falling back to UTC is the worst of the three: a campaign configured for
//! 09:00 New York starts mailing strangers at 04:00 their time, and nothing in
//! the product reports an error.
//!
//! Every test here runs against real IANA rules through `chrono-tz`, with no
//! database and no clock: the arithmetic is pure, which is exactly what makes
//! "these are the minutes this campaign may send at" assertable.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
// `print_stderr` is allowed so a database-gated skip announces itself, because
// a skip nobody can see is indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use std::collections::BTreeSet;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};
use tp_app::services::campaign::window::{self, DstPolicy};
use tp_app::services::campaign::{Schedule, SendWindow, Tz, forecast, parse_tz};

/// Resolve a zone through the product's own parser.
///
/// Deliberately not `chrono_tz` directly: `parse_tz` is what every code path in
/// the product uses, and a test that bypassed it could pass against a zone
/// table the running binary refuses.
fn tz(name: &str) -> Tz {
    parse_tz(name).expect("a zone this build knows")
}

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).expect("a real date")
}

fn time(hour: u32, minute: u32) -> NaiveTime {
    NaiveTime::from_hms_opt(hour, minute, 0).expect("a real time")
}

fn instant(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .expect("a valid instant")
        .with_timezone(&Utc)
}

fn business_hours(zone: &str) -> Schedule {
    Schedule::new(
        vec![SendWindow::weekdays(tz(zone), time(9, 0), time(17, 0))],
        BTreeSet::new(),
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Spring forward: the gap
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_window_start_inside_the_skipped_hour_resolves_to_the_transition() {
    // 2026-03-08, America/New_York: 01:59:59 EST is followed by 03:00:00 EDT.
    // 02:00 local does not occur. `chrono` reports `LocalResult::None`, and a
    // scheduler that unwraps it panics — or, worse, treats the naive time as
    // UTC and sends at 21:00 the previous evening, local.
    let start = window::resolve_start(tz("America/New_York"), date(2026, 3, 8), time(2, 0))
        .expect("a skipped local time must still resolve to an instant");
    assert_eq!(start.to_rfc3339(), "2026-03-08T07:00:00+00:00");
}

#[test]
fn every_minute_of_the_skipped_hour_resolves_to_the_same_instant() {
    // The whole hour is missing, so every nominal start inside it opens at the
    // moment the clock jumps. None of them may vanish.
    let zone = tz("America/New_York");
    for minute in [0, 1, 17, 30, 59] {
        let start = window::resolve_start(zone, date(2026, 3, 8), time(2, minute))
            .unwrap_or_else(|| panic!("02:{minute:02} must resolve"));
        assert_eq!(
            start.to_rfc3339(),
            "2026-03-08T07:00:00+00:00",
            "02:{minute:02} landed somewhere else"
        );
    }
}

#[test]
fn a_window_that_falls_entirely_inside_the_gap_is_reported_as_no_window() {
    // 02:00–02:30 on the transition day: both ends resolve to 03:00, so the
    // interval collapses. Reporting `None` is what stops the caller receiving
    // an inverted or zero-length range it would have to re-check.
    let window = SendWindow {
        days: (1..=7).collect(),
        from_time: time(2, 0),
        to_time: time(2, 30),
        tz: tz("America/New_York"),
        dst_policy: DstPolicy::ShiftForwardOnce,
    };
    assert_eq!(window.interval_on(date(2026, 3, 8)), None);
    // The very next day is ordinary again.
    assert!(window.interval_on(date(2026, 3, 9)).is_some());
}

#[test]
fn a_window_straddling_the_gap_keeps_its_close_and_loses_only_the_skipped_hour() {
    let window = SendWindow {
        days: (1..=7).collect(),
        from_time: time(1, 30),
        to_time: time(9, 0),
        tz: tz("America/New_York"),
        dst_policy: DstPolicy::ShiftForwardOnce,
    };
    let (open, close) = window
        .interval_on(date(2026, 3, 8))
        .expect("the window survives the transition");
    assert_eq!(open.to_rfc3339(), "2026-03-08T06:30:00+00:00");
    assert_eq!(close.to_rfc3339(), "2026-03-08T13:00:00+00:00");
    assert_eq!(
        (close - open).num_minutes(),
        390,
        "the nominal 7h30m is 6h30m of real time, because an hour never happened"
    );
}

#[test]
fn the_gap_is_handled_in_the_southern_hemisphere_too() {
    // Australia/Sydney springs forward on 2026-10-04 at 02:00 local.
    let start = window::resolve_start(tz("Australia/Sydney"), date(2026, 10, 4), time(2, 15))
        .expect("resolves");
    assert_eq!(start.to_rfc3339(), "2026-10-03T16:00:00+00:00");
}

#[test]
fn a_zone_that_shifts_at_midnight_still_has_a_day_start() {
    // America/Santiago shifts at 00:00 local, so midnight itself is skipped on
    // the transition date. A daily ceiling that reset at "the start of the
    // local day" would have no instant to reset at.
    let start = window::resolve_start(tz("America/Santiago"), date(2026, 9, 6), time(0, 0));
    assert!(
        start.is_some(),
        "a local day whose midnight does not exist must still start somewhere"
    );
}

#[test]
fn a_half_hour_transition_is_handled() {
    // Lord Howe Island shifts by thirty minutes, not sixty. A resolver that
    // assumed one-hour steps would skip past the transition or miss it.
    let zone = tz("Australia/Lord_Howe");
    let start = window::resolve_start(zone, date(2026, 10, 4), time(2, 15)).expect("resolves");
    let local = start.with_timezone(&zone);
    assert_eq!(local.date_naive(), date(2026, 10, 4));
    assert!(
        local.time() >= time(2, 15),
        "the resolved local time must be at or after the nominal one"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Fall back: the fold
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_window_opens_at_the_first_occurrence_of_a_repeated_hour() {
    // 2026-11-01, America/New_York: 01:00–02:00 local happens twice.
    let start = window::resolve_start(tz("America/New_York"), date(2026, 11, 1), time(1, 30))
        .expect("resolves");
    assert_eq!(
        start.to_rfc3339(),
        "2026-11-01T05:30:00+00:00",
        "the first occurrence, still on EDT"
    );
}

#[test]
fn a_window_closes_at_the_second_occurrence_of_a_repeated_hour() {
    let end = window::resolve_end(tz("America/New_York"), date(2026, 11, 1), time(1, 30))
        .expect("resolves");
    assert_eq!(
        end.to_rfc3339(),
        "2026-11-01T06:30:00+00:00",
        "the second occurrence, on EST"
    );
}

#[test]
fn the_fold_never_inverts_an_interval() {
    // Picking one side arbitrarily at both ends can put the close before the
    // open. Opening early and closing late cannot.
    let window = SendWindow {
        days: (1..=7).collect(),
        from_time: time(1, 0),
        to_time: time(1, 45),
        tz: tz("America/New_York"),
        dst_policy: DstPolicy::ShiftForwardOnce,
    };
    let (open, close) = window
        .interval_on(date(2026, 11, 1))
        .expect("the folded window is real");
    assert!(close > open);
}

#[test]
fn a_sending_day_gains_an_hour_on_the_fold_rather_than_losing_one() {
    let window = SendWindow {
        days: (1..=7).collect(),
        from_time: time(0, 30),
        to_time: time(9, 0),
        tz: tz("America/New_York"),
        dst_policy: DstPolicy::ShiftForwardOnce,
    };
    let (open, close) = window
        .interval_on(date(2026, 11, 1))
        .expect("the fold day is a sending day");
    assert_eq!(
        (close - open).num_hours(),
        9,
        "the nominal 8h30m spans 9h of real time; losing an hour of sending is \
         the worse answer than gaining one"
    );
}

#[test]
fn both_halves_of_a_folded_hour_count_as_inside_the_window() {
    // 01:30 happens twice, and the operator meant both.
    let window = SendWindow {
        days: (1..=7).collect(),
        from_time: time(1, 0),
        to_time: time(2, 0),
        tz: tz("America/New_York"),
        dst_policy: DstPolicy::ShiftForwardOnce,
    };
    assert!(window.contains(instant("2026-11-01T05:30:00Z")), "EDT half");
    assert!(window.contains(instant("2026-11-01T06:30:00Z")), "EST half");
    assert!(!window.contains(instant("2026-11-01T07:30:00Z")), "after");
}

// ─────────────────────────────────────────────────────────────────────────────
// Windows, weekdays, holidays
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_schedule_with_no_windows_is_silence_and_not_permission() {
    // An unconfigured schedule must never mean "send always". The safe reading
    // of "nobody said when" is "not yet".
    let schedule = Schedule::default();
    assert!(schedule.is_empty());
    assert!(!schedule.is_open_at(instant("2026-01-05T12:00:00Z")));
    assert_eq!(schedule.next_open(instant("2026-01-05T12:00:00Z")), None);
}

#[test]
fn the_next_open_minute_after_close_is_the_next_working_morning() {
    let schedule = business_hours("Europe/Lisbon");
    let friday_evening = instant("2026-01-09T18:00:00Z");
    assert_eq!(
        schedule
            .next_open(friday_evening)
            .expect("Monday exists")
            .to_rfc3339(),
        "2026-01-12T09:00:00+00:00"
    );
}

#[test]
fn a_holiday_pushes_the_next_open_minute_to_the_following_working_day() {
    let mut holidays = BTreeSet::new();
    holidays.insert(date(2026, 1, 12));
    holidays.insert(date(2026, 1, 13));
    let schedule = Schedule::new(
        vec![SendWindow::weekdays(
            tz("Europe/Lisbon"),
            time(9, 0),
            time(17, 0),
        )],
        holidays,
    );
    assert_eq!(
        schedule
            .next_open(instant("2026-01-09T18:00:00Z"))
            .expect("Wednesday exists")
            .to_rfc3339(),
        "2026-01-14T09:00:00+00:00"
    );
}

#[test]
fn an_instant_inside_a_window_is_its_own_next_open_minute() {
    let schedule = business_hours("Europe/Lisbon");
    let inside = instant("2026-01-05T10:00:00Z");
    assert_eq!(schedule.next_open(inside), Some(inside));
}

#[test]
fn the_next_open_minute_is_found_across_a_dst_transition() {
    // Friday 2026-03-06 evening in New York; the next window is Monday, which
    // is after the spring-forward on Sunday. The correct answer is 09:00 EDT,
    // which is 13:00 UTC — an hour earlier in UTC terms than the week before.
    let schedule = business_hours("America/New_York");
    let before = schedule
        .next_open(instant("2026-02-27T23:00:00Z"))
        .expect("the following Monday");
    let after = schedule
        .next_open(instant("2026-03-06T23:00:00Z"))
        .expect("the following Monday");
    assert_eq!(before.to_rfc3339(), "2026-03-02T14:00:00+00:00", "EST");
    assert_eq!(
        after.to_rfc3339(),
        "2026-03-09T13:00:00+00:00",
        "EDT — the campaign still opens at 09:00 for the recipient"
    );
}

#[test]
fn two_windows_in_different_zones_are_unioned_not_intersected() {
    let schedule = Schedule::new(
        vec![
            SendWindow::weekdays(tz("Europe/Berlin"), time(9, 0), time(11, 0)),
            SendWindow::weekdays(tz("America/New_York"), time(9, 0), time(11, 0)),
        ],
        BTreeSet::new(),
    );
    assert!(
        schedule.is_open_at(instant("2026-01-05T08:30:00Z")),
        "Berlin"
    );
    assert!(
        schedule.is_open_at(instant("2026-01-05T14:30:00Z")),
        "New York"
    );
    assert!(
        !schedule.is_open_at(instant("2026-01-05T12:30:00Z")),
        "between the two"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Sending days
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn a_three_day_step_delay_means_three_days_this_campaign_can_send() {
    // The whole reason `sending_days` is the default basis. An operator who
    // writes "follow up in 3 days" on a weekdays-only campaign starting on a
    // Thursday does not mean Sunday.
    let schedule = business_hours("Europe/Lisbon");
    let thursday = instant("2026-01-08T10:00:00Z");
    let then = schedule
        .advance_sending_days(thursday, 3)
        .expect("a third sending day exists");
    assert_eq!(then.date_naive(), date(2026, 1, 13), "Tuesday, not Sunday");
}

#[test]
fn holidays_extend_a_sending_day_delay_as_weekends_do() {
    let mut holidays = BTreeSet::new();
    holidays.insert(date(2026, 1, 13));
    let schedule = Schedule::new(
        vec![SendWindow::weekdays(
            tz("Europe/Lisbon"),
            time(9, 0),
            time(17, 0),
        )],
        holidays,
    );
    let then = schedule
        .advance_sending_days(instant("2026-01-08T10:00:00Z"), 3)
        .expect("resolves");
    assert_eq!(then.date_naive(), date(2026, 1, 14));
}

#[test]
fn a_zero_day_delay_is_the_next_open_minute() {
    let schedule = business_hours("Europe/Lisbon");
    let saturday = instant("2026-01-10T10:00:00Z");
    assert_eq!(
        schedule
            .advance_sending_days(saturday, 0)
            .expect("Monday")
            .to_rfc3339(),
        "2026-01-12T09:00:00+00:00"
    );
}

#[test]
fn sending_days_between_counts_working_days_only() {
    let schedule = business_hours("Europe/Lisbon");
    assert_eq!(
        schedule.sending_days_between(date(2026, 1, 5), date(2026, 1, 18)),
        10,
        "two working weeks"
    );
    assert_eq!(
        schedule.sending_days_between(date(2026, 1, 10), date(2026, 1, 11)),
        0,
        "a weekend on its own"
    );
}

#[test]
fn a_seven_day_schedule_counts_every_day_as_a_sending_day() {
    let schedule = Schedule::new(
        vec![SendWindow {
            days: (1..=7).collect(),
            from_time: time(9, 0),
            to_time: time(17, 0),
            tz: tz("Europe/Lisbon"),
            dst_policy: DstPolicy::ShiftForwardOnce,
        }],
        BTreeSet::new(),
    );
    assert_eq!(
        schedule.sending_days_between(date(2026, 1, 5), date(2026, 1, 18)),
        14
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Completion forecast
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_completion_date_walks_the_real_calendar_and_not_a_multiplication() {
    // 500 leads at 100 a day is five *sending* days. Monday plus five calendar
    // days would be Saturday, which is not a date this campaign ever sends on.
    let schedule = business_hours("Europe/Lisbon");
    let plan = forecast(500, 100, &schedule, instant("2026-01-05T09:00:00Z"));
    assert_eq!(plan.sending_days_required, 5);
    assert_eq!(plan.completion_date, Some(date(2026, 1, 9)), "Friday");
}

#[test]
fn a_forecast_spanning_a_weekend_lands_on_a_working_day() {
    let schedule = business_hours("Europe/Lisbon");
    let plan = forecast(700, 100, &schedule, instant("2026-01-05T09:00:00Z"));
    assert_eq!(plan.sending_days_required, 7);
    assert_eq!(plan.completion_date, Some(date(2026, 1, 13)));
}

#[test]
fn a_forecast_skips_holidays() {
    let mut holidays = BTreeSet::new();
    holidays.insert(date(2026, 1, 7));
    let schedule = Schedule::new(
        vec![SendWindow::weekdays(
            tz("Europe/Lisbon"),
            time(9, 0),
            time(17, 0),
        )],
        holidays,
    );
    let plan = forecast(500, 100, &schedule, instant("2026-01-05T09:00:00Z"));
    assert_eq!(
        plan.completion_date,
        Some(date(2026, 1, 12)),
        "Wednesday is a holiday, so the fifth sending day is the next Monday"
    );
}

#[test]
fn a_partial_day_counts_as_a_whole_sending_day() {
    let schedule = business_hours("Europe/Lisbon");
    assert_eq!(
        forecast(101, 100, &schedule, instant("2026-01-05T09:00:00Z")).sending_days_required,
        2
    );
    assert_eq!(
        forecast(100, 100, &schedule, instant("2026-01-05T09:00:00Z")).sending_days_required,
        1
    );
}

#[test]
fn zero_capacity_forecasts_no_date_rather_than_inventing_one() {
    // "Never" is the honest answer to "when will 40,000 leads finish at zero
    // sends a day". A fabricated date would be read as a promise.
    let schedule = business_hours("Europe/Lisbon");
    let plan = forecast(40_000, 0, &schedule, instant("2026-01-05T09:00:00Z"));
    assert_eq!(plan.completion_date, None);
}

#[test]
fn an_empty_audience_finishes_immediately() {
    let schedule = business_hours("Europe/Lisbon");
    let plan = forecast(0, 100, &schedule, instant("2026-01-05T09:00:00Z"));
    assert_eq!(plan.sending_days_required, 0);
    assert_eq!(plan.completion_date, Some(date(2026, 1, 5)));
}

#[test]
fn a_forecast_that_crosses_a_dst_transition_still_lands_on_a_real_date() {
    let schedule = business_hours("America/New_York");
    let plan = forecast(1_500, 100, &schedule, instant("2026-03-02T14:00:00Z"));
    assert_eq!(plan.sending_days_required, 15);
    let landing = plan.completion_date.expect("a date exists");
    assert!(
        schedule.is_sending_day(landing),
        "the forecast must land on a day the campaign can actually send"
    );
}
