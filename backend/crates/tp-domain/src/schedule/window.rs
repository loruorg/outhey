//! `campaign_schedule` windows, and the refusal to span midnight.
//!
//! research-deliverability.md §5.2. A schedule is a set of weekdays plus one or
//! more local-time windows per day, evaluated in either the lead's zone or a
//! fixed zone.
//!
//! # Why a window may not span midnight
//!
//! `22:00–06:00` is ambiguous: does Monday's window mean Monday 22:00 to
//! Tuesday 06:00, or Monday 00:00–06:00 *and* 22:00–24:00? Both readings are
//! defensible and they disagree about which weekday flag gates the send. Rather
//! than pick one and surprise half the operators, the model refuses the input
//! and tells the operator to write two windows. That is also what makes the
//! next-slot search in [`super::slot`] a simple per-day scan.
//!
//! # DST lives next door, not here
//!
//! A window is a pair of *local wall-clock times*. It has no offset and no
//! instant. Turning `09:00` on a given date in a given zone into a UTC instant
//! is [`super::slot::to_instant`]'s job, and that is where the two DST
//! anomalies are resolved.

use core::fmt;

use chrono::{NaiveTime, Timelike, Weekday};

/// Local wall-clock minutes since midnight, `0..1440`.
///
/// A newtype rather than a bare `u16` because "minutes into the day" and
/// "minutes of duration" are different quantities that a `u16` would let you
/// add together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalMinute(u16);

/// Minutes in a day.
pub const MINUTES_PER_DAY: u16 = 24 * 60;

impl LocalMinute {
    /// Build from hour and minute, rejecting anything outside a real day.
    ///
    /// `24:00` is accepted as an *end* bound only, via
    /// [`LocalMinute::end_of_day`] — it is not a valid start.
    #[must_use]
    pub const fn new(hour: u8, minute: u8) -> Option<Self> {
        if hour > 23 || minute > 59 {
            return None;
        }
        Some(Self(hour as u16 * 60 + minute as u16))
    }

    /// The exclusive end of a day, `1440`.
    #[must_use]
    pub const fn end_of_day() -> Self {
        Self(MINUTES_PER_DAY)
    }

    /// Minutes since local midnight.
    #[must_use]
    pub const fn minutes(self) -> u16 {
        self.0
    }

    /// The hour component.
    #[must_use]
    pub const fn hour(self) -> u16 {
        // Floor division is the definition of "which hour is this minute in",
        // not a loss of precision; `div_euclid` says so explicitly.
        self.0.div_euclid(60)
    }

    /// The minute component.
    #[must_use]
    pub const fn minute(self) -> u16 {
        self.0 % 60
    }

    /// As a `chrono::NaiveTime`. `None` for [`LocalMinute::end_of_day`], which
    /// has no representation as a time-of-day.
    #[must_use]
    pub fn as_naive_time(self) -> Option<NaiveTime> {
        NaiveTime::from_hms_opt(u32::from(self.hour()), u32::from(self.minute()), 0)
    }

    /// Read from a `NaiveTime`, discarding sub-minute precision.
    #[must_use]
    pub fn from_naive_time(t: NaiveTime) -> Self {
        // `hour()` is 0..=23 and `minute()` is 0..=59, so both narrow and the
        // sum cannot exceed 1439. The fallbacks are unreachable; they exist so
        // the conversion is total rather than a truncating cast.
        let hour = u16::try_from(t.hour()).unwrap_or(0);
        let minute = u16::try_from(t.minute()).unwrap_or(0);
        Self(hour * 60 + minute)
    }

    /// Parse `HH:MM`, the form used in the API and in `campaign_schedule`.
    pub fn parse(text: &str) -> Result<Self, WindowError> {
        let (h, m) = text.trim().split_once(':').ok_or(WindowError::TimeFormat)?;
        let hour: u8 = h.parse().map_err(|_| WindowError::TimeFormat)?;
        let minute: u8 = m.parse().map_err(|_| WindowError::TimeFormat)?;
        if hour == 24 && minute == 0 {
            return Ok(Self::end_of_day());
        }
        Self::new(hour, minute).ok_or(WindowError::TimeFormat)
    }
}

impl fmt::Display for LocalMinute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour(), self.minute())
    }
}

/// Why a schedule was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WindowError {
    /// A time was not `HH:MM` in `00:00..=24:00`.
    #[error("a window time must be `HH:MM` between 00:00 and 24:00")]
    TimeFormat,
    /// `end` is at or before `start`.
    #[error("a window must end after it starts; {start} to {end} does not")]
    NotForward {
        /// The rejected start.
        start: LocalMinute,
        /// The rejected end.
        end: LocalMinute,
    },
    /// The operator wrote a window that wraps past midnight.
    #[error(
        "a window may not span midnight; write {start}–24:00 and 00:00–{end} \
         as two windows so the weekday each belongs to is unambiguous"
    )]
    SpansMidnight {
        /// The rejected start.
        start: LocalMinute,
        /// The rejected end.
        end: LocalMinute,
    },
    /// Two windows on the same day overlap.
    #[error("windows {a} and {b} overlap")]
    Overlap {
        /// The earlier window.
        a: SendWindow,
        /// The overlapping window.
        b: SendWindow,
    },
    /// No windows at all: the campaign could never send.
    #[error("a schedule needs at least one window")]
    NoWindows,
    /// No weekdays at all: the campaign could never send.
    #[error("a schedule needs at least one enabled weekday")]
    NoDays,
}

/// One local-time window, half-open: `[start, end)`.
///
/// Half-open so that `09:00–12:00` and `12:00–17:00` are adjacent rather than
/// overlapping, which is how operators write a split window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SendWindow {
    start: LocalMinute,
    end: LocalMinute,
}

impl SendWindow {
    /// Build a window, enforcing the midnight rule.
    pub fn new(start: LocalMinute, end: LocalMinute) -> Result<Self, WindowError> {
        if end.minutes() <= start.minutes() {
            // Distinguish the two failures, because the remedies differ: a
            // wrapping window is a modelling misunderstanding worth explaining,
            // an inverted one is a typo.
            return Err(if end.minutes() < start.minutes() {
                WindowError::SpansMidnight { start, end }
            } else {
                WindowError::NotForward { start, end }
            });
        }
        Ok(Self { start, end })
    }

    /// Parse `"09:00"`, `"17:00"`.
    pub fn parse(start: &str, end: &str) -> Result<Self, WindowError> {
        Self::new(LocalMinute::parse(start)?, LocalMinute::parse(end)?)
    }

    /// Inclusive start.
    #[must_use]
    pub const fn start(self) -> LocalMinute {
        self.start
    }

    /// Exclusive end.
    #[must_use]
    pub const fn end(self) -> LocalMinute {
        self.end
    }

    /// Length in minutes. Always positive by construction.
    #[must_use]
    pub const fn duration_minutes(self) -> u16 {
        self.end.minutes() - self.start.minutes()
    }

    /// Whether a local time falls inside this window.
    #[must_use]
    pub const fn contains(self, at: LocalMinute) -> bool {
        at.minutes() >= self.start.minutes() && at.minutes() < self.end.minutes()
    }

    /// Whether two windows share any minute.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start.minutes() < other.end.minutes() && other.start.minutes() < self.end.minutes()
    }
}

impl fmt::Display for SendWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}–{}", self.start, self.end)
    }
}

/// The seven weekday flags, as a set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct DaySet(u8);

impl DaySet {
    /// No days.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Monday to Friday — the `[PRODUCT]` default of §5.2.
    #[must_use]
    pub const fn weekdays() -> Self {
        Self(0b0001_1111)
    }

    /// All seven.
    #[must_use]
    pub const fn all() -> Self {
        Self(0b0111_1111)
    }

    /// Saturday and Sunday.
    #[must_use]
    pub const fn weekend() -> Self {
        Self(0b0110_0000)
    }

    // Written out rather than shifted by `num_days_from_monday()`, which is a
    // `u32` and would need a narrowing cast inside a `const fn` — where
    // `TryFrom` is not available. The table is also the clearer statement of
    // which bit means which day, and it is what `from_bits` is checked against.
    const fn bit(day: Weekday) -> u8 {
        match day {
            Weekday::Mon => 0b0000_0001,
            Weekday::Tue => 0b0000_0010,
            Weekday::Wed => 0b0000_0100,
            Weekday::Thu => 0b0000_1000,
            Weekday::Fri => 0b0001_0000,
            Weekday::Sat => 0b0010_0000,
            Weekday::Sun => 0b0100_0000,
        }
    }

    /// Add a day.
    #[must_use]
    pub const fn with(self, day: Weekday) -> Self {
        Self(self.0 | Self::bit(day))
    }

    /// Remove a day.
    #[must_use]
    pub const fn without(self, day: Weekday) -> Self {
        Self(self.0 & !Self::bit(day))
    }

    /// Whether a day is enabled.
    #[must_use]
    pub const fn contains(self, day: Weekday) -> bool {
        self.0 & Self::bit(day) != 0
    }

    /// Whether no day is enabled.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The raw bitmask, Monday as bit 0. This is what the `campaign_schedule`
    /// row stores.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Rebuild from a stored bitmask, ignoring bit 7.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0b0111_1111)
    }
}

/// Whether to interpret windows in the lead's zone or a fixed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimezoneMode {
    /// Use each lead's resolved zone. Falls back to the campaign default when
    /// the lead's zone is unknown (see [`super::timezone`]).
    Lead,
    /// One zone for every lead in the campaign.
    Fixed,
}

/// A validated schedule: days, windows, and how to read them.
///
/// Constructing one is the only way to get a schedule into the scheduler, so
/// "were the windows checked?" has a compiler-checked answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Schedule {
    mode: TimezoneMode,
    days: DaySet,
    /// Sorted by start, non-overlapping, non-empty.
    windows: Vec<SendWindow>,
    skip_holidays: bool,
}

impl Schedule {
    /// Validate and build.
    ///
    /// Windows are sorted; overlapping windows are rejected rather than merged,
    /// because a merge silently changes what the operator asked for.
    pub fn new(
        mode: TimezoneMode,
        days: DaySet,
        mut windows: Vec<SendWindow>,
        skip_holidays: bool,
    ) -> Result<Self, WindowError> {
        if windows.is_empty() {
            return Err(WindowError::NoWindows);
        }
        if days.is_empty() {
            return Err(WindowError::NoDays);
        }
        windows.sort_unstable();
        for pair in windows.windows(2) {
            if let [a, b] = pair
                && a.overlaps(*b)
            {
                return Err(WindowError::Overlap { a: *a, b: *b });
            }
        }
        Ok(Self {
            mode,
            days,
            windows,
            skip_holidays,
        })
    }

    /// The `[PRODUCT]` default of research-deliverability.md §5.4:
    /// 09:00–17:00, Monday to Friday, lead-local, holidays skipped.
    ///
    /// §5.4 is emphatic that this is *presented as a default, with no claim*:
    /// the product ships no "best time to send" recommendation until it can
    /// compute one from the operator's own reply data.
    #[must_use]
    pub fn business_hours_default() -> Self {
        let window = SendWindow {
            start: LocalMinute(9 * 60),
            end: LocalMinute(17 * 60),
        };
        Self {
            mode: TimezoneMode::Lead,
            days: DaySet::weekdays(),
            windows: vec![window],
            skip_holidays: true,
        }
    }

    /// How to interpret the windows.
    #[must_use]
    pub const fn mode(&self) -> TimezoneMode {
        self.mode
    }

    /// The enabled weekdays.
    #[must_use]
    pub const fn days(&self) -> DaySet {
        self.days
    }

    /// The windows, sorted and non-overlapping.
    #[must_use]
    pub fn windows(&self) -> &[SendWindow] {
        &self.windows
    }

    /// Whether holidays are skipped.
    #[must_use]
    pub const fn skips_holidays(&self) -> bool {
        self.skip_holidays
    }

    /// Total sendable minutes on an enabled day.
    ///
    /// Feeds the pacing arithmetic in [`super::slot`] and the campaign-duration
    /// estimate of §4.6.
    #[must_use]
    pub fn daily_minutes(&self) -> u32 {
        self.windows
            .iter()
            .map(|w| u32::from(w.duration_minutes()))
            .sum()
    }

    /// The window containing a local time on an enabled day, if any.
    #[must_use]
    pub fn window_at(&self, day: Weekday, at: LocalMinute) -> Option<SendWindow> {
        if !self.days.contains(day) {
            return None;
        }
        self.windows.iter().copied().find(|w| w.contains(at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(h: u8, m: u8) -> LocalMinute {
        LocalMinute::new(h, m).expect("valid time")
    }

    #[test]
    fn a_normal_window_is_accepted() {
        let w = SendWindow::new(t(9, 0), t(17, 0)).expect("valid");
        assert_eq!(w.duration_minutes(), 480);
        assert_eq!(w.to_string(), "09:00–17:00");
        assert!(w.contains(t(9, 0)));
        assert!(w.contains(t(16, 59)));
        assert!(!w.contains(t(17, 0)), "the end bound is exclusive");
        assert!(!w.contains(t(8, 59)));
    }

    #[test]
    fn a_window_spanning_midnight_is_refused_with_the_remedy() {
        let err = SendWindow::new(t(22, 0), t(6, 0)).expect_err("must refuse");
        assert!(matches!(err, WindowError::SpansMidnight { .. }));
        let message = err.to_string();
        assert!(message.contains("two windows"), "unhelpful: {message}");
    }

    #[test]
    fn a_zero_length_window_is_refused_separately() {
        let err = SendWindow::new(t(9, 0), t(9, 0)).expect_err("must refuse");
        assert!(matches!(err, WindowError::NotForward { .. }));
    }

    #[test]
    fn adjacent_split_windows_do_not_overlap() {
        let morning = SendWindow::new(t(8, 0), t(11, 0)).expect("valid");
        let afternoon = SendWindow::new(t(11, 0), t(16, 0)).expect("valid");
        assert!(!morning.overlaps(afternoon));

        let schedule = Schedule::new(
            TimezoneMode::Lead,
            DaySet::weekdays(),
            vec![afternoon, morning],
            true,
        )
        .expect("valid");
        // Sorted on construction.
        assert_eq!(schedule.windows().first().copied(), Some(morning));
        assert_eq!(schedule.daily_minutes(), 180 + 300);
    }

    #[test]
    fn overlapping_windows_are_rejected_not_merged() {
        let a = SendWindow::new(t(9, 0), t(13, 0)).expect("valid");
        let b = SendWindow::new(t(12, 0), t(17, 0)).expect("valid");
        assert!(a.overlaps(b));
        let err = Schedule::new(TimezoneMode::Lead, DaySet::weekdays(), vec![a, b], true)
            .expect_err("must refuse");
        assert!(matches!(err, WindowError::Overlap { .. }));
    }

    #[test]
    fn a_schedule_that_could_never_send_is_refused() {
        let w = SendWindow::new(t(9, 0), t(17, 0)).expect("valid");
        assert_eq!(
            Schedule::new(TimezoneMode::Lead, DaySet::weekdays(), vec![], true),
            Err(WindowError::NoWindows)
        );
        assert_eq!(
            Schedule::new(TimezoneMode::Lead, DaySet::empty(), vec![w], true),
            Err(WindowError::NoDays)
        );
    }

    #[test]
    fn parsing_hhmm() {
        assert_eq!(LocalMinute::parse("09:00"), Ok(t(9, 0)));
        assert_eq!(LocalMinute::parse(" 17:30 "), Ok(t(17, 30)));
        assert_eq!(LocalMinute::parse("00:00"), Ok(t(0, 0)));
        assert_eq!(LocalMinute::parse("24:00"), Ok(LocalMinute::end_of_day()));
        for bad in ["9:00:00", "25:00", "09:60", "0900", "", "aa:bb", "24:01"] {
            assert!(LocalMinute::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn a_window_may_end_at_midnight() {
        let w = SendWindow::parse("22:00", "24:00").expect("valid");
        assert_eq!(w.duration_minutes(), 120);
        assert!(w.contains(t(23, 59)));
    }

    #[test]
    fn day_set_round_trips_through_its_bitmask() {
        let days = DaySet::empty()
            .with(Weekday::Mon)
            .with(Weekday::Wed)
            .with(Weekday::Sun);
        assert!(days.contains(Weekday::Mon));
        assert!(days.contains(Weekday::Wed));
        assert!(days.contains(Weekday::Sun));
        assert!(!days.contains(Weekday::Tue));
        assert_eq!(DaySet::from_bits(days.bits()), days);

        assert!(!days.without(Weekday::Wed).contains(Weekday::Wed));
    }

    #[test]
    fn the_standard_day_sets() {
        for day in [
            Weekday::Mon,
            Weekday::Tue,
            Weekday::Wed,
            Weekday::Thu,
            Weekday::Fri,
        ] {
            assert!(DaySet::weekdays().contains(day), "{day:?}");
            assert!(!DaySet::weekend().contains(day), "{day:?}");
        }
        for day in [Weekday::Sat, Weekday::Sun] {
            assert!(!DaySet::weekdays().contains(day), "{day:?}");
            assert!(DaySet::weekend().contains(day), "{day:?}");
        }
        assert!(DaySet::all().contains(Weekday::Sun));
        assert!(DaySet::empty().is_empty());
    }

    #[test]
    fn the_shipped_default_is_the_documented_one() {
        let s = Schedule::business_hours_default();
        assert_eq!(s.mode(), TimezoneMode::Lead);
        assert_eq!(s.days(), DaySet::weekdays());
        assert_eq!(s.daily_minutes(), 8 * 60);
        assert!(s.skips_holidays());
        assert_eq!(
            s.windows().first().map(SendWindow::to_string),
            Some("09:00–17:00".to_owned())
        );
    }

    #[test]
    fn window_lookup_respects_the_day_flags() {
        let s = Schedule::business_hours_default();
        assert!(s.window_at(Weekday::Wed, t(10, 0)).is_some());
        assert!(s.window_at(Weekday::Sat, t(10, 0)).is_none());
        assert!(s.window_at(Weekday::Wed, t(18, 0)).is_none());
    }

    #[test]
    fn naive_time_round_trip() {
        let t = t(14, 37);
        let naive = t.as_naive_time().expect("representable");
        assert_eq!(LocalMinute::from_naive_time(naive), t);
        assert!(LocalMinute::end_of_day().as_naive_time().is_none());
    }
}
