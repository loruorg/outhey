//! Optional holiday suppression per country.
//!
//! research-deliverability.md §5.5 `[PRODUCT]`:
//!
//! > *"Bundle a table `(country_code, date, name)` for a documented country
//! > set, generated at build time with a visible `generated_on` date, plus
//! > operator-editable per-workspace additions. Document explicitly that the
//! > table ages and how to update it. Do not fetch a holiday API at runtime —
//! > no phone-home."*
//!
//! # Honesty about what this table is
//!
//! * It is **computed**, not fetched. Fixed-date holidays are literals; the
//!   movable Christian holidays derive from Easter via the anonymous Gregorian
//!   algorithm; the "nth weekday of month" holidays are computed.
//! * It covers **national** holidays only. Regional ones — German *Länder*,
//!   US state holidays, English vs Scottish bank holidays — are **out of
//!   scope** and §5.5 says to say so rather than be silently wrong.
//!   [`COVERAGE_NOTE`] is that sentence, and the UI must show it.
//! * It ages. [`GENERATED_ON`] is the date the rules were last reviewed, and it
//!   belongs next to the toggle in the UI.
//!
//! Skipping a holiday is a `[PRODUCT]` default, not a deliverability claim.
//! Nobody has measured what sending on Boxing Day does.

use chrono::{Datelike, NaiveDate, Weekday};

/// The date the holiday rules in this module were last reviewed.
///
/// Shown in the UI beside the holiday toggle. A rule set that has not been
/// reviewed in two years should be visibly stale rather than quietly wrong.
pub const GENERATED_ON: &str = "2026-08-06";

/// The sentence the UI must show wherever holidays are configurable.
pub const COVERAGE_NOTE: &str = "National holidays only, computed offline from published rules. \
     Regional holidays (German Länder, US state holidays, Scottish bank holidays) are not \
     included. Add any date your team observes in workspace settings.";

/// Countries this module has rules for.
///
/// Deliberately short. An unlisted country returns no holidays, which means
/// "we do not know" — the correct answer — rather than a wrong one.
pub const SUPPORTED_COUNTRIES: [&str; 12] = [
    "US", "GB", "DE", "FR", "ES", "IT", "NL", "CA", "AU", "IE", "SE", "PL",
];

/// Whether this module has rules for a country.
#[must_use]
pub fn is_supported(country: &str) -> bool {
    SUPPORTED_COUNTRIES.contains(&country.trim().to_ascii_uppercase().as_str())
}

/// `NaiveDate::from_ymd_opt` with the year already bound, so the holiday tables
/// below read as `(month, day)` pairs.
fn ymd(year: i32, month: u32, day: u32) -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(year, month, day)
}

/// One holiday.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holiday {
    /// The date, in the country's local calendar.
    pub date: NaiveDate,
    /// English name, for the UI.
    pub name: &'static str,
    /// ISO 3166-1 alpha-2.
    pub country: &'static str,
}

/// Every national holiday in `country` during `year`.
///
/// Returns an empty vector for an unsupported country. Sorted by date.
// A per-country table of fixed and movable dates. It is long because there are
// many countries, not because it is doing several things; splitting it per
// country would scatter one lookup across a dozen functions.
#[allow(clippy::too_many_lines, reason = "a data table, one block per country")]
#[must_use]
pub fn holidays(country: &str, year: i32) -> Vec<Holiday> {
    let cc = country.trim().to_ascii_uppercase();
    let Some(country) = SUPPORTED_COUNTRIES.iter().find(|c| **c == cc).copied() else {
        return Vec::new();
    };

    // Collected as `(maybe-date, name)` and converted at the end. Two separate
    // `&mut out` closures would not borrow-check, and an unrepresentable date
    // should drop out rather than abort the whole table.
    let mut entries: Vec<(Option<NaiveDate>, &'static str)> = Vec::new();
    let mut push = |date: Option<NaiveDate>, name: &'static str| entries.push((date, name));

    // Fixed dates almost everywhere in the supported set.
    push(ymd(year, 1, 1), "New Year's Day");

    let easter = easter_sunday(year);
    let good_friday = easter.and_then(|e| e.checked_sub_signed(chrono::Duration::days(2)));
    let easter_monday = easter.and_then(|e| e.checked_add_signed(chrono::Duration::days(1)));
    let ascension = easter.and_then(|e| e.checked_add_signed(chrono::Duration::days(39)));
    let whit_monday = easter.and_then(|e| e.checked_add_signed(chrono::Duration::days(50)));

    match country {
        "US" => {
            push(
                nth_weekday(year, 1, Weekday::Mon, 3),
                "Martin Luther King Jr. Day",
            );
            push(nth_weekday(year, 2, Weekday::Mon, 3), "Presidents' Day");
            push(last_weekday(year, 5, Weekday::Mon), "Memorial Day");
            push(ymd(year, 6, 19), "Juneteenth");
            push(ymd(year, 7, 4), "Independence Day");
            push(nth_weekday(year, 9, Weekday::Mon, 1), "Labor Day");
            push(nth_weekday(year, 11, Weekday::Thu, 4), "Thanksgiving");
            push(ymd(year, 12, 25), "Christmas Day");
        }
        "GB" => {
            push(good_friday, "Good Friday");
            push(easter_monday, "Easter Monday");
            push(
                nth_weekday(year, 5, Weekday::Mon, 1),
                "Early May Bank Holiday",
            );
            push(last_weekday(year, 5, Weekday::Mon), "Spring Bank Holiday");
            push(last_weekday(year, 8, Weekday::Mon), "Summer Bank Holiday");
            push(ymd(year, 12, 25), "Christmas Day");
            push(ymd(year, 12, 26), "Boxing Day");
        }
        "IE" => {
            push(ymd(year, 3, 17), "St Patrick's Day");
            push(easter_monday, "Easter Monday");
            push(nth_weekday(year, 5, Weekday::Mon, 1), "May Bank Holiday");
            push(nth_weekday(year, 6, Weekday::Mon, 1), "June Bank Holiday");
            push(nth_weekday(year, 8, Weekday::Mon, 1), "August Bank Holiday");
            push(last_weekday(year, 10, Weekday::Mon), "October Bank Holiday");
            push(ymd(year, 12, 25), "Christmas Day");
            push(ymd(year, 12, 26), "St Stephen's Day");
        }
        "DE" => {
            push(good_friday, "Karfreitag");
            push(easter_monday, "Ostermontag");
            push(ymd(year, 5, 1), "Tag der Arbeit");
            push(ascension, "Christi Himmelfahrt");
            push(whit_monday, "Pfingstmontag");
            push(ymd(year, 10, 3), "Tag der Deutschen Einheit");
            push(ymd(year, 12, 25), "1. Weihnachtstag");
            push(ymd(year, 12, 26), "2. Weihnachtstag");
        }
        "FR" => {
            push(easter_monday, "Lundi de Pâques");
            push(ymd(year, 5, 1), "Fête du Travail");
            push(ymd(year, 5, 8), "Victoire 1945");
            push(ascension, "Ascension");
            push(whit_monday, "Lundi de Pentecôte");
            push(ymd(year, 7, 14), "Fête nationale");
            push(ymd(year, 8, 15), "Assomption");
            push(ymd(year, 11, 1), "Toussaint");
            push(ymd(year, 11, 11), "Armistice 1918");
            push(ymd(year, 12, 25), "Noël");
        }
        "ES" => {
            push(ymd(year, 1, 6), "Epifanía del Señor");
            push(good_friday, "Viernes Santo");
            push(ymd(year, 5, 1), "Día del Trabajador");
            push(ymd(year, 8, 15), "Asunción de la Virgen");
            push(ymd(year, 10, 12), "Fiesta Nacional de España");
            push(ymd(year, 11, 1), "Todos los Santos");
            push(ymd(year, 12, 6), "Día de la Constitución");
            push(ymd(year, 12, 8), "Inmaculada Concepción");
            push(ymd(year, 12, 25), "Navidad");
        }
        "IT" => {
            push(ymd(year, 1, 6), "Epifania");
            push(easter_monday, "Lunedì dell'Angelo");
            push(ymd(year, 4, 25), "Festa della Liberazione");
            push(ymd(year, 5, 1), "Festa del Lavoro");
            push(ymd(year, 6, 2), "Festa della Repubblica");
            push(ymd(year, 8, 15), "Ferragosto");
            push(ymd(year, 11, 1), "Ognissanti");
            push(ymd(year, 12, 8), "Immacolata Concezione");
            push(ymd(year, 12, 25), "Natale");
            push(ymd(year, 12, 26), "Santo Stefano");
        }
        "NL" => {
            push(good_friday, "Goede Vrijdag");
            push(easter_monday, "Tweede Paasdag");
            push(ymd(year, 4, 27), "Koningsdag");
            push(ymd(year, 5, 5), "Bevrijdingsdag");
            push(ascension, "Hemelvaartsdag");
            push(whit_monday, "Tweede Pinksterdag");
            push(ymd(year, 12, 25), "Eerste Kerstdag");
            push(ymd(year, 12, 26), "Tweede Kerstdag");
        }
        "CA" => {
            push(good_friday, "Good Friday");
            push(last_weekday(year, 5, Weekday::Mon), "Victoria Day");
            push(ymd(year, 7, 1), "Canada Day");
            push(nth_weekday(year, 9, Weekday::Mon, 1), "Labour Day");
            push(
                ymd(year, 9, 30),
                "National Day for Truth and Reconciliation",
            );
            push(nth_weekday(year, 10, Weekday::Mon, 2), "Thanksgiving");
            push(ymd(year, 11, 11), "Remembrance Day");
            push(ymd(year, 12, 25), "Christmas Day");
            push(ymd(year, 12, 26), "Boxing Day");
        }
        "AU" => {
            push(ymd(year, 1, 26), "Australia Day");
            push(good_friday, "Good Friday");
            push(easter_monday, "Easter Monday");
            push(ymd(year, 4, 25), "Anzac Day");
            push(ymd(year, 12, 25), "Christmas Day");
            push(ymd(year, 12, 26), "Boxing Day");
        }
        "SE" => {
            push(ymd(year, 1, 6), "Trettondedag jul");
            push(good_friday, "Långfredagen");
            push(easter_monday, "Annandag påsk");
            push(ymd(year, 5, 1), "Första maj");
            push(ascension, "Kristi himmelsfärdsdag");
            push(ymd(year, 6, 6), "Sveriges nationaldag");
            push(ymd(year, 12, 25), "Juldagen");
            push(ymd(year, 12, 26), "Annandag jul");
        }
        "PL" => {
            push(ymd(year, 1, 6), "Trzech Króli");
            push(easter_monday, "Poniedziałek Wielkanocny");
            push(ymd(year, 5, 1), "Święto Pracy");
            push(ymd(year, 5, 3), "Święto Konstytucji 3 Maja");
            push(ymd(year, 8, 15), "Wniebowzięcie NMP");
            push(ymd(year, 11, 1), "Wszystkich Świętych");
            push(ymd(year, 11, 11), "Święto Niepodległości");
            push(ymd(year, 12, 25), "Boże Narodzenie");
            push(ymd(year, 12, 26), "Drugi dzień Bożego Narodzenia");
        }
        _ => {}
    }

    let mut out: Vec<Holiday> = entries
        .into_iter()
        .filter_map(|(date, name)| {
            date.map(|date| Holiday {
                date,
                name,
                country,
            })
        })
        .collect();

    out.sort_by_key(|h| h.date);
    out.dedup_by_key(|h| h.date);
    out
}

/// Every holiday date in `countries` over `[from, to]`, deduplicated.
///
/// This is the shape [`super::slot::SlotContext`] wants. Spanning years is
/// handled, because a 30-day lookahead in December crosses into January.
#[must_use]
pub fn holiday_dates(countries: &[&str], from: NaiveDate, to: NaiveDate) -> Vec<NaiveDate> {
    let mut out: Vec<NaiveDate> = Vec::new();
    for year in from.year()..=to.year() {
        for country in countries {
            for holiday in holidays(country, year) {
                if holiday.date >= from && holiday.date <= to && !out.contains(&holiday.date) {
                    out.push(holiday.date);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

/// Whether a date is a national holiday in a country.
#[must_use]
pub fn is_holiday(country: &str, date: NaiveDate) -> bool {
    holidays(country, date.year())
        .iter()
        .any(|h| h.date == date)
}

/// Easter Sunday in the Gregorian calendar, by the anonymous Gregorian
/// algorithm (Meeus/Jones/Butcher).
///
/// The movable Christian holidays are all offsets from this date, which is why
/// the table can be computed rather than fetched.
// The single-letter bindings below are the published algorithm's own variable
// names (Meeus/Jones/Butcher, as printed in *Astronomical Algorithms* §8).
// Renaming them to something "descriptive" would make the code impossible to
// check against the source, because the intermediates have no meaning outside
// the recurrence. Every division is deliberately floor division on values that
// are provably non-negative in the guarded year range, so `div_euclid` is both
// exact and identical to `/` here — it is used only to state that truncation is
// the intent rather than an accident.
#[allow(
    clippy::many_single_char_names,
    reason = "the identifiers are the published algorithm's own; renaming defeats review"
)]
#[must_use]
pub fn easter_sunday(year: i32) -> Option<NaiveDate> {
    if !(1583..=4099).contains(&year) {
        return None;
    }
    let a = year % 19;
    let b = year.div_euclid(100);
    let c = year % 100;
    let d = b.div_euclid(4);
    let e = b % 4;
    let f = (b + 8).div_euclid(25);
    let g = (b - f + 1).div_euclid(3);
    let h = (19 * a + b - d - g + 15) % 30;
    let i = c.div_euclid(4);
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k) % 7;
    let m = (a + 11 * h + 22 * l).div_euclid(451);
    let month = (h + l - 7 * m + 114).div_euclid(31);
    let day = ((h + l - 7 * m + 114) % 31) + 1;

    NaiveDate::from_ymd_opt(year, u32::try_from(month).ok()?, u32::try_from(day).ok()?)
}

/// The `n`th `weekday` of `month`, 1-based. `None` when the month has fewer.
#[must_use]
pub fn nth_weekday(year: i32, month: u32, weekday: Weekday, n: u32) -> Option<NaiveDate> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let offset = (7 + weekday.num_days_from_monday() - first.weekday().num_days_from_monday()) % 7;
    let day = 1 + offset + (n.checked_sub(1)? * 7);
    NaiveDate::from_ymd_opt(year, month, day)
}

/// The last `weekday` of `month`.
#[must_use]
pub fn last_weekday(year: i32, month: u32, weekday: Weekday) -> Option<NaiveDate> {
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_of_next = NaiveDate::from_ymd_opt(next_year, next_month, 1)?;
    let last = first_of_next.pred_opt()?;
    let back = (7 + last.weekday().num_days_from_monday() - weekday.num_days_from_monday()) % 7;
    last.checked_sub_signed(chrono::Duration::days(i64::from(back)))
}

/// The volume multiplier for a weekend day of warmup traffic. `[PRODUCT]`
///
/// research-deliverability.md §3.3.4: *"Weekends: warmup continues but at 30%
/// of the weekday volume... Zero weekend traffic is itself a machine
/// signature; full weekday volume on a Sunday is another."*
pub const WEEKEND_WARMUP_FACTOR: f64 = 0.30;

/// The volume multiplier for a public holiday. `[PRODUCT]` §3.3.4.
pub const HOLIDAY_WARMUP_FACTOR: f64 = 0.20;

/// The multiplier to apply to a day's warmup volume.
///
/// Holidays win over weekends when a date is both.
#[must_use]
pub fn warmup_day_factor(date: NaiveDate, holiday_dates: &[NaiveDate]) -> f64 {
    if holiday_dates.contains(&date) {
        HOLIDAY_WARMUP_FACTOR
    } else if matches!(date.weekday(), Weekday::Sat | Weekday::Sun) {
        WEEKEND_WARMUP_FACTOR
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).expect("valid date")
    }

    /// Reference Easter dates, so a refactor of the algorithm is caught.
    #[test]
    fn easter_matches_the_published_dates() {
        let cases = [
            (2024, (3, 31)),
            (2025, (4, 20)),
            (2026, (4, 5)),
            (2027, (3, 28)),
            (2028, (4, 16)),
            (2029, (4, 1)),
            (2030, (4, 21)),
            (2000, (4, 23)),
            (1997, (3, 30)),
        ];
        for (year, (month, day)) in cases {
            assert_eq!(
                easter_sunday(year),
                Some(d(year, month, day)),
                "Easter {year}"
            );
        }
    }

    #[test]
    fn easter_is_always_a_sunday() {
        for year in 1990..2050 {
            let easter = easter_sunday(year).expect("in range");
            assert_eq!(easter.weekday(), Weekday::Sun, "{year}");
        }
    }

    #[test]
    fn easter_outside_the_gregorian_range_is_none() {
        assert!(easter_sunday(1500).is_none());
        assert!(easter_sunday(5000).is_none());
    }

    #[test]
    fn nth_weekday_arithmetic() {
        // US Thanksgiving 2026 is the fourth Thursday of November: the 26th.
        assert_eq!(
            nth_weekday(2026, 11, Weekday::Thu, 4),
            Some(d(2026, 11, 26))
        );
        // Labor Day 2026 is the first Monday of September: the 7th.
        assert_eq!(nth_weekday(2026, 9, Weekday::Mon, 1), Some(d(2026, 9, 7)));
        // The first of a month that *is* the weekday.
        assert_eq!(nth_weekday(2026, 6, Weekday::Mon, 1), Some(d(2026, 6, 1)));
        // A fifth occurrence that does not exist.
        assert!(nth_weekday(2026, 2, Weekday::Mon, 5).is_none());
        assert!(nth_weekday(2026, 11, Weekday::Thu, 0).is_none());
    }

    #[test]
    fn last_weekday_arithmetic() {
        // US Memorial Day 2026 is the last Monday of May: the 25th.
        assert_eq!(last_weekday(2026, 5, Weekday::Mon), Some(d(2026, 5, 25)));
        // Summer Bank Holiday 2026 is the last Monday of August: the 31st.
        assert_eq!(last_weekday(2026, 8, Weekday::Mon), Some(d(2026, 8, 31)));
        // December wraps the year correctly.
        assert_eq!(last_weekday(2026, 12, Weekday::Thu), Some(d(2026, 12, 31)));
    }

    #[test]
    fn us_holidays_2026() {
        let list = holidays("US", 2026);
        let dates: Vec<NaiveDate> = list.iter().map(|h| h.date).collect();
        assert!(dates.contains(&d(2026, 1, 1)), "New Year's Day");
        assert!(dates.contains(&d(2026, 7, 4)), "Independence Day");
        assert!(dates.contains(&d(2026, 11, 26)), "Thanksgiving");
        assert!(dates.contains(&d(2026, 12, 25)), "Christmas");
        assert!(dates.contains(&d(2026, 6, 19)), "Juneteenth");
        // Sorted and unique.
        let mut sorted = dates.clone();
        sorted.sort_unstable();
        assert_eq!(dates, sorted);
        sorted.dedup();
        assert_eq!(dates.len(), sorted.len());
    }

    #[test]
    fn german_movable_holidays_derive_from_easter() {
        let list = holidays("DE", 2026);
        let dates: Vec<NaiveDate> = list.iter().map(|h| h.date).collect();
        // Easter 2026 is 5 April, so Good Friday is 3 April and Easter Monday
        // is 6 April.
        assert!(dates.contains(&d(2026, 4, 3)), "Karfreitag");
        assert!(dates.contains(&d(2026, 4, 6)), "Ostermontag");
        // Ascension is Easter + 39 days = 14 May.
        assert!(dates.contains(&d(2026, 5, 14)), "Christi Himmelfahrt");
        // Whit Monday is Easter + 50 days = 25 May.
        assert!(dates.contains(&d(2026, 5, 25)), "Pfingstmontag");
        assert!(dates.contains(&d(2026, 10, 3)), "Tag der Deutschen Einheit");
    }

    #[test]
    fn uk_bank_holidays_2026() {
        let dates: Vec<NaiveDate> = holidays("GB", 2026).iter().map(|h| h.date).collect();
        assert!(dates.contains(&d(2026, 1, 1)));
        assert!(dates.contains(&d(2026, 4, 3)), "Good Friday");
        assert!(dates.contains(&d(2026, 5, 4)), "Early May");
        assert!(dates.contains(&d(2026, 5, 25)), "Spring");
        assert!(dates.contains(&d(2026, 8, 31)), "Summer");
        assert!(dates.contains(&d(2026, 12, 26)), "Boxing Day");
    }

    #[test]
    fn an_unsupported_country_returns_nothing_rather_than_guessing() {
        assert!(holidays("JP", 2026).is_empty());
        assert!(holidays("ZZ", 2026).is_empty());
        assert!(holidays("", 2026).is_empty());
        assert!(!is_supported("JP"));
        assert!(is_supported("de"));
    }

    #[test]
    fn every_supported_country_produces_holidays() {
        for cc in SUPPORTED_COUNTRIES {
            let list = holidays(cc, 2026);
            assert!(!list.is_empty(), "{cc} produced no holidays");
            assert!(
                list.iter().all(|h| h.country == cc),
                "{cc} produced a mislabelled entry"
            );
            assert!(
                list.iter().all(|h| h.date.year() == 2026),
                "{cc} produced a date outside the requested year"
            );
        }
    }

    #[test]
    fn a_range_query_spans_the_new_year() {
        // The 30-day lookahead from mid-December crosses into January.
        let dates = holiday_dates(&["GB"], d(2026, 12, 15), d(2027, 1, 15));
        assert!(dates.contains(&d(2026, 12, 25)));
        assert!(dates.contains(&d(2026, 12, 26)));
        assert!(dates.contains(&d(2027, 1, 1)));
        // Sorted.
        let mut sorted = dates.clone();
        sorted.sort_unstable();
        assert_eq!(dates, sorted);
    }

    #[test]
    fn a_range_query_over_several_countries_deduplicates_shared_dates() {
        let dates = holiday_dates(&["GB", "DE", "FR"], d(2026, 12, 20), d(2026, 12, 31));
        let christmases: Vec<_> = dates.iter().filter(|x| **x == d(2026, 12, 25)).collect();
        assert_eq!(christmases.len(), 1, "Christmas appeared more than once");
    }

    #[test]
    fn is_holiday_agrees_with_the_table() {
        assert!(is_holiday("US", d(2026, 7, 4)));
        assert!(!is_holiday("US", d(2026, 7, 5)));
        assert!(is_holiday("DE", d(2026, 10, 3)));
        assert!(!is_holiday("US", d(2026, 10, 3)));
    }

    #[test]
    fn the_warmup_day_factors_are_the_documented_ones() {
        let holidays = [d(2026, 12, 25)];
        // Christmas Day 2026 is a Friday.
        assert_eq!(d(2026, 12, 25).weekday(), Weekday::Fri);
        assert!((warmup_day_factor(d(2026, 12, 25), &holidays) - 0.20).abs() < f64::EPSILON);
        // A plain Saturday.
        assert!((warmup_day_factor(d(2026, 6, 20), &holidays) - 0.30).abs() < f64::EPSILON);
        // A plain Tuesday.
        assert!((warmup_day_factor(d(2026, 6, 16), &holidays) - 1.0).abs() < f64::EPSILON);
        // A holiday that falls on a weekend takes the holiday factor.
        let weekend_holiday = [d(2026, 6, 20)];
        assert!((warmup_day_factor(d(2026, 6, 20), &weekend_holiday) - 0.20).abs() < f64::EPSILON);
    }

    #[test]
    fn the_coverage_note_says_what_is_missing() {
        assert!(COVERAGE_NOTE.contains("Regional"));
        assert!(COVERAGE_NOTE.contains("not"));
        assert!(!GENERATED_ON.is_empty());
    }
}
