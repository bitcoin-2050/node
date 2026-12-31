//! Dates, as HTTP writes them (`IMF-fixdate`, RFC 9110 section 5.6.7) and as the log counts them.

use std::time::{SystemTime, UNIX_EPOCH};

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
/// The days of the week, from that of 1 January 1970.
const DAY_NAMES: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// The Gregorian calendar repeats every era of 400 years. Its years are counted here from 1 March,
/// so that the leap day comes last.
const YEARS_PER_ERA: u64 = 400;
const DAYS_PER_ERA: u64 = 146_097;
/// From 1 March of the year 0 to 1 January 1970.
const DAYS_BEFORE_1970: u64 = 719_468;
/// March to December: the months of a year counted from March that belong to its own number.
const MONTHS_BEFORE_JANUARY: u64 = 10;

/// An HTTP date: `Thu, 18 Dec 2026 05:00:00 GMT`. A time before 1970 reads as its first second.
#[must_use]
pub fn rfc1123_date(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let days = seconds / SECONDS_PER_DAY;
    let seconds_of_day = seconds % SECONDS_PER_DAY;
    let (year, month, day) = civil_from_days(days);
    let day_name = name_at(&DAY_NAMES, days % 7);
    let month_name = name_at(&MONTH_NAMES, month.saturating_sub(1));
    let hour = seconds_of_day / SECONDS_PER_HOUR;
    let minute = seconds_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
    let second = seconds_of_day % SECONDS_PER_MINUTE;
    format!("{day_name}, {day:02} {month_name} {year} {hour:02}:{minute:02}:{second:02} GMT")
}

/// The name at `position`, which the callers keep within the table.
fn name_at(names: &[&'static str], position: u64) -> &'static str {
    let name = usize::try_from(position)
        .ok()
        .and_then(|index| names.get(index));
    name.copied().unwrap_or_default()
}

/// The proleptic Gregorian date `(year, month, day)` of the day `days` after 1 January 1970 (Howard
/// Hinnant's `civil_from_days`, an algorithm in the public domain).
#[must_use]
pub fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted = days.saturating_add(DAYS_BEFORE_1970);
    let era = shifted / DAYS_PER_ERA;
    let day_of_era = shifted % DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Five months from March hold 153 days, whatever the year.
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < MONTHS_BEFORE_JANUARY {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * YEARS_PER_ERA + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn date_at(seconds: u64) -> String {
        rfc1123_date(UNIX_EPOCH + Duration::from_secs(seconds))
    }

    /// The example of RFC 9110, section 5.6.7.
    #[test]
    fn passing_the_example_of_the_rfc_reads_as_the_rfc_writes_it() {
        assert_eq!(date_at(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn breaking_a_time_before_1970_reads_as_its_first_second() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(rfc1123_date(before), "Thu, 01 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn neutral_a_fraction_of_a_second_changes_nothing() {
        let whole = UNIX_EPOCH + Duration::from_secs(1_797_570_001);
        let later = whole + Duration::from_millis(999);
        assert_eq!(rfc1123_date(whole), rfc1123_date(later));
    }

    /// The other way: counting the days of each date again gives the days asked.
    #[test]
    fn inverse_every_date_counts_back_to_its_day() {
        for days in (0..200_000).step_by(97) {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_since_1970(year, month, day), days);
        }
    }

    /// The first second and a whole number of hours, as the template server's test had them.
    #[test]
    fn derived_http_dates_are_rfc1123() {
        assert_eq!(rfc1123_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        let day = rfc1123_date(UNIX_EPOCH + Duration::from_hours(499_320));
        assert_eq!(day, "Fri, 18 Dec 2026 00:00:00 GMT");
    }

    #[test]
    fn derived_leap_days_follow_the_rule_of_the_centuries() {
        let day_after_28_february = |year| civil_from_days(days_since_1970(year, 2, 28) + 1);
        assert_eq!(day_after_28_february(2000), (2000, 2, 29));
        assert_eq!(day_after_28_february(2024), (2024, 2, 29));
        assert_eq!(day_after_28_february(2100), (2100, 3, 1));
    }

    /// The days since 1 January 1970, counted year by year and month by month.
    fn days_since_1970(year: u64, month: u64, day: u64) -> u64 {
        let mut days = 0;
        for past_year in 1970..year {
            days += if is_leap(past_year) { 366 } else { 365 };
        }
        for past_month in 1..month {
            days += match past_month {
                2 if is_leap(year) => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
        }
        days + day - 1
    }

    fn is_leap(year: u64) -> bool {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    }
}
