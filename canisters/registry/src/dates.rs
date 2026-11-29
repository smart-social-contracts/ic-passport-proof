//! Calendar dates: proleptic Gregorian, H. Hinnant's algorithms. Days are counted from 1970-01-01.
pub const NS_PER_DAY: u64 = 86_400 * 1_000_000_000;

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// Days since 1970-01-01 of a time in nanoseconds.
pub fn utc_day(ns: u64) -> i64 {
    (ns / NS_PER_DAY) as i64
}

/// Days since 1970-01-01 of a YYYYMMDD number, or None if it is not a real date in the years 1900-9999.
pub fn day_of_yyyymmdd(value: u64) -> Option<i64> {
    let (year, month, day) = ((value / 10_000) as i64, (value / 100 % 100) as i64, (value % 100) as i64);
    if !(1900..=9999).contains(&(value / 10_000)) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    (civil_from_days(days) == (year, month, day)).then_some(days)
}

/// True for exactly `YYYY-MM-DDTHH:MM:SSZ` with a real date and time.
pub fn valid_rfc3339_utc(text: &str) -> bool {
    let b = text.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<u64> {
        let digits = &b[range];
        digits.iter().all(u8::is_ascii_digit).then(|| digits.iter().fold(0, |n, d| n * 10 + u64::from(d - b'0')))
    };
    if b.len() != 20 || [b[4], b[7], b[10], b[13], b[16], b[19]] != *b"--T::Z" {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) =
        (number(0..4), number(5..7), number(8..10), number(11..13), number(14..16), number(17..19))
    else {
        return false;
    };
    day_of_yyyymmdd(year * 10_000 + month * 100 + day).is_some() && hour < 24 && minute < 60 && second < 60
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::registry_python;

    #[test]
    fn dates_match_the_python_registry() {
        let v = &registry_python()["dates"];
        for case in v["day_of_yyyymmdd"].as_array().unwrap() {
            assert_eq!(day_of_yyyymmdd(case[0].as_u64().unwrap()), case[1].as_i64(), "{case}");
        }
        for case in v["yyyymmdd_of_day"].as_array().unwrap() {
            let (y, m, d) = civil_from_days(case[0].as_i64().unwrap());
            assert_eq!(y * 10_000 + m * 100 + d, case[1].as_i64().unwrap(), "{case}");
        }
        for case in v["rfc3339"].as_array().unwrap() {
            assert_eq!(valid_rfc3339_utc(case[0].as_str().unwrap()), case[1].as_bool().unwrap(), "{case}");
        }
    }

    #[test]
    fn every_day_round_trips() {
        for days in (-25_567..200_000).step_by(37) {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(day_of_yyyymmdd((y * 10_000 + m * 100 + d) as u64), Some(days));
        }
        assert_eq!(utc_day(1_795_953_600_000_000_000), day_of_yyyymmdd(20261129).unwrap());
    }
}
