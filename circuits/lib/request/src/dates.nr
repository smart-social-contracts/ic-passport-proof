// Dates of the MRZ against the date of the request. An MRZ date is YYMMDD without a century; `current_date`
// is the public input YYYYMMDD, which the registry checks against its own clock.

/// Documents are valid for 10 years in general; this leaves room for longer ones.
global MAX_VALIDITY_YEARS: u32 = 30;

fn two_digits(tens: u8, ones: u8) -> u32 {
    assert(
        (tens >= 48) & (tens <= 57) & (ones >= 48) & (ones <= 57),
        "The MRZ date is not numeric",
    );
    ((tens - 48) as u32) * 10 + (ones - 48) as u32
}

/// MMDD as a number. A month or day of 00 would count as the earliest date of its year or month and let an
/// age check pass too early, so a date without a real month and day gets no answer at all.
fn month_and_day(date: [u8; 6]) -> u32 {
    let month = two_digits(date[2], date[3]);
    let day = two_digits(date[4], date[5]);
    assert((month >= 1) & (month <= 12), "The MRZ date has no such month");
    assert((day >= 1) & (day <= 31), "The MRZ date has no such day");
    month * 100 + day
}

/// Completed years between the MRZ date of birth and `current_date`.
///
/// A birth date is not in the future, so the year is the latest one that fits. Someone over 100 is therefore
/// taken to be 100 years younger: an age check can fail for them, it cannot wrongly pass.
pub fn age_on(date_of_birth: [u8; 6], current_date: u32) -> u32 {
    let current_year = current_date / 10000;
    let birthday = month_and_day(date_of_birth);
    let mut year = (current_year / 100) * 100 + two_digits(date_of_birth[0], date_of_birth[1]);
    if year * 10000 + birthday > current_date {
        year -= 100;
    }
    let mut age = current_year - year;
    if current_date % 10000 < birthday {
        age -= 1;
    }
    age
}

/// The MRZ date of expiry as YYYYMMDD.
///
/// The year is the one within MAX_VALIDITY_YEARS after the current year, or else the closest one before.
pub fn expiry_date(date_of_expiry: [u8; 6], current_date: u32) -> u32 {
    let current_year = current_date / 10000;
    let mut year = (current_year / 100) * 100 + two_digits(date_of_expiry[0], date_of_expiry[1]);
    if year > current_year + MAX_VALIDITY_YEARS {
        year -= 100;
    } else if year + (100 - MAX_VALIDITY_YEARS) < current_year {
        year += 100;
    }
    year * 10000 + month_and_day(date_of_expiry)
}
