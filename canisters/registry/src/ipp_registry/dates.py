"""Calendar dates without `datetime` (a stub in the canister): proleptic Gregorian, H. Hinnant's algorithms."""
NS_PER_DAY = 86_400 * 1_000_000_000


def days_from_civil(y, m, d):
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def civil_from_days(z):
    z += 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    return y + (m <= 2), m, d


def utc_day(ns):
    """Days since 1970-01-01 of a time in nanoseconds."""
    return ns // NS_PER_DAY


def yyyymmdd_of_day(day):
    y, m, d = civil_from_days(day)
    return y * 10000 + m * 100 + d


def day_of_yyyymmdd(v):
    """Days since 1970-01-01 of a YYYYMMDD integer, or None if it is not a valid date in years 1900-9999."""
    y, md = divmod(v, 10000)
    m, d = divmod(md, 100)
    if not (1900 <= y <= 9999 and 1 <= m <= 12 and 1 <= d <= 31):
        return None
    day = days_from_civil(y, m, d)
    if civil_from_days(day) != (y, m, d):
        return None
    return day


_RFC3339_DIGITS = (0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18)


def valid_rfc3339_utc(s):
    """True for exactly YYYY-MM-DDTHH:MM:SSZ with a real date and time."""
    if not isinstance(s, str) or len(s) != 20:
        return False
    if s[4] != "-" or s[7] != "-" or s[10] != "T" or s[13] != ":" or s[16] != ":" or s[19] != "Z":
        return False
    if not all("0" <= s[i] <= "9" for i in _RFC3339_DIGITS):
        return False
    if day_of_yyyymmdd(int(s[0:4]) * 10000 + int(s[5:7]) * 100 + int(s[8:10])) is None:
        return False
    return int(s[11:13]) < 24 and int(s[14:16]) < 60 and int(s[17:19]) < 60
