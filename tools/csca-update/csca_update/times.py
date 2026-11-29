"""One time format everywhere: RFC 3339 in UTC with second precision, 2026-11-29T00:00:00Z."""
import datetime as dt

from .errors import CscaUpdateError


def utc(when):
    return when.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(text):
    try:
        return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise CscaUpdateError(f"not a UTC time like 2026-11-29T00:00:00Z: {text!r}") from None
