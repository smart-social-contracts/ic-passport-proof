"""Issuing-state codes for CSCA leaves: ipp_crypto.countries.issuing_state, plus one test-only issuer.

Utopia ("UT" -> "UTO") is the specimen state of ICAO Doc 9303, for synthetic test passports. A registry in test
mode accepts it even where the vendored ipp_crypto does not know it yet. (Synthetic sources stay test-mode only.)
"""
from ipp_crypto import countries as _countries

TEST_ONLY = {"UT": "UTO"}


def mrz_country(c, test_mode=False):
    """The three-letter code for certificate country `c`, or None if unknown."""
    try:
        return _countries.issuing_state(c)
    except ValueError:
        pass
    if test_mode and c in TEST_ONLY:
        return TEST_ONLY[c]
    return None
