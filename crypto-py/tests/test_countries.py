import pytest

from ipp_crypto import countries, csca

# The certificate countries of the 713 CSCA certificates in docs/phase0/coverage-csca.csv (four master lists,
# 28 Nov 2026): 135 states, the EU, the UN and the Order of Malta.
MASTER_LIST_COUNTRIES = """
AD AE AG AL AO AR AT AU AZ BA BB BD BE BG BH BJ BM BR BS BW BY BZ CA CH CI CL CM CN CO CR CY CZ DE DK DM DO DZ EC
EE EG ES ET EU FI FR GB GE GH GM GR HR HU ID IE IL IN IQ IR IS IT JM JO JP KE KG KN KP KR KS KW KZ LB LI LT LU LV
MA MC MD ME MK MN MT MV MX MY MZ NA NG NL NO NP NZ OM PA PE PH PK PL PS PT PY QA RO RS RU RW SA SC SD SE SG SI SK
SL SM SN SY TG TH TJ TL TM TR TW TZ UA UG UN US UY UZ VA VC VN XO YE ZW
""".split()


@pytest.mark.parametrize(
    "certificate_country, code",
    [
        ("FR", "FRA"),
        ("GB", "GBR"),
        ("US", "USA"),
        ("CH", "CHE"),
        ("TW", "TWN"),
        ("BM", "BMU"),
        ("DE", "DEU"),  # the MRZ says "D<<"; the circuits compare "DEU"
        ("EU", "EUE"),
        ("UN", "UNO"),
        ("XO", "XOM"),
        ("KS", "RKS"),
        ("XK", "RKS"),
    ],
)
def test_issuing_state(certificate_country, code):
    assert countries.issuing_state(certificate_country) == code


def test_iso_table_is_complete_and_well_formed():
    table = countries._ISO_3166
    assert len(table) == 249
    assert len(set(table.values())) == 249
    for alpha2, alpha3 in table.items():
        assert len(alpha2) == 2 and alpha2.isupper()
        countries.check_state_code(alpha3)


def test_every_certificate_country_of_the_measured_master_lists_is_known():
    assert len(set(MASTER_LIST_COUNTRIES)) == 138
    codes = {countries.issuing_state(certificate_country) for certificate_country in MASTER_LIST_COUNTRIES}
    assert len(codes) == 138


@pytest.mark.parametrize("unknown", ["ZZ", "de", "DEU", "", "D<"])
def test_unknown_certificate_countries_are_rejected(unknown):
    with pytest.raises(ValueError):
        countries.issuing_state(unknown)


def test_state_from_mrz():
    assert countries.state_from_mrz("D<<") == "DEU"
    assert countries.state_from_mrz("UTO") == "UTO"
    assert countries.state_from_mrz("GBD") == "GBD"
    for malformed in ("D<", "F<<", "fra", "FRAN", "<<<"):
        with pytest.raises(ValueError):
            countries.state_from_mrz(malformed)


def test_a_leaf_takes_only_the_form_the_circuits_compare():
    key = bytes([1]) * 96
    assert csca.csca_leaf("DEU", key, 2051222400, 7) != csca.csca_leaf("FRA", key, 2051222400, 7)
    for malformed in ("D<<", "de", "DE", "DEUT"):
        with pytest.raises(ValueError):
            csca.csca_leaf(malformed, key, 2051222400, 7)
