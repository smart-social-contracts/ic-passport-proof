import pytest

from synthetic_passport import mrz


def test_check_digits_of_the_icao_specimen():
    # ICAO 9303-4, appendix B: L898902C36UTO7408122F1204159ZE184226B<<<<<10
    assert mrz.check_digit("L898902C3") == "6"
    assert mrz.check_digit("740812") == "2"
    assert mrz.check_digit("120415") == "9"
    assert mrz.check_digit("ZE184226B<<<<<") == "1"
    assert mrz.check_digit("L898902C36" + "7408122" + "1204159" + "ZE184226B<<<<<1") == "0"


def test_td3_layout():
    text = mrz.td3("UTO", "SPECIMEN", "SYNTHETIC ALPHA", "X0000000A", "UTO", "900101", "F", "350101")
    assert text[:44] == "P<UTOSPECIMEN<<SYNTHETIC<ALPHA<<<<<<<<<<<<<<"
    assert text[44:] == "X0000000A1UTO9001011F3501014<<<<<<<<<<<<<<04"


def test_dg1_wraps_the_mrz():
    text = mrz.td3("UTO", "SPECIMEN", "SYNTHETIC ALPHA", "X0000000A", "UTO", "900101", "F", "350101")
    assert mrz.dg1(text) == bytes.fromhex("615b5f1f58") + text.encode("ascii")


def test_bad_input_is_rejected():
    with pytest.raises(ValueError):
        mrz.check_digit("ab")
    with pytest.raises(ValueError):
        mrz.td3("UTO", "SPECIMEN", "X", "TOO-SHORT", "UTO", "900101", "F", "350101")
