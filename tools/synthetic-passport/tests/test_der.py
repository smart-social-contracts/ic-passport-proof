from synthetic_passport import der
from synthetic_passport.hashes import OIDS


def test_lengths():
    assert der.length(0x7F) == b"\x7f"
    assert der.length(0x80) == b"\x81\x80"
    assert der.length(0x1234) == b"\x82\x12\x34"


def test_integers_stay_non_negative():
    assert der.integer(0) == b"\x02\x01\x00"
    assert der.integer(0x7F) == b"\x02\x01\x7f"
    assert der.integer(0x80) == b"\x02\x02\x00\x80"
    assert der.integer(65537) == b"\x02\x03\x01\x00\x01"


def test_object_identifiers():
    assert der.oid(OIDS["sha256"]).hex() == "0609608648016503040201"
    assert der.oid("1.2.840.113549.1.1.1").hex() == "06092a864886f70d010101"
    assert der.oid("2.23.136.1.1.1").hex() == "0606678108010101"


def test_set_of_sorts_its_elements():
    assert der.set_of(b"\x04\x01\x02", b"\x04\x01\x01") == b"\x31\x06\x04\x01\x01\x04\x01\x02"


def test_times_switch_format_in_2050():
    assert der.time(der.utc(2049, 12, 31)) == b"\x17\x0d491231000000Z"
    assert der.time(der.utc(2050, 1, 1)) == b"\x18\x0f20500101000000Z"


def test_context_tags():
    assert der.implicit(0, der.set_of(b"\x05\x00"), constructed=True) == b"\xa0\x02\x05\x00"
    assert der.explicit(3, der.null()) == b"\xa3\x02\x05\x00"
