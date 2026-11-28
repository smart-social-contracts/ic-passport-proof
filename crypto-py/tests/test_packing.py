import pytest

from ipp_crypto.packing import field31, lp, pack_be_31, pad


def test_pack_matches_noir(noir):
    assert pack_be_31(b"UTO") == noir["out"]["pack_3"]
    assert pack_be_31(pad(noir["in"]["dg1"], 95)) == noir["out"]["pack_95"]


def test_pack_puts_the_short_chunk_first_and_reverses():
    data = bytes(range(1, 34))  # 33 bytes: a 2-byte chunk, then a 31-byte chunk
    assert pack_be_31(data) == [int.from_bytes(data[2:], "big"), 0x0102]


def test_pad():
    assert pad(b"ab", 4) == b"ab\0\0"
    with pytest.raises(ValueError):
        pad(b"abcde", 4)


def test_field31_and_lp():
    assert field31(bytes(range(32))) == int.from_bytes(bytes(range(31)), "big")
    assert lp(b"abc") == b"\0\0\0\x03abc"
    with pytest.raises(ValueError):
        field31(b"short")
