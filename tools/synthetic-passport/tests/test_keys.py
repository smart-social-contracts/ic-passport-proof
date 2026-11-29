import hashlib
import math

import pytest

from synthetic_passport import ec, rsa
from synthetic_passport.drbg import Drbg


def test_drbg_is_deterministic_and_label_bound():
    assert Drbg("a").bytes(40) == Drbg("a").bytes(40)
    assert Drbg("a").bytes(40) != Drbg("b").bytes(40)
    source = Drbg("a")
    assert source.bytes(8) != source.bytes(8)
    assert Drbg("a").integer(13) < 1 << 13


def test_rsa_key_is_consistent_and_reproducible():
    key = rsa.generate(1024, 65537, Drbg("test key"))
    assert key.n.bit_length() == 1024 and key.size == 128
    assert key.e * key.d % math.lcm(key.p - 1, key.q - 1) == 1
    assert rsa.generate(1024, 65537, Drbg("test key")).n == key.n
    assert rsa.generate(1024, 65537, Drbg("other key")).n != key.n


def test_rsa_key_with_exponent_3():
    key = rsa.generate(1024, 3, Drbg("test key e3"))
    assert pow(pow(1234567, key.d, key.n), 3, key.n) == 1234567


def test_pkcs1_signature_opens_to_the_padded_digest():
    key = rsa.generate(1024, 65537, Drbg("test key"))
    block = pow(int.from_bytes(key.sign("sha256", b"message"), "big"), key.e, key.n).to_bytes(128, "big")
    assert block[:2] == b"\x00\x01" and set(block[2:76]) == {0xFF} and block[76] == 0
    # DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1)
    assert block[77:96].hex() == "3031300d060960864801650304020105000420"


def test_ecdsa_matches_rfc_6979():
    # RFC 6979, appendix A.2.5: P-256, SHA-256, message "sample". OpenSSL verifies signatures on both curves
    # in test_passport.py.
    key = ec.EcKey(ec.P256, 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721)
    assert key.x == 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    r, s = key.sign_rs("sha256", b"sample")
    assert r == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    assert s == 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8



@pytest.mark.parametrize(
    "curve", [ec.P256, ec.P384, ec.P521, ec.BRAINPOOL_P256R1, ec.BRAINPOOL_P384R1, ec.BRAINPOOL_P512R1]
)
def test_curve_constants_are_consistent(curve):
    x, y = curve.g
    assert (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0
    assert curve.multiply(curve.n, curve.g) is None
    assert curve.size == (curve.n.bit_length() + 7) // 8


def test_pss_signature_opens_to_the_encoded_message():
    key = rsa.generate(1024, 65537, Drbg("test key"), pss=True)
    signature = key.sign("sha256", b"message")
    assert signature == key.sign("sha256", b"message")
    block = pow(int.from_bytes(signature, "big"), key.e, key.n).to_bytes(128, "big")
    # RFC 8017, section 9.1.2: maskedDB || H || BC, with DB = zeros || 01 || salt
    masked, salted_hash = block[:95], block[95:127]
    assert block[127] == 0xBC and masked[0] < 0x80
    data_block = bytes(a ^ b for a, b in zip(masked, rsa._mgf1("sha256", salted_hash, 95)))
    data_block = bytes([data_block[0] & 0x7F]) + data_block[1:]
    assert data_block[:63] == bytes(62) + b"\x01"
    salt = data_block[63:]
    assert salted_hash == hashlib.sha256(bytes(8) + hashlib.sha256(b"message").digest() + salt).digest()


def test_plain_ecdsa_signature_is_r_then_s():
    key = ec.generate(ec.BRAINPOOL_P256R1, Drbg("test key"))
    r, s = key.sign_rs("sha1", b"challenge")
    assert key.sign_plain("sha1", b"challenge") == r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_explicit_curve_parameters_replace_the_curve_name():
    named = ec.generate(ec.P256, Drbg("test key"))
    explicit = ec.generate(ec.P256, Drbg("test key"), explicit=True)
    assert named.public_key_bytes() == explicit.public_key_bytes()
    assert bytes.fromhex("06082a8648ce3d030107") in named.public_key_info()
    assert bytes.fromhex("06082a8648ce3d030107") not in explicit.public_key_info()
    # the prime-field OID and the field prime itself
    assert bytes.fromhex("06072a8648ce3d0101") in explicit.public_key_info()
    assert ec.P256.p.to_bytes(32, "big") in explicit.public_key_info()
