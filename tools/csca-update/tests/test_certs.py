import os

import pytest

from csca_update.certs import Cert, verify_signature
from csca_update.errors import CscaUpdateError
from csca_update.times import parse_utc, utc
from synthetic import csca

ANCHORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "anchors")


def anchor(name):
    with open(os.path.join(ANCHORS, name), "rb") as f:
        return Cert(f.read())


def test_a_certificate_is_described():
    ec, rsa = Cert(csca("FR")), Cert(csca("DE", key_kind="rsa"))
    assert (ec.country, ec.key, ec.signature) == ("FR", "EC P-256", "ECDSA/sha256")
    assert (rsa.country, rsa.key, rsa.signature) == ("DE", "RSA 2048", "RSA/sha256")
    assert "CSCA FR" in ec.subject
    assert ec.not_before < ec.not_after and ec.valid_at(ec.not_before)


def test_a_lower_case_country_is_made_upper_case():
    assert Cert(csca("de")).country == "DE"


def test_two_certificates_with_the_same_key_have_different_fingerprints():
    one, two = Cert(csca("FR")), Cert(csca("FR"))
    assert one.sha256 != two.sha256


def test_garbage_is_not_a_certificate():
    for data in (b"", b"hello", bytes.fromhex("3003020101")):
        with pytest.raises(CscaUpdateError, match="unreadable certificate"):
            Cert(data)


def test_a_curve_written_out_in_full_is_recognised_by_its_parameters():
    # The German and Swedish CSCAs spell out brainpoolP512r1 instead of naming it, as most EC CSCAs do.
    de = anchor("DE-BSI.der")
    assert de.spki["algorithm"]["parameters"].name == "specified"
    assert de.key == "EC brainpoolP512r1"
    assert de.issued_by(de)  # self-signed: the key was loaded and the signature verified


def test_a_certificate_is_not_issued_by_an_unrelated_key():
    assert not anchor("DE-BSI.der").issued_by(anchor("SE-POLISEN.der"))
    assert not anchor("NL-NPKD.der").issued_by(anchor("DE-BSI.der"))


def test_rsa_pss_and_pkcs1_certificates_verify():
    assert anchor("IT-MININT.der").signature.startswith("RSA-PSS/sha512")
    assert anchor("IT-MININT.der").issued_by(anchor("IT-MININT.der"))
    assert anchor("NL-NPKD.der").issued_by(anchor("NL-NPKD.der"))


def test_a_signature_over_other_data_is_refused():
    cert = anchor("NL-NPKD.der")
    with pytest.raises(CscaUpdateError, match="does not verify"):
        verify_signature(cert.public_key(), cert.asn1["signature_algorithm"], None,
                         cert.asn1["signature_value"].native, b"other data")


def test_times_are_written_and_read_in_one_format():
    assert utc(parse_utc("2026-11-29T01:02:03Z")) == "2026-11-29T01:02:03Z"
    for bad in ("2026-11-29", "2026-11-29T01:02:03+01:00", "yesterday"):
        with pytest.raises(CscaUpdateError):
            parse_utc(bad)
