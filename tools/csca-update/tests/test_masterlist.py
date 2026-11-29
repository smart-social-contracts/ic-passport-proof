import datetime as dt

import pytest

from csca_update.certs import Cert
from csca_update.errors import CscaUpdateError
from csca_update.masterlist import verify_master_list
from synthetic import LONG_AGO, SIGNED_AT, Publisher, csca, master_list


def anchor(publisher):
    return Cert(publisher.csca_der)


@pytest.mark.parametrize("signer_kind,sid", [("ec", "issuer"), ("ec", "ski"), ("rsa", "issuer")])
def test_a_good_list_is_verified(signer_kind, sid):
    publisher = Publisher("A", signer_kind=signer_kind)
    certs = [csca("FR"), csca("DE")]
    result = verify_master_list(master_list(publisher, certs, sid=sid), anchor(publisher))
    assert sorted(c.country for c in result.certs) == ["DE", "FR"]
    assert result.signed_at == SIGNED_AT
    assert "Master List Signer A" in result.signer_subject
    assert result.entries == 2 and result.unreadable == []


def test_a_repeated_certificate_is_counted_once():
    publisher = Publisher("A")
    fr = csca("FR")
    result = verify_master_list(master_list(publisher, [fr, csca("DE"), fr]), anchor(publisher))
    assert result.entries == 3
    assert len(result.certs) == 2


def test_an_unreadable_entry_is_reported_and_does_not_stop_the_list():
    publisher = Publisher("A")
    junk = bytes.fromhex("3003020101")  # a SEQUENCE holding one INTEGER, not a certificate
    result = verify_master_list(master_list(publisher, [csca("FR"), junk]), anchor(publisher))
    assert [c.country for c in result.certs] == ["FR"]
    assert len(result.unreadable) == 1 and "unreadable certificate" in result.unreadable[0][1]


def test_a_list_signed_by_another_publisher_is_refused():
    pinned, other = Publisher("A"), Publisher("B")
    with pytest.raises(CscaUpdateError, match="not issued by the pinned CSCA"):
        verify_master_list(master_list(other, [csca("FR")]), anchor(pinned))


def test_a_broken_signature_is_refused():
    publisher = Publisher("A")
    with pytest.raises(CscaUpdateError, match="list signature: signature does not verify"):
        verify_master_list(master_list(publisher, [csca("FR")], break_signature=True), anchor(publisher))


def test_content_that_does_not_match_the_signed_digest_is_refused():
    publisher = Publisher("A")
    data = master_list(publisher, [csca("FR")], signed_payload=b"something else")
    with pytest.raises(CscaUpdateError, match="does not match its signed digest"):
        verify_master_list(data, anchor(publisher))


def test_a_signer_that_expired_before_signing_is_refused():
    publisher = Publisher("A", signer_not_after=dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc))
    with pytest.raises(CscaUpdateError, match="not valid when the list was signed"):
        verify_master_list(master_list(publisher, [csca("FR")]), anchor(publisher))


def test_a_list_signed_before_the_signer_existed_is_refused():
    publisher = Publisher("A")
    data = master_list(publisher, [csca("FR")], signed_at=LONG_AGO - dt.timedelta(days=30))
    with pytest.raises(CscaUpdateError, match="not valid when the list was signed"):
        verify_master_list(data, anchor(publisher))


def test_a_signer_not_marked_for_master_lists_is_refused():
    # A document signer of the same CSCA must not be able to publish a master list.
    publisher = Publisher("A", signer_eku="1.3.6.1.5.5.7.3.1")
    with pytest.raises(CscaUpdateError, match="not marked for signing master lists"):
        verify_master_list(master_list(publisher, [csca("FR")]), anchor(publisher))


def test_a_signer_without_any_extended_key_usage_is_refused():
    publisher = Publisher("A", signer_eku=None)
    with pytest.raises(CscaUpdateError, match="not marked for signing master lists"):
        verify_master_list(master_list(publisher, [csca("FR")]), anchor(publisher))


def test_sha1_signatures_are_refused():
    publisher = Publisher("A")
    with pytest.raises(CscaUpdateError, match="sha1 is not accepted"):
        verify_master_list(master_list(publisher, [csca("FR")], digest="sha1"), anchor(publisher))


def test_another_content_type_is_refused():
    publisher = Publisher("A")
    with pytest.raises(CscaUpdateError, match="not an ICAO master list"):
        verify_master_list(master_list(publisher, [csca("FR")], content_type="1.2.3.4"), anchor(publisher))


@pytest.mark.parametrize("data", [b"", b"not a CMS file", b"\x30\x03\x02\x01\x01"])
def test_garbage_is_refused_without_a_crash(data):
    with pytest.raises(CscaUpdateError):
        verify_master_list(data, anchor(Publisher("A")))
