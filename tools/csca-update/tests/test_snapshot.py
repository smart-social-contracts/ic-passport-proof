import base64
import json

import pytest

from csca_update import snapshot
from csca_update.certs import Cert
from csca_update.errors import CscaUpdateError
from synthetic import csca


def entry(country="FR", source="https://example.org/list.ml"):
    return snapshot.Entry.of(Cert(csca(country)), source)


def proposal(add=(), remove=()):
    return {"format": "ipp-csca-proposal/1", "add": list(add), "remove": list(remove)}


def add_item(der, country, source="https://example.org/list.ml"):
    return {"der_b64": base64.b64encode(der).decode(), "country": country, "source": source}


def test_an_empty_snapshot_is_valid_json_and_round_trips(tmp_path):
    path = tmp_path / "current.json"
    path.write_text(snapshot.dumps({}))
    assert json.loads(path.read_text()) == {"format": "ipp-csca-snapshot/1", "certs": []}
    assert snapshot.load(path) == {}


def test_a_snapshot_round_trips_and_is_sorted_with_one_certificate_per_line(tmp_path):
    entries = {e.sha256: e for e in (entry("FR"), entry("DE"), entry("DE"))}
    text = snapshot.dumps(entries)
    path = tmp_path / "current.json"
    path.write_text(text)
    assert snapshot.load(path) == entries
    keys = [(c["country"], c["sha256"]) for c in json.loads(text)["certs"]]
    assert keys == sorted(keys)
    assert len(text.splitlines()) == 3 + 2  # opening line, one per certificate, closing line


def test_a_snapshot_in_another_format_is_refused(tmp_path):
    path = tmp_path / "current.json"
    path.write_text('{"format":"something-else/2","certs":[]}')
    with pytest.raises(CscaUpdateError, match="expected 'ipp-csca-snapshot/1'"):
        snapshot.load(path)


def test_a_missing_snapshot_is_refused(tmp_path):
    with pytest.raises(CscaUpdateError, match="cannot read snapshot"):
        snapshot.load(tmp_path / "nothing.json")


def test_applying_a_proposal_adds_and_removes():
    old = entry("FR")
    new_der = csca("DE")
    result = snapshot.apply_proposal({old.sha256: old}, proposal(
        add=[add_item(new_der, "DE")], remove=[{"cert_sha256": old.sha256, "reason": "expired"}]))
    assert [(e.country, e.source) for e in result.values()] == [("DE", "https://example.org/list.ml")]
    assert Cert(new_der).sha256 in result


def test_applying_does_not_change_the_snapshot_it_is_given():
    old = entry("FR")
    before = {old.sha256: old}
    snapshot.apply_proposal(before, proposal(remove=[{"cert_sha256": old.sha256, "reason": "expired"}]))
    assert list(before) == [old.sha256]


@pytest.mark.parametrize("bad,message", [
    (lambda e: proposal(remove=[{"cert_sha256": "00" * 32, "reason": "x"}]), "which is not in the snapshot"),
    (lambda e: proposal(add=[add_item(b"x", "FR")]), "unreadable certificate"),
    (lambda e: proposal(add=[{"der_b64": "not base64!", "country": "FR", "source": "s"}]), "not base64"),
    (lambda e: dict(proposal(), format="ipp-csca-proposal/2"), "format"),
])
def test_a_proposal_that_does_not_fit_is_refused(bad, message):
    with pytest.raises(CscaUpdateError, match=message):
        snapshot.apply_proposal({}, bad(None))


def test_a_proposal_whose_country_disagrees_with_the_certificate_is_refused():
    with pytest.raises(CscaUpdateError, match="says country DE, the certificate FR"):
        snapshot.apply_proposal({}, proposal(add=[add_item(csca("FR"), "DE")]))


def test_adding_a_certificate_that_is_already_there_is_refused():
    der = csca("FR")
    existing = snapshot.Entry.of(Cert(der), "s")
    with pytest.raises(CscaUpdateError, match="already in the snapshot"):
        snapshot.apply_proposal({existing.sha256: existing}, proposal(add=[add_item(der, "FR")]))
