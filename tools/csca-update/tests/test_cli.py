"""The tool end to end, through the command line, on synthetic lists served from a temporary folder."""
import base64
import datetime as dt
import hashlib
import json
import zipfile

import pytest

from csca_update import proposal as proposal_module
from csca_update import snapshot, sources
from csca_update.certs import Cert
from csca_update.cli import main
from synthetic import SIGNED_AT, Publisher, Workspace, csca, master_list

CREATED_AT = "2026-11-29T00:00:00Z"
EMPTY_SNAPSHOT = '{"format":"ipp-csca-snapshot/1","certs":[]}\n'


def day(year, month, date):
    return dt.datetime(year, month, date, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def no_waiting_between_attempts(monkeypatch):
    monkeypatch.setattr(sources, "RETRY_DELAY_SECONDS", 0)


def propose_parts(tmp_path, ws, *, current=None, created_at=CREATED_AT, out="out", max_add=None):
    """Run `csca-update propose`; return (exit code, the proposal files as parsed JSON or None, diff text or None)."""
    if current is None:
        current = tmp_path / "empty.json"
        current.write_text(EMPTY_SNAPSHOT)
    args = ["propose", "--sources", str(ws.sources_file()), "--current", str(current), "--out-dir", str(tmp_path / out)]
    if created_at:
        args += ["--created-at", created_at]
    if max_add:
        args += ["--max-add", str(max_add)]
    code = main(args)
    files = sorted((tmp_path / out).glob("proposal*.json"))
    if not files:
        return code, None, None
    return code, [json.loads(f.read_text()) for f in files], (tmp_path / out / "diff.md").read_text()


def propose(tmp_path, ws, **options):
    """Like propose_parts for a run whose proposal fits one file: (exit code, that proposal, diff text)."""
    code, parts, diff = propose_parts(tmp_path, ws, **options)
    if parts is None:
        return code, None, None
    [proposal] = parts
    return code, proposal, diff


def two_lists(tmp_path):
    """List A (plain) with FR, DE and ES; list B (zipped) with the same DE and IT."""
    ws = Workspace(tmp_path)
    shared = csca("DE", tag="shared")
    ws.add_source("A", Publisher("A"), [csca("FR"), shared, csca("ES", key_kind="rsa")])
    ws.add_source("B", Publisher("B"), [shared, csca("IT")], zip_member="B.ml")
    return ws


def snapshot_file(path, entries):
    path.write_text(snapshot.dumps({e.sha256: e for e in entries}))
    return path


def test_lists_are_merged_and_each_certificate_is_added_once(tmp_path):
    code, proposal, diff = propose(tmp_path, two_lists(tmp_path))

    assert code == 0
    assert list(proposal) == ["format", "created_at", "sources", "add", "remove"]
    assert proposal["format"] == "ipp-csca-proposal/1" and proposal["created_at"] == CREATED_AT
    assert proposal["remove"] == []
    assert [a["country"] for a in proposal["add"]] == ["DE", "ES", "FR", "IT"]
    assert all(list(a) == ["der_b64", "country", "source"] for a in proposal["add"])
    assert all(Cert(base64.b64decode(a["der_b64"])).country == a["country"] for a in proposal["add"])
    # The shared certificate is listed under the first list by id; the others under their own.
    url_a, url_b = (tmp_path / "lists" / "A").as_uri(), (tmp_path / "lists" / "B").as_uri()
    assert [a["source"] for a in proposal["add"]] == [url_a, url_a, url_a, url_b]
    assert "### DE (1)" in diff and "| A, B |" in diff  # the diff says which lists carry it


def test_sources_hold_the_hash_of_the_verified_list_and_its_signer(tmp_path):
    _, proposal, _ = propose(tmp_path, two_lists(tmp_path))
    plain, in_zip = proposal["sources"]
    assert [plain["url"], in_zip["url"]] == sorted([plain["url"], in_zip["url"]])
    assert all(list(s) == ["url", "sha256", "signer_subject"] for s in proposal["sources"])
    assert plain["sha256"] == hashlib.sha256((tmp_path / "lists" / "A").read_bytes()).hexdigest()
    assert "Master List Signer A" in plain["signer_subject"]
    with zipfile.ZipFile(tmp_path / "lists" / "B") as z:  # for a zip it is the list inside, not the zip
        assert in_zip["sha256"] == hashlib.sha256(z.read("B.ml")).hexdigest()


def test_the_output_is_sorted_and_identical_on_every_run(tmp_path):
    ws = two_lists(tmp_path)
    propose(tmp_path, ws, out="first")
    ws.entries.reverse()  # the order in sources.json does not matter
    propose(tmp_path, ws, out="second")
    for name in ("proposal-001.json", "diff.md"):
        assert (tmp_path / "first" / name).read_bytes() == (tmp_path / "second" / name).read_bytes()
    add = json.loads((tmp_path / "first" / "proposal-001.json").read_text())["add"]
    keys = [(a["country"], hashlib.sha256(base64.b64decode(a["der_b64"])).hexdigest()) for a in add]
    assert keys == sorted(keys)


def test_the_order_of_entries_inside_a_list_does_not_change_what_is_added(tmp_path):
    certs = [csca("FR"), csca("DE"), csca("IT")]
    forward, backward = Workspace(tmp_path / "x"), Workspace(tmp_path / "y")
    forward.add_source("A", Publisher("A"), certs)
    backward.add_source("A", Publisher("A"), certs[::-1])
    certs_forward = [a["der_b64"] for a in propose(tmp_path, forward, out="p1")[1]["add"]]
    certs_backward = [a["der_b64"] for a in propose(tmp_path, backward, out="p2")[1]["add"]]
    assert certs_forward == certs_backward and len(certs_forward) == 3


def test_an_expired_certificate_is_not_added_and_is_reported(tmp_path):
    expired = csca("BE", not_after=day(2026, 9, 22))
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR"), expired])
    _, proposal, diff = propose(tmp_path, ws)
    assert [a["country"] for a in proposal["add"]] == ["FR"]
    expired_section = diff.split("## Expired certificates found in the lists (not added)")[1]
    assert hashlib.sha256(expired).hexdigest() in expired_section and "2026-09-22" in expired_section


def test_an_rsa_csca_with_an_exponent_other_than_3_or_65537_is_refused_and_reported(tmp_path):
    e17 = csca("NL", key_kind="rsa-e17")
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR"), csca("ES", key_kind="rsa"), csca("KR", key_kind="rsa-e3"), e17])
    code, proposal, diff = propose(tmp_path, ws)
    assert code == 0
    assert sorted(a["country"] for a in proposal["add"]) == ["ES", "FR", "KR"]
    refused = diff.split("## Refused: RSA exponent not 3 or 65537")[1].split("\n## ")[0]
    assert hashlib.sha256(e17).hexdigest() in refused and "| 17 |" in refused
    assert "| Refused: RSA exponent not 3 or 65537 (not added) | 1 |" in diff


def test_a_certificate_counts_as_expired_on_the_creation_date_given(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR", not_after=day(2026, 12, 15))])
    assert len(propose(tmp_path, ws, created_at="2026-12-14T00:00:00Z", out="before")[1]["add"]) == 1
    assert len(propose(tmp_path, ws, created_at="2026-12-16T00:00:00Z", out="after")[1]["add"]) == 0


def test_without_a_date_the_latest_signing_date_of_the_lists_is_used(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")], signed_at=SIGNED_AT)
    ws.add_source("B", Publisher("B"), [csca("DE")], signed_at=SIGNED_AT + dt.timedelta(days=3, hours=1))
    assert propose(tmp_path, ws, created_at=None)[1]["created_at"] == "2026-11-04T13:00:00Z"


def test_one_refused_list_stops_the_run_and_nothing_is_written(tmp_path, capsys):
    ws = two_lists(tmp_path)
    ws.add_source("C", Publisher("C"), [csca("NL")], break_signature=True)
    ws.add_source("D", Publisher("D"), [csca("SE")], signed_payload=b"other")
    code, proposal, _ = propose(tmp_path, ws)
    err = capsys.readouterr().err
    assert code == 1 and proposal is None and not (tmp_path / "out" / "diff.md").exists()
    assert "C: list signature: signature does not verify" in err and "D: the list content does not match" in err
    assert "A:" not in err and "B:" not in err  # the good lists are not blamed


def test_a_list_signed_by_the_wrong_publisher_stops_the_run(tmp_path, capsys):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")])
    ws.add_source("B", Publisher("B"), [csca("DE")])
    # B's file is replaced by a list that is validly signed, but by somebody else than the pinned CSCA.
    (tmp_path / "lists" / "B").write_bytes(master_list(Publisher("Impostor"), [csca("XX", tag="planted")]))
    code, proposal, _ = propose(tmp_path, ws)
    assert code == 1 and proposal is None
    assert "B: the signer 'Common Name: Master List Signer Impostor" in capsys.readouterr().err


def test_an_unreachable_list_stops_the_run(tmp_path, capsys):
    ws = two_lists(tmp_path)
    (tmp_path / "lists" / "B").unlink()
    assert propose(tmp_path, ws)[0] == 1
    assert "B: " in capsys.readouterr().err


def test_a_pinned_fingerprint_that_does_not_match_stops_the_run(tmp_path, capsys):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")], pin="ab" * 32)
    assert propose(tmp_path, ws)[0] == 1
    assert "pins abab" in capsys.readouterr().err


def test_changes_against_the_current_set(tmp_path):
    fr, de, es = csca("FR"), csca("DE"), csca("ES")
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [de, es])
    url = (tmp_path / "lists" / "A").as_uri()
    by_hand = "manual: from a national website"
    current = snapshot_file(tmp_path / "current.json", [
        snapshot.Entry.of(Cert(fr), url),                                          # the list dropped it: removed
        snapshot.Entry.of(Cert(de), url),                                          # still listed: kept
        snapshot.Entry.of(Cert(csca("US", tag="by hand")), by_hand),               # not from a list: kept
        snapshot.Entry.of(Cert(csca("GB", not_after=day(2026, 11, 1))), by_hand),  # expired: removed, any source
    ])

    code, proposal, diff = propose(tmp_path, ws, current=current)

    assert code == 0
    assert [a["country"] for a in proposal["add"]] == ["ES"]
    removed = {r["cert_sha256"]: r["reason"] for r in proposal["remove"]}
    assert sorted(removed.values()) == ["expired on 2026-11-01", "no longer in any source list"]
    assert removed[Cert(fr).sha256] == "no longer in any source list"
    assert [r["cert_sha256"] for r in proposal["remove"]] == sorted(removed)
    assert "## Removals" in diff and "| expired on 2026-11-01 |" in diff


def test_after_recording_an_applied_proposal_the_next_one_is_empty(tmp_path):
    ws = two_lists(tmp_path)
    propose(tmp_path, ws)
    current = tmp_path / "current.json"
    current.write_text(EMPTY_SNAPSHOT)
    assert main(["record-applied", str(tmp_path / "out" / "proposal-001.json"), "--current", str(current)]) == 0
    assert len(snapshot.load(current)) == 4

    _, again, diff = propose(tmp_path, ws, current=current, out="again")
    assert again["add"] == [] and again["remove"] == []
    assert "No change" in diff and "## Proposal files" not in diff


def test_recording_the_same_proposal_twice_is_refused(tmp_path, capsys):
    propose(tmp_path, two_lists(tmp_path))
    current = tmp_path / "current.json"
    current.write_text(EMPTY_SNAPSHOT)
    proposal = str(tmp_path / "out" / "proposal-001.json")
    assert main(["record-applied", proposal, "--current", str(current)]) == 0
    assert main(["record-applied", proposal, "--current", str(current)]) == 1
    assert "already in the snapshot" in capsys.readouterr().err


def test_the_diff_has_the_credit_lines_and_shows_which_lists_carry_each_signer_ca(tmp_path):
    ws = Workspace(tmp_path)
    a = Publisher("A")
    ws.add_source("A", a, [csca("FR")])["attribution"] = "Test credit line for list A."
    ws.add_source("B", Publisher("B"), [csca("DE")])
    ws.add_source("C", Publisher("C"), [a.csca_der, csca("GR")])  # C carries A's CSCA, which corroborates A
    _, _, diff = propose(tmp_path, ws)
    assert "Credits:" in diff and "- Test list A: Test credit line for list A." in diff
    row = {line.split("|")[1].strip(): line for line in diff.splitlines() if line.startswith("| ") and "`" in line}
    assert row["A"].rstrip().endswith("| C |") and row["B"].rstrip().endswith("| **none** |")


def test_a_creation_time_that_is_not_utc_rfc_3339_is_rejected(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main(["propose", "--out-dir", str(tmp_path), "--created-at", "2026-11-29"])
    assert "not a UTC time" in capsys.readouterr().err


def seven_certificates_in_one_list(tmp_path):
    ws = Workspace(tmp_path)
    certs = [csca(country, tag=str(n)) for n, country in enumerate(["FR", "FR", "DE", "ES", "IT", "NL", "SE"])]
    ws.add_source("A", Publisher("A"), certs)
    return ws


def test_a_large_proposal_is_split_into_parts_that_each_stand_alone(tmp_path):
    ws = seven_certificates_in_one_list(tmp_path)
    url = (tmp_path / "lists" / "A").as_uri()
    gone = [snapshot.Entry.of(Cert(csca("US", tag=f"gone{n}")), url) for n in range(2)]  # the list dropped them
    current = snapshot_file(tmp_path / "current.json", gone)

    code, parts, diff = propose_parts(tmp_path, ws, current=current, max_add=3)

    assert code == 0 and [len(p["add"]) for p in parts] == [3, 3, 1]
    assert sorted(f.name for f in (tmp_path / "out").iterdir()) == [
        "diff.md", "proposal-001.json", "proposal-002.json", "proposal-003.json"]
    assert all(list(p) == ["format", "created_at", "sources", "add", "remove"] for p in parts)
    assert all(p["format"] == "ipp-csca-proposal/1" for p in parts)
    assert all(p["created_at"] == parts[0]["created_at"] and p["sources"] == parts[0]["sources"] for p in parts)
    assert [len(p["remove"]) for p in parts] == [2, 0, 0]  # the removals are in the first part
    added = [(a["country"], hashlib.sha256(base64.b64decode(a["der_b64"])).hexdigest())
             for p in parts for a in p["add"]]
    assert added == sorted(added) and len(set(added)) == 7  # in order across the parts, none twice
    whole = propose_parts(tmp_path, ws, current=current, out="whole")[1]
    assert [a for p in parts for a in p["add"]] == whole[0]["add"]
    assert "## Proposal files" in diff and "| proposal-003.json | 1 | 0 | SE to SE |" in diff


def test_the_default_is_150_certificates_per_part(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR", tag=str(n)) for n in range(151)])
    _, parts, _ = propose_parts(tmp_path, ws)
    assert [len(p["add"]) for p in parts] == [150, 1]


def test_the_parts_are_identical_on_every_run(tmp_path):
    ws = seven_certificates_in_one_list(tmp_path)
    propose_parts(tmp_path, ws, out="first", max_add=2)
    propose_parts(tmp_path, ws, out="second", max_add=2)
    names = sorted(f.name for f in (tmp_path / "first").iterdir())
    assert names == sorted(f.name for f in (tmp_path / "second").iterdir()) and len(names) == 5
    for name in names:
        assert (tmp_path / "first" / name).read_bytes() == (tmp_path / "second" / name).read_bytes()


def test_a_part_that_would_be_too_large_is_refused_and_nothing_is_written(tmp_path, monkeypatch, capsys):
    ws = seven_certificates_in_one_list(tmp_path)
    monkeypatch.setattr(proposal_module, "MAX_PART_BYTES", 3000)
    assert propose_parts(tmp_path, ws, max_add=7)[0] == 1
    assert "use a smaller --max-add" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
    code, parts, _ = propose_parts(tmp_path, ws, max_add=2)
    assert code == 0 and len(parts) == 4


def test_the_output_folder_must_not_hold_proposal_files_already(tmp_path, capsys):
    ws = seven_certificates_in_one_list(tmp_path)
    assert propose_parts(tmp_path, ws, max_add=2)[0] == 0
    assert propose_parts(tmp_path, ws, max_add=5)[0] == 1  # a fewer-part run would leave proposal-003.json behind
    assert "use an empty --out-dir" in capsys.readouterr().err
    assert len(list((tmp_path / "out").glob("proposal-*.json"))) == 4


@pytest.mark.parametrize("value", ["0", "-1", "many"])
def test_max_add_must_be_a_positive_number(tmp_path, value, capsys):
    with pytest.raises(SystemExit):
        main(["propose", "--out-dir", str(tmp_path), "--max-add", value])
    assert "--max-add" in capsys.readouterr().err


def test_record_applied_takes_all_the_parts(tmp_path):
    ws = seven_certificates_in_one_list(tmp_path)
    propose_parts(tmp_path, ws, max_add=3)
    current = tmp_path / "current.json"
    current.write_text(EMPTY_SNAPSHOT)
    files = [str(tmp_path / "out" / f"proposal-00{n}.json") for n in (1, 2, 3)]

    assert main(["record-applied", *files, "--current", str(current)]) == 0
    assert len(snapshot.load(current)) == 7
    _, again, _ = propose(tmp_path, ws, current=current, out="again")
    assert again["add"] == [] and again["remove"] == []


def test_record_applied_changes_nothing_if_one_part_does_not_fit(tmp_path, capsys):
    ws = seven_certificates_in_one_list(tmp_path)
    propose_parts(tmp_path, ws, max_add=3)
    current = tmp_path / "current.json"
    current.write_text(EMPTY_SNAPSHOT)
    first, second = (str(tmp_path / "out" / f"proposal-00{n}.json") for n in (1, 2))

    assert main(["record-applied", first, second, first, "--current", str(current)]) == 1
    err = capsys.readouterr().err
    assert f"{first}: " in err and "already in the snapshot" in err
    assert current.read_text() == EMPTY_SNAPSHOT
    assert main(["record-applied", str(tmp_path / "missing.json"), "--current", str(current)]) == 1
