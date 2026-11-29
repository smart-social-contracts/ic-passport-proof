import hashlib
import os

import pytest

from csca_update import snapshot, sources
from csca_update.errors import CscaUpdateError
from synthetic import Publisher, Workspace, csca, zipped


@pytest.fixture(autouse=True)
def no_waiting_between_attempts(monkeypatch):
    monkeypatch.setattr(sources, "RETRY_DELAY_SECONDS", 0)


def test_sources_are_loaded_with_their_pinned_anchor(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")])
    [source] = sources.load_sources(ws.sources_file())
    assert source.id == "A" and "Publisher CSCA A" in source.signer_ca.subject


def test_an_anchor_file_that_differs_from_the_pinned_fingerprint_is_refused(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")], pin="00" * 32)
    with pytest.raises(CscaUpdateError, match="pins 0000"):
        sources.load_sources(ws.sources_file())


def test_every_pinned_fingerprint_is_checked(tmp_path):
    publisher = Publisher("A")
    ws = Workspace(tmp_path)
    good = hashlib.sha256(publisher.csca_der).hexdigest()
    ws.add_source("A", publisher, [csca("FR")], fingerprints={"sha256": good, "sha1": "11" * 20})
    with pytest.raises(CscaUpdateError, match="sha1"):
        sources.load_sources(ws.sources_file())


def test_a_source_without_a_sha256_pin_is_refused(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")], fingerprints={"sha1": "11" * 20})
    with pytest.raises(CscaUpdateError, match="sha256 fingerprint must be pinned"):
        sources.load_sources(ws.sources_file())


def test_repeated_ids_or_urls_are_refused(tmp_path):
    ws = Workspace(tmp_path)
    entry = ws.add_source("A", Publisher("A"), [csca("FR")])
    ws.entries.append(dict(entry, url=entry["url"] + "2"))
    with pytest.raises(CscaUpdateError, match="duplicate id"):
        sources.load_sources(ws.sources_file())


def test_other_url_schemes_are_refused(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")])["url"] = "ftp://example.org/list.ml"
    with pytest.raises(CscaUpdateError, match="scheme 'ftp'"):
        sources.load_sources(ws.sources_file())


def test_a_missing_field_names_the_source(tmp_path):
    ws = Workspace(tmp_path)
    del ws.add_source("A", Publisher("A"), [csca("FR")])["label"]
    with pytest.raises(CscaUpdateError, match="entry A"):
        sources.load_sources(ws.sources_file())


def test_a_list_is_downloaded_and_a_zip_is_opened(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("PLAIN", Publisher("A"), [csca("FR")])
    ws.add_source("ZIP", Publisher("B"), [csca("DE")], zip_member="List_2026.ml")
    plain, in_zip = sources.load_sources(ws.sources_file())
    assert sources.download_master_list(plain) == (tmp_path / "lists" / "PLAIN").read_bytes()
    assert sources.download_master_list(in_zip).startswith(b"\x30")  # the CMS inside, not the zip


def test_a_zip_must_hold_exactly_one_matching_file(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("ZIP", Publisher("A"), [csca("FR")], zip_member="List.ml")
    [source] = sources.load_sources(ws.sources_file())
    (tmp_path / "lists" / "ZIP").write_bytes(zipped("readme.txt", b"no list here"))
    with pytest.raises(CscaUpdateError, match="expected one \\*.ml file"):
        sources.download_master_list(source)
    (tmp_path / "lists" / "ZIP").write_bytes(b"not a zip at all")
    with pytest.raises(CscaUpdateError, match="not a zip"):
        sources.download_master_list(source)


def test_a_download_that_fails_is_refused(tmp_path):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")])
    [source] = sources.load_sources(ws.sources_file())
    (tmp_path / "lists" / "A").unlink()
    with pytest.raises(CscaUpdateError, match="download failed after 3 attempts"):
        sources.download_master_list(source)


def test_an_oversized_download_is_refused(tmp_path, monkeypatch):
    ws = Workspace(tmp_path)
    ws.add_source("A", Publisher("A"), [csca("FR")])
    [source] = sources.load_sources(ws.sources_file())
    monkeypatch.setattr(sources, "MAX_BYTES", 100)
    with pytest.raises(CscaUpdateError, match="larger than 100 bytes"):
        sources.download_master_list(source)


def test_the_committed_sources_and_snapshot_load():
    # Offline check of what a pull request changes: the anchor files must match the fingerprints pinned beside them.
    tool_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    loaded = sources.load_sources(os.path.join(tool_dir, "sources.json"))
    assert [s.id for s in loaded] == ["DE-BSI", "IT-MININT", "NL-NPKD", "SE-POLISEN"]
    assert all(s.url.startswith("http") for s in loaded)
    assert [s.signer_ca.country for s in loaded] == ["DE", "IT", "NL", "SE"]
    snapshot.load(os.path.join(tool_dir, "current.json"))
