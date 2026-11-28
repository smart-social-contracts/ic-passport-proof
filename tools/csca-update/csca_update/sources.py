"""The configured master lists (sources.json): what to download, and which CSCA must have issued each list's signer."""
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass

from .certs import Cert
from .errors import CscaUpdateError

MAX_BYTES = 32 * 1024 * 1024        # per download and per unzipped list; the real lists are 0.5 to 1 MB
ATTEMPTS = 3
RETRY_DELAY_SECONDS = 5
TIMEOUT_SECONDS = 60
# file: is for the tests, which serve synthetic lists from a temporary folder.
SCHEMES = ("http", "https", "file")
USER_AGENT = "csca-update (+https://github.com/smart-social-contracts/ic-passport-proof)"


@dataclass(frozen=True)
class Source:
    id: str
    label: str
    url: str
    signer_ca: Cert                  # the publisher's CSCA that must have issued the list's signer certificate
    zip_member_suffix: str = ""     # set if the download is a zip holding the list; the member's name ends like this
    attribution: str = ""           # licence credit to print in the diff


def load_sources(path):
    """Read sources.json. Anchor files are found next to it; each must match the fingerprints pinned for it."""
    try:
        with open(path, encoding="utf8") as f:
            raw = json.load(f)["sources"]
    except (OSError, ValueError, KeyError) as e:
        raise CscaUpdateError(f"cannot read {path}: {e}") from e
    sources = [_parse_source(entry, os.path.dirname(os.path.abspath(path))) for entry in raw]
    for field in ("id", "url"):
        values = [getattr(s, field) for s in sources]
        if len(set(values)) != len(values):
            raise CscaUpdateError(f"sources.json: duplicate {field}")
    return sources


def _parse_source(entry, base_dir):
    try:
        ca = entry["signer_ca"]
        with open(os.path.join(base_dir, ca["file"]), "rb") as f:
            der = f.read()
        _check_pins(entry["id"], der, ca["fingerprints"])
        scheme = entry["url"].split(":", 1)[0]
        if scheme not in SCHEMES:
            raise CscaUpdateError(f"{entry['id']}: url scheme {scheme!r} is not one of {', '.join(SCHEMES)}")
        return Source(id=entry["id"], label=entry["label"], url=entry["url"], signer_ca=Cert(der),
                      zip_member_suffix=entry.get("zip_member_suffix", ""), attribution=entry.get("attribution", ""))
    except (OSError, KeyError) as e:
        raise CscaUpdateError(f"sources.json entry {entry.get('id', '?')}: {e!r}") from e


def _check_pins(source_id, der, fingerprints):
    """Refuse an anchor file whose fingerprint differs from the one pinned in sources.json."""
    if "sha256" not in fingerprints:
        raise CscaUpdateError(f"{source_id}: a sha256 fingerprint must be pinned for the signer CSCA")
    for algorithm, expected in fingerprints.items():
        actual = hashlib.new(algorithm, der).hexdigest()
        if actual != expected.replace(":", "").lower():
            raise CscaUpdateError(f"{source_id}: the signer CSCA file has {algorithm} {actual}, "
                                  f"but sources.json pins {expected}")


def download_master_list(source):
    """Fetch the list file of a source (unzipping it if needed) and return its bytes."""
    data = _fetch(source.url)
    if source.zip_member_suffix:
        data = _unzip(data, source.zip_member_suffix)
    return data


def _fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last = None
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(RETRY_DELAY_SECONDS)
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                data = response.read(MAX_BYTES + 1)
        except (urllib.error.URLError, OSError) as e:  # URLError, HTTPError, timeouts and resets
            last = e
            continue
        if len(data) > MAX_BYTES:
            raise CscaUpdateError(f"{url}: download is larger than {MAX_BYTES} bytes")
        return data
    raise CscaUpdateError(f"{url}: download failed after {ATTEMPTS} attempts: {last}")


def _unzip(data, suffix):
    """The one member whose name ends with `suffix`, read in memory (nothing is written to disk)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [m for m in archive.infolist() if m.filename.endswith(suffix) and not m.is_dir()]
            if len(members) != 1:
                raise CscaUpdateError(f"expected one *{suffix} file in the zip, found {len(members)}")
            if members[0].file_size > MAX_BYTES:
                raise CscaUpdateError(f"{members[0].filename} is larger than {MAX_BYTES} bytes")
            return archive.read(members[0])
    except zipfile.BadZipFile as e:
        raise CscaUpdateError(f"not a zip file: {e}") from e
