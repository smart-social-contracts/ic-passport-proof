"""The current trust-anchor set, as a committed snapshot (current.json) of what the registry holds.

Until the registry canister can list its anchors, the snapshot is updated by hand after a controller applies the
proposal files: `csca-update record-applied proposal-*.json`. It stores a description of each certificate, not the DER.
"""
import base64
import binascii
import json
from dataclasses import dataclass

from .certs import Cert
from .errors import CscaUpdateError
from .times import parse_utc, utc

FORMAT = "ipp-csca-snapshot/1"
PROPOSAL_FORMAT = "ipp-csca-proposal/1"


@dataclass(frozen=True)
class Entry:
    sha256: str
    country: str
    source: str          # URL of the list the certificate came from, as recorded by the proposal that added it
    subject: str
    not_before: object   # datetime
    not_after: object    # datetime
    key: str
    signature: str

    @classmethod
    def of(cls, cert, source):
        return cls(cert.sha256, cert.country, source, cert.subject, cert.not_before, cert.not_after, cert.key,
                   cert.signature)

    def to_json(self):
        return {"sha256": self.sha256, "country": self.country, "source": self.source, "subject": self.subject,
                "not_before": utc(self.not_before), "not_after": utc(self.not_after), "key": self.key,
                "signature": self.signature}

    @classmethod
    def from_json(cls, d):
        return cls(d["sha256"], d["country"], d["source"], d["subject"], parse_utc(d["not_before"]),
                   parse_utc(d["not_after"]), d["key"], d["signature"])


def load(path):
    """Read a snapshot file. Returns {sha256: Entry}."""
    try:
        with open(path, encoding="utf8") as f:
            raw = json.load(f)
        if raw["format"] != FORMAT:
            raise CscaUpdateError(f"{path}: format is {raw['format']!r}, expected {FORMAT!r}")
        return {e["sha256"]: Entry.from_json(e) for e in raw["certs"]}
    except (OSError, ValueError, KeyError) as e:
        raise CscaUpdateError(f"cannot read snapshot {path}: {e!r}") from e


def dumps(entries):
    """Snapshot text for {sha256: Entry}: sorted, one certificate per line so that git diffs stay readable."""
    ordered = sorted(entries.values(), key=lambda e: (e.country, e.sha256))
    lines = [json.dumps(e.to_json(), separators=(",", ":")) for e in ordered]
    body = ",\n".join(lines)
    return f'{{"format":"{FORMAT}","certs":[\n{body}\n]}}\n' if lines else f'{{"format":"{FORMAT}","certs":[]}}\n'


def apply_proposal(entries, proposal):
    """The snapshot after a proposal (parsed JSON) is applied. Refuses a proposal that does not fit the snapshot."""
    if proposal.get("format") != PROPOSAL_FORMAT:
        raise CscaUpdateError(f"the proposal has format {proposal.get('format')!r}, expected {PROPOSAL_FORMAT!r}")
    result = dict(entries)
    for item in proposal["remove"]:
        if result.pop(item["cert_sha256"], None) is None:
            raise CscaUpdateError(f"the proposal removes {item['cert_sha256']}, which is not in the snapshot")
    for item in proposal["add"]:
        try:
            cert = Cert(base64.b64decode(item["der_b64"], validate=True))
        except binascii.Error as e:
            raise CscaUpdateError(f"the proposal has an add entry that is not base64: {e}") from e
        if cert.country != item["country"]:
            raise CscaUpdateError(
                f"{cert.sha256}: the proposal says country {item['country']}, the certificate {cert.country}")
        if cert.sha256 in result:
            raise CscaUpdateError(f"the proposal adds {cert.sha256}, which is already in the snapshot")
        result[cert.sha256] = Entry.of(cert, item["source"])
    return result
