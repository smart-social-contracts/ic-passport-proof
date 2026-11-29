"""Compare the verified lists with the current set and build the proposal.

The proposal format `ipp-csca-proposal/1` is implemented by the registry canister:

    {"format": "ipp-csca-proposal/1", "created_at": "<RFC 3339>",
     "sources": [{"url", "sha256", "signer_subject"}],
     "add": [{"der_b64", "country", "source"}],
     "remove": [{"cert_sha256", "reason"}]}

`source` of an added certificate is the url of one of `sources`: the first list, in order of source id, that
carries it. `sha256` of a source is the hash of the list file that was verified (for a zip, the file inside it).
"""
import base64
import json
from dataclasses import dataclass

from .snapshot import PROPOSAL_FORMAT
from .times import utc


@dataclass
class ListResult:
    source: object       # sources.Source
    verified: object     # masterlist.VerifiedList


@dataclass
class Candidate:
    """A certificate found in the lists."""
    cert: object
    listed_in: list      # the Sources whose lists carry it, ordered by id


@dataclass
class Removal:
    entry: object        # snapshot.Entry
    reason: str


@dataclass
class Plan:
    created_at: object
    results: list        # ListResult, ordered by url
    current: dict        # {sha256: snapshot.Entry}
    add: list            # Candidate, ordered by country and hash
    expired: list        # Candidate: in the lists but expired, so not added
    remove: list         # Removal, ordered by hash
    retained: int        # snapshot entries that are in no list but did not come from a configured one


def build_plan(results, current, created_at):
    """What to change so that the current set equals the unexpired certificates of the lists."""
    found = {}
    for result in sorted(results, key=lambda r: r.source.id):
        for cert in result.verified.certs:
            found.setdefault(cert.sha256, Candidate(cert, [])).listed_in.append(result.source)

    add, expired = [], []
    for candidate in sorted(found.values(), key=lambda c: (c.cert.country, c.cert.sha256)):
        if candidate.cert.not_after < created_at:
            expired.append(candidate)
        elif candidate.cert.sha256 not in current:
            add.append(candidate)

    # Only certificates that a configured list could have brought in are removed because the lists dropped them.
    # Anything else (added by hand, or from a source url that has since changed) is only removed when it expires.
    configured = {r.source.url for r in results}
    remove, retained = [], 0
    for entry in sorted(current.values(), key=lambda e: e.sha256):
        if entry.not_after < created_at:
            remove.append(Removal(entry, f"expired on {entry.not_after:%Y-%m-%d}"))
        elif entry.sha256 not in found:
            if entry.source in configured:
                remove.append(Removal(entry, "no longer in any source list"))
            else:
                retained += 1
    return Plan(created_at, sorted(results, key=lambda r: r.source.url), current, add, expired, remove, retained)


def proposal_dict(plan):
    return {
        "format": PROPOSAL_FORMAT,
        "created_at": utc(plan.created_at),
        "sources": [{"url": r.source.url, "sha256": r.verified.sha256, "signer_subject": r.verified.signer_subject}
                    for r in plan.results],
        "add": [{"der_b64": base64.b64encode(c.cert.der).decode("ascii"), "country": c.cert.country,
                 "source": c.listed_in[0].url} for c in plan.add],
        "remove": [{"cert_sha256": r.entry.sha256, "reason": r.reason} for r in plan.remove],
    }


def proposal_text(plan):
    """The proposal file: compact JSON, so that the same inputs always give the same bytes."""
    return json.dumps(proposal_dict(plan), separators=(",", ":")) + "\n"
