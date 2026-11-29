"""Compare the verified lists with the current set and build the proposal.

The proposal format `ipp-csca-proposal/1` is implemented by the registry canister:

    {"format": "ipp-csca-proposal/1", "created_at": "<RFC 3339>",
     "sources": [{"url", "sha256", "signer_subject"}],
     "add": [{"der_b64", "country", "source"}],
     "remove": [{"cert_sha256", "reason"}]}

`source` of an added certificate is the url of one of `sources`: the first list, in order of source id, that
carries it. `sha256` of a source is the hash of the list file that was verified (for a zip, the file inside it).

The proposal is written as numbered parts, each a complete proposal with the same `sources` and at most `max_add`
additions, so that every part is small enough for one registry call. The parts are applied in order; the removals
are in the first one.
"""
import base64
import json
from dataclasses import dataclass, field

from .errors import CscaUpdateError
from .snapshot import PROPOSAL_FORMAT
from .times import utc

MAX_PART_BYTES = 1024 * 1024
# The RSA CSCA->DSC circuits hard-code the CSCA's public exponent (the trust-anchor leaf does not commit to it), and
# the registry refuses any other: such certificates are left out and listed in the diff.
# Each reg_dsc_rsa* circuit hard-codes one CSCA exponent (65537, or 3 in the `_e3` circuits); others have none.
RSA_EXPONENTS = (3, 65537)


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
    refused: list = field(default_factory=list)  # Candidate: RSA exponent not in RSA_EXPONENTS, so not added


def build_plan(results, current, created_at):
    """What to change so that the current set equals the unexpired certificates of the lists."""
    found = {}
    for result in sorted(results, key=lambda r: r.source.id):
        for cert in result.verified.certs:
            found.setdefault(cert.sha256, Candidate(cert, [])).listed_in.append(result.source)

    add, expired, refused = [], [], []
    for candidate in sorted(found.values(), key=lambda c: (c.cert.country, c.cert.sha256)):
        if candidate.cert.not_after < created_at:
            expired.append(candidate)
        elif candidate.cert.sha256 not in current:
            if candidate.cert.rsa_exponent not in (None, *RSA_EXPONENTS):
                refused.append(candidate)
            else:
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
    return Plan(created_at, sorted(results, key=lambda r: r.source.url), current, add, expired, remove, retained,
                refused)


@dataclass
class Part:
    name: str            # proposal-001.json
    text: str            # the file's content
    adds: int
    removes: int
    countries: tuple     # first and last country of its additions, or None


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


def proposal_parts(plan, max_add):
    """The proposal as numbered parts (always at least one), in the order they are to be applied.

    Additions keep the order of the whole proposal (country, then certificate hash). Every part must stay under
    MAX_PART_BYTES; the text is ASCII, so its length is its size.
    """
    whole = proposal_dict(plan)
    chunks = [whole["add"][i:i + max_add] for i in range(0, len(whole["add"]), max_add)] or [[]]
    parts = []
    for number, adds in enumerate(chunks, start=1):
        removes = whole["remove"] if number == 1 else []
        # Compact JSON, so that the same inputs always give the same bytes.
        text = json.dumps(dict(whole, add=adds, remove=removes), separators=(",", ":")) + "\n"
        name = f"proposal-{number:03d}.json"
        if len(text) >= MAX_PART_BYTES:
            raise CscaUpdateError(f"{name} would be {len(text)} bytes, not under {MAX_PART_BYTES}: use a smaller "
                                  f"--max-add (the first part also carries all {len(removes)} removals)")
        countries = (adds[0]["country"], adds[-1]["country"]) if adds else None
        parts.append(Part(name, text, len(adds), len(removes), countries))
    return parts
