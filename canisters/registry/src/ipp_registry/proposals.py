"""CSCA update proposals, format `ipp-csca-proposal/1` (canisters/registry/PROPOSALS.md). Pure parsing and checks;
applying is in core.py.

A proposal must be in canonical form: compact JSON exactly as Python's `json.dumps(p, separators=(",", ":"))` writes
it (ASCII, `\\uXXXX` escapes), optionally followed by one newline. So the text a reviewer reads is the text that is
applied: no duplicate keys, no trailing data, no alternative encodings.
"""
import json

from . import crypto_api, dates
from .der import b64decode_strict, parse_certificate
from .protocol import sha256

FORMAT = "ipp-csca-proposal/1"
SYNTHETIC = "synthetic"
# Each reg_dsc_rsa* circuit hard-codes the CSCA's public exponent (65537, or 3 in the `_e3` circuits), because the
# trust-anchor leaf does not commit to it. Any other exponent has no circuit, so it is refused.
RSA_EXPONENTS = (3, 65537)

MAX_PROPOSAL_BYTES = 1_900_000  # under the 2 MiB ingress limit
MAX_SOURCES = 64
MAX_ADD = 150  # tools/csca-update splits larger updates into parts of at most 150 certificates
MAX_REMOVE = 2000
MAX_DER_BYTES = 16 * 1024
MAX_TEXT = 1024

TOP_KEYS = ("format", "created_at", "sources", "add", "remove")
SOURCE_KEYS = ("url", "sha256", "signer_subject")
ADD_KEYS = ("der_b64", "country", "source")
REMOVE_KEYS = ("cert_sha256", "reason")


class ProposalError(ValueError):
    pass


_ESC = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}


def _enc_str(s):
    if s.isascii() and s.isprintable() and '"' not in s and "\\" not in s:
        return '"' + s + '"'
    out = ['"']
    for c in s:
        o = ord(c)
        if c in _ESC:
            out.append(_ESC[c])
        elif o < 0x20 or (0x7F <= o < 0x10000):
            out.append("\\u%04x" % o)
        elif o >= 0x10000:
            o -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 | (o >> 10), 0xDC00 | (o & 0x3FF)))
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def canonical_json(v):
    """Python's json.dumps(v, separators=(",", ":")) for strings, lists and dicts (the only types allowed here)."""
    if isinstance(v, str):
        return _enc_str(v)
    if isinstance(v, list):
        return "[" + ",".join(canonical_json(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_enc_str(k) + ":" + canonical_json(x) for k, x in v.items()) + "}"
    raise ProposalError("only strings, lists and objects are allowed")


def _is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def _text(s, what, max_len=MAX_TEXT):
    if not isinstance(s, str) or not s or len(s) > max_len:
        raise ProposalError("%s must be a non-empty string of at most %d characters" % (what, max_len))
    return s


def _obj(v, keys, what):
    if not isinstance(v, dict) or tuple(sorted(v)) != tuple(sorted(keys)):
        raise ProposalError("%s must be an object with exactly the keys %s" % (what, ", ".join(keys)))
    return v


def _country_ok(c):
    return isinstance(c, str) and 2 <= len(c) <= 3 and all("A" <= x <= "Z" for x in c)


def parse(text, test_mode, today_day):
    """Validate a proposal text. Returns a dict with the decoded certificates; raises ProposalError.

    `today_day` (days since 1970-01-01, UTC) is used to refuse certificates that are already expired.
    """
    if not isinstance(text, str):
        raise ProposalError("the proposal must be text")
    if len(text) > MAX_PROPOSAL_BYTES:
        raise ProposalError("the proposal is larger than %d bytes" % MAX_PROPOSAL_BYTES)
    try:
        p = json.loads(text)
    except Exception:
        raise ProposalError("the proposal is not JSON")
    try:
        canon = canonical_json(p)
    except RecursionError:
        raise ProposalError("the proposal is nested too deeply")
    if text != canon and text != canon + "\n":
        raise ProposalError("the proposal is not in canonical form (compact JSON as written by tools/csca-update)")
    _obj(p, TOP_KEYS, "the proposal")
    if p["format"] != FORMAT:
        raise ProposalError("format must be %s" % FORMAT)
    if not dates.valid_rfc3339_utc(p["created_at"]):
        raise ProposalError("created_at must be a UTC time like 2026-11-29T00:00:00Z")
    for k in ("sources", "add", "remove"):
        if not isinstance(p[k], list):
            raise ProposalError("%s must be a list" % k)
    if len(p["sources"]) > MAX_SOURCES or len(p["add"]) > MAX_ADD or len(p["remove"]) > MAX_REMOVE:
        raise ProposalError("too many entries (at most %d sources, %d add, %d remove)" % (MAX_SOURCES, MAX_ADD, MAX_REMOVE))
    if not p["add"] and not p["remove"]:
        raise ProposalError("the proposal changes nothing")

    urls = set()
    for i, s in enumerate(p["sources"]):
        _obj(s, SOURCE_KEYS, "sources[%d]" % i)
        url = _text(s["url"], "sources[%d].url" % i, 512)
        if not (url.startswith("https://") or url.startswith("http://")):
            # integrity comes from the list's CMS signature, checked by tools/csca-update, not from the transport
            raise ProposalError("sources[%d].url must be an http(s) URL" % i)
        if url in urls:
            raise ProposalError("sources[%d].url is listed twice" % i)
        urls.add(url)
        if not _is_hex64(s["sha256"]):
            raise ProposalError("sources[%d].sha256 must be 64 lower-case hex digits" % i)
        _text(s["signer_subject"], "sources[%d].signer_subject" % i)

    adds, seen = [], set()
    for i, a in enumerate(p["add"]):
        _obj(a, ADD_KEYS, "add[%d]" % i)
        src = _text(a["source"], "add[%d].source" % i, 512)
        if src == SYNTHETIC:
            if not test_mode:
                raise ProposalError("add[%d]: synthetic trust anchors are refused outside test mode" % i)
        elif src not in urls:
            raise ProposalError("add[%d].source must be the url of one of the sources" % i)
        if not _country_ok(a["country"]):
            raise ProposalError("add[%d].country must be 2 or 3 upper-case letters" % i)
        try:
            der = b64decode_strict(a["der_b64"])
        except ValueError as e:
            raise ProposalError("add[%d].der_b64: %s" % (i, e))
        if not 64 <= len(der) <= MAX_DER_BYTES:
            raise ProposalError("add[%d]: certificate size out of range" % i)
        try:
            cert = parse_certificate(der)
        except (ValueError, UnicodeDecodeError) as e:
            raise ProposalError("add[%d]: %s" % (i, e))
        if cert["key_kind"] == "rsa" and cert["rsa_exponent"] not in RSA_EXPONENTS:
            raise ProposalError("add[%d]: the RSA exponent is %d; the CSCA circuits support only 3 and 65537 (the leaf "
                                "does not commit to the exponent)" % (i, cert["rsa_exponent"]))
        if cert["country"] != a["country"]:
            raise ProposalError("add[%d]: country %s, but the certificate says %s" % (i, a["country"], cert["country"]))
        try:
            states = crypto_api.issuing_states(a["country"], test_mode)
        except ValueError:
            raise ProposalError("add[%d]: unknown country code %s" % (i, a["country"]))
        nb, na = dates.day_of_yyyymmdd(cert["not_before"]), dates.day_of_yyyymmdd(cert["not_after"])
        if nb is None or na is None or na < nb:
            raise ProposalError("add[%d]: bad validity dates" % i)
        if na < today_day:
            raise ProposalError("add[%d]: the certificate expired on %d" % (i, cert["not_after"]))
        h = sha256(der)
        if h in seen:
            raise ProposalError("add[%d]: the same certificate is added twice" % i)
        seen.add(h)
        adds.append({"der": der, "sha256": h, "country": a["country"], "issuing_states": states, "source": src,
                     "public_key": cert["public_key"], "not_after_unix": cert["not_after_unix"],
                     "not_after_day": na})

    removes, seen_rm = [], set()
    for i, r in enumerate(p["remove"]):
        _obj(r, REMOVE_KEYS, "remove[%d]" % i)
        if not _is_hex64(r["cert_sha256"]):
            raise ProposalError("remove[%d].cert_sha256 must be 64 lower-case hex digits" % i)
        h = bytes.fromhex(r["cert_sha256"])
        if h in seen_rm or h in seen:
            raise ProposalError("remove[%d]: certificate listed twice" % i)
        seen_rm.add(h)
        removes.append({"sha256": h, "reason": _text(r["reason"], "remove[%d].reason" % i, 256)})

    return {
        "created_at": p["created_at"],
        "sources": [dict(s) for s in p["sources"]],
        "add": adds,
        "remove": removes,
        "sha256": sha256(text.encode("utf-8")),
    }
