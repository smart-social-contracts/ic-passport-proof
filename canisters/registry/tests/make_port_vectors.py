"""Write vectors/registry-python.json: what the Python registry (ipp_registry, this folder's src/) answers for fixed
inputs, for the Rust port to be held against: certificate reading, strict base64, dates, principal text, proposal
checks with their error texts, the date window of a proof, the instruction estimate of a leaf.

    PYTHONPATH=registry/src python3 -m tests.make_port_vectors      (from canisters/registry)

This file is removed together with the Python registry; the vectors stay as the record of what it did.
"""
import hashlib
import json
import os

from ipp_registry import core, crypto_api, dates, der, proposals, protocol as P
from tests import helpers as H

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "vectors", "registry-python.json")
TODAY = dates.utc_day(H.T0)


def cert_result(raw):
    """The fields the registry reads from a certificate as one line, or the error text."""
    try:
        c = der.parse_certificate(raw)
    except (ValueError, UnicodeDecodeError) as e:
        return "error: %s" % e if isinstance(e, UnicodeDecodeError) is False else "error: not ASCII"
    exponent = "-" if c["rsa_exponent"] is None else "%x" % c["rsa_exponent"]
    return "|".join([str(c["country"]), str(c["not_before"]), str(c["not_after"]), str(c["not_after_unix"]),
                     c["key_kind"], hashlib.sha256(c["public_key"]).hexdigest(), str(len(c["public_key"])), exponent])


def synthetic():
    n4096 = H.synthetic_rsa_modulus(b"t", 4096)
    return {
        "rsa2048": H.synthetic_cert("UT", 1),
        "rsa4096_de": H.synthetic_cert("DE", 5, not_after="20351231235959Z", key=n4096),
        "rsa_e3": H.synthetic_cert("DE", 2, exponent=3),
        "rsa_e5": H.synthetic_cert("DE", 3, exponent=5),
        "rsa_e_big": H.synthetic_cert("DE", 4, exponent=(1 << 70) + 1),
        "ec_p256": H.synthetic_cert("NL", 6, kind="ec", key=bytes(range(64))),
        "ec_ut": H.synthetic_cert("UT", 2, kind="ec"),
        "no_country": H.synthetic_cert(None),
        "expired": H.synthetic_cert("DE", 7, not_after="20261128000000Z"),
        "expires_today": H.synthetic_cert("DE", 8, not_after="20261129000000Z"),
        "far_future": H.synthetic_cert("DE", 9, not_after="99991231235959Z"),
        "unknown_country": H.synthetic_cert("QQ", 10),
        "lower_case_country": H.synthetic_cert("de", 11),
    }


def mutations(raw):
    """[offset, operation, result index] for single-byte changes, and the distinct results (an error text, or
    "ok:" and the first 12 hex digits of the sha256 of the fields line)."""
    results, cases = [], []
    offsets = list(range(min(64, len(raw)))) + list(range(64, len(raw), 7))
    for offset in offsets:
        for op, value in (("x01", raw[offset] ^ 0x01), ("x80", raw[offset] ^ 0x80), ("ff", 0xFF)):
            changed = raw[:offset] + bytes([value]) + raw[offset + 1:]
            result = cert_result(changed)
            if not result.startswith("error"):  # a digest of the fields: most changes only change the key
                result = "ok:" + hashlib.sha256(result.encode()).hexdigest()[:12]
            if result not in results:
                results.append(result)
            cases.append([offset, op, results.index(result)])
    return {"results": results, "cases": cases}


def certificates():
    with open(os.path.join(HERE, "fixtures", "csca-bootstrap-part1.json")) as f:
        real = [der.b64decode_strict(a["der_b64"]) for a in json.load(f)["add"]]
    syn = synthetic()
    out = {
        "synthetic": {name: {"der": raw.hex(), "result": cert_result(raw)} for name, raw in syn.items()},
        # in the `add` order of fixtures/csca-bootstrap-part1.json
        "bootstrap_part1": [cert_result(raw) for raw in real],
        "mutations": {},
        "truncations": {},
    }
    sources = {"synthetic:rsa2048": syn["rsa2048"], "synthetic:ec_p256": syn["ec_p256"]}
    for i in (0, 37, 74, 111, 149):
        sources["bootstrap_part1:%d" % i] = real[i]
    for name, raw in sources.items():
        out["mutations"][name] = mutations(raw)
        out["truncations"][name] = [[n, cert_result(raw[:n])] for n in (0, 1, 2, 3, 4, 5, 10, 100, len(raw) - 1)]
        out["truncations"][name].append([len(raw) + 1, cert_result(raw + b"\x00")])
    return out


def times():
    cases = [(0x17, b"360101000000Z"), (0x17, b"491231235959Z"), (0x17, b"500101000000Z"),
             (0x18, b"99991231235959Z"), (0x18, b"20260229000000Z"), (0x18, b"20240229235960Z"),
             (0x17, b"360101000000"), (0x18, b"360101000000Z"), (0x17, b"361301000000Z"), (0x17, b"360101250000Z"),
             (0x18, b"2036010100000+Z"), (0x04, b"360101000000Z"), (0x18, b"18991231000000Z"),
             (0x17, b"3601010000\xc3\xa9Z"), (0x18, b"20360101000000z")]
    out = []
    for tag, raw in cases:
        try:
            out.append([tag, raw.hex(), list(der._parse_time(tag, raw))])
        except (ValueError, UnicodeDecodeError):
            out.append([tag, raw.hex(), None])
    return out


def base64_cases():
    import base64
    good = [b"", b"a", b"ab", b"abc", bytes(range(256)), b"\xff\xfe\xfd\xfc"]
    texts = [base64.b64encode(g).decode() for g in good]
    texts += ["QQ", "QQ=", "Q===", "QR==", "QUJD\n", "QU*D", "QUJD====", "QQ==QQ==", "QUI=", "QUJ=", "=", "====",
              "QUJDRA==", "QUJDR===", " QUJD", "QUJD ", "QUJ-", "QUJ_", "QQ=A", "Q=Q="]
    out = []
    for t in texts:
        try:
            out.append([t, der.b64decode_strict(t).hex()])
        except ValueError:
            out.append([t, None])
    return out


def date_cases():
    values = [19700101, 20261129, 20000229, 20240229, 20250229, 20260230, 20261301, 20261100, 18991231, 19000101,
              99991231, 0, 99999999, 20261131, 20260431, 100000101]
    return {
        "day_of_yyyymmdd": [[v, dates.day_of_yyyymmdd(v)] for v in values],
        "yyyymmdd_of_day": [[d, dates.yyyymmdd_of_day(d)] for d in (-25567, -1, 0, 1, 11016, 20786, 20787, 2932896)],
        "rfc3339": [[s, dates.valid_rfc3339_utc(s)] for s in (
            "2026-11-29T00:00:00Z", "2026-11-29T23:59:59Z", "2026-11-29T00:00:00", "2026-11-29 00:00:00Z",
            "2026-02-30T00:00:00Z", "2026-11-29T24:00:00Z", "2026-11-29T00:60:00Z", "2026-11-29T00:00:60Z",
            "2026-11-29T00:00:00+00:00", "2026-1x-29T00:00:00Z", "2026-11-29t00:00:00Z", "", "1899-12-31T00:00:00Z",
            "2026-11-29T00:00:00.0Z")],
        # [current_date, now_ns, accepted]: the window of submit_proof
        "date_accepted": [[d, n, core.Registry.date_accepted(d, n)] for d, n in (
            (20261129, H.T0), (20261128, H.T0), (20261130, H.T0), (20261126, H.T0), (20261132, H.T0),
            (20261128, dates.days_from_civil(2026, 11, 29) * dates.NS_PER_DAY),
            (20261128, dates.days_from_civil(2026, 11, 29) * dates.NS_PER_DAY + 10 * 60 * 10**9 - 1),
            (20261128, dates.days_from_civil(2026, 11, 29) * dates.NS_PER_DAY + 10 * 60 * 10**9),
            (20261130, dates.days_from_civil(2026, 11, 30) * dates.NS_PER_DAY - 10 * 60 * 10**9),
            (20261130, dates.days_from_civil(2026, 11, 30) * dates.NS_PER_DAY - 10 * 60 * 10**9 - 1),
            (20261129, dates.days_from_civil(2026, 11, 30) * dates.NS_PER_DAY - 1),
            (0, H.T0), (1 << 200, H.T0))],
    }


def proposal_result(text, test_mode):
    try:
        p = proposals.parse(text, test_mode, TODAY)
    except proposals.ProposalError as e:
        return "error: %s" % e
    adds = ["%s/%s/%s/%s/%d/%d/%s" % (a["sha256"].hex(), a["country"], ",".join(a["issuing_states"]), a["source"],
                                      a["not_after_unix"], a["not_after_day"],
                                      hashlib.sha256(a["public_key"]).hexdigest()) for a in p["add"]]
    removes = ["%s/%s" % (r["sha256"].hex(), r["reason"]) for r in p["remove"]]
    return "ok: %s %s add[%s] remove[%s]" % (p["sha256"].hex(), p["created_at"], ";".join(adds), ";".join(removes))


def proposal_cases():
    syn = synthetic()
    d = H.synthetic_cert("DE")
    good = json.loads(H.proposal_text(add=[(d, "DE", H.SOURCE_URL)]))
    cases = []

    def add(name, text, test_mode=True):
        cases.append({"name": name, "text": text, "test_mode": test_mode, "result": proposal_result(text, test_mode)})

    def mutated(name, f, test_mode=True):
        p = json.loads(json.dumps(good))
        f(p)
        add(name, json.dumps(p, separators=(",", ":")), test_mode)

    two = H.proposal_text(add=[(d, "DE", H.SOURCE_URL), (syn["ec_ut"], "UT", "synthetic")],
                          remove=[("cd" * 32, "expired on 2026-01-01")])
    add("two certificates and a removal", two)
    add("without the final newline", two.rstrip("\n"))
    add("production mode refuses synthetic", two, test_mode=False)
    add("production mode with a listed source", H.proposal_text(add=[(d, "DE", H.SOURCE_URL)]), test_mode=False)
    add("remove only", H.proposal_text(remove=[("ef" * 32, "no longer in any source list")]))
    one = H.proposal_text(add=[(d, "DE", "synthetic")])
    obj = json.loads(one)
    add("spaces", json.dumps(obj))
    add("indented", json.dumps(obj, indent=1))
    add("two newlines", one + "\n")
    add("leading space", " " + one)
    add("duplicate key", one.replace('"format"', '"format":"x","format"', 1))
    add("crlf", one.rstrip("\n") + "\r\n")
    add("trailing data", one.rstrip("\n") + "{}")
    src = [{"url": H.SOURCE_URL, "sha256": "ab" * 32, "signer_subject": "CN=Bundesamt für \U0001F600\x7f \"q\" \\ \t"}]
    escaped = H.proposal_text(add=[(d, "DE", H.SOURCE_URL)], sources=src)
    add("non-ASCII is escaped", escaped)
    add("non-ASCII not escaped", json.dumps(json.loads(escaped), separators=(",", ":"), ensure_ascii=False))
    add("upper-case escape", escaped.replace("\\u00fc", "\\u00FC"))
    for name, raw in syn.items():
        country = {"no_country": "DE", "lower_case_country": "DE", "unknown_country": "QQ"}.get(name)
        if country is None:
            country = der.parse_certificate(raw)["country"]
        add("synthetic %s" % name, H.proposal_text(add=[(raw, country, "synthetic")]))
    add("unknown country in production", H.proposal_text(add=[(syn["unknown_country"], "QQ", H.SOURCE_URL)]), False)
    add("utopia in production", H.proposal_text(add=[(syn["rsa2048"], "UT", H.SOURCE_URL)]), False)
    add("three-letter country", H.proposal_text(add=[(d, "DEU", "synthetic")]))
    mutations = {
        "format": lambda p: p.update(format="ipp-csca-proposal/2"),
        "created_at": lambda p: p.update(created_at="yesterday"),
        "extra key": lambda p: p.update(extra=""),
        "missing key": lambda p: p.pop("remove"),
        "empty": lambda p: (p.update(add=[]), p.update(remove=[])),
        "source not listed": lambda p: p["add"][0].update(source="https://elsewhere.invalid/"),
        "file source": lambda p: p["sources"][0].update(url="file:///tmp/list.ml"),
        "http source": lambda p: (p["sources"][0].update(url="http://example.invalid/l.ml"),
                                  p["add"][0].update(source="http://example.invalid/l.ml")),
        "dup source": lambda p: p["sources"].append(dict(p["sources"][0])),
        "bad sha": lambda p: p["sources"][0].update(sha256="AB" * 32),
        "empty subject": lambda p: p["sources"][0].update(signer_subject=""),
        "long subject": lambda p: p["sources"][0].update(signer_subject="x" * 1025),
        "subject of 1024": lambda p: p["sources"][0].update(signer_subject="ü" * 1024),
        "source extra key": lambda p: p["sources"][0].update(note=""),
        "country case": lambda p: p["add"][0].update(country="de"),
        "country mismatch": lambda p: p["add"][0].update(country="FR"),
        "country too long": lambda p: p["add"][0].update(country="DEUX"),
        "bad base64": lambda p: p["add"][0].update(der_b64=p["add"][0]["der_b64"][:-1] + "!"),
        "not a cert": lambda p: p["add"][0].update(der_b64=H.b64(b"\x30\x03\x02\x01\x01" * 20)),
        "too small": lambda p: p["add"][0].update(der_b64=H.b64(b"\x30\x03\x02\x01\x01")),
        "dup add": lambda p: p["add"].append(dict(p["add"][0])),
        "add and remove": lambda p: p["remove"].append({"cert_sha256": H.cert_sha(d), "reason": "x"}),
        "dup remove": lambda p: p["remove"].extend([{"cert_sha256": "ef" * 32, "reason": "x"}] * 2),
        "bad remove sha": lambda p: p["remove"].append({"cert_sha256": "ef" * 31, "reason": "x"}),
        "empty reason": lambda p: p["remove"].append({"cert_sha256": "ef" * 32, "reason": ""}),
        "long reason": lambda p: p["remove"].append({"cert_sha256": "ef" * 32, "reason": "r" * 257}),
        "number": lambda p: p.update(created_at=1),
        "null": lambda p: p.update(created_at=None),
        "bool": lambda p: p.update(sources=True),
        "list type": lambda p: p.update(add={}),
        "add is not an object": lambda p: p.update(add=["x"]),
        "top level list": None,
    }
    for name, f in mutations.items():
        if f is not None:
            mutated(name, f)
    for name, text in (("top level list", "[]"), ("empty text", ""), ("open brace", "{"), ("null text", "null"),
                       ("not json", "x" * 10), ("a string", '"x"'), ("deep", "[" * 2000 + "]" * 2000)):
        add(name, text)
    return cases


def build():
    vectors = {
        "source": "the Python registry (canisters/registry/src/ipp_registry of the Basilisk canister), written once "
                  "by tests/make_port_vectors.py before the port to Rust",
        "today_day": TODAY,
        "certificates": certificates(),
        "times": times(),
        "base64": base64_cases(),
        "dates": date_cases(),
        "principal_text": [[b.hex(), P.principal_text(b)] for b in (
            b"", b"\x04", bytes.fromhex("00000000000000010101"), bytes.fromhex("00000000000000020101"),
            H.CONTROLLER, H.REQUESTER, hashlib.sha256(b"p").digest()[:28] + b"\x02", b"\x00", b"\xff" * 29)],
        "nationality_text": [[w, P.nationality_text(w)] for w in (
            0, H.nat_word("NLD"), H.nat_word("DEU"), H.nat_word("D<<"), H.nat_word("nld"), H.nat_word("AZ"),
            H.nat_word("ZZZ"), H.nat_word("AAA"), H.nat_word("A1A"), 1 << 24, (1 << 24) - 1, H.nat_word("@AA"),
            H.nat_word("[AA"))],
        "circuit_ids": [[c, P.valid_circuit_id(c)] for c in (
            "request_aa_rsa2048", "", "Request", "a-b", "a" * 64, "a" * 65, "reg_dsc_rsa4096_sha256", "a b", "é")],
        "leaf_permutations": [[n, crypto_api.leaf_permutations(bytes(n))] for n in (64, 96, 132, 256, 384, 512)],
        "proposals": proposal_cases(),
    }
    return json.dumps(vectors, indent=None, separators=(",", ":"), ensure_ascii=True, sort_keys=True) + "\n"


if __name__ == "__main__":
    with open(OUT, "w") as f:
        f.write(build())
