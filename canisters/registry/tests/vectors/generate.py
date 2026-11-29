#!/usr/bin/env python3
"""Write crypto-py.json: what crypto-py (the reference implementation, ../../../../crypto-py) computes for fixed
inputs. The registry's Rust code is tested against this file (src/crypto/*.rs), never against its own results.

    python3 -I canisters/registry/tests/vectors/generate.py            rewrite the file
    python3 -I canisters/registry/tests/vectors/generate.py --check    fail if the committed file is out of date

Field elements are 64 hex digits (32 bytes, big-endian); byte strings are plain hex.
"""
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3] / "crypto-py"))

from ipp_crypto import countries, csca, merkle, public_inputs, request  # noqa: E402
from ipp_crypto.poseidon2 import FIELD_MODULUS, poseidon2_hash, poseidon2_permutation  # noqa: E402

OUT = HERE / "crypto-py.json"


def word(value):
    return "%064x" % value


def field(seed):
    """A field element from a seed: random-looking, the same on every run."""
    return int.from_bytes(hashlib.sha256(b"ipp/vectors/" + seed.encode()).digest(), "big") % FIELD_MODULUS


def data(seed, size):
    out = b""
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(b"ipp/vectors/bytes/%s/%d" % (seed.encode(), counter)).digest()
        counter += 1
    return out[:size]


def permutations():
    states = [[0, 0, 0, 0], [0, 1, 2, 3], [FIELD_MODULUS - 1] * 4]
    states += [[field("perm/%d/%d" % (n, i)) for i in range(4)] for n in range(4)]
    return [{"in": [word(x) for x in s], "out": [word(x) for x in poseidon2_permutation(s)]} for s in states]


def hashes():
    cases = [[field("hash/%d/%d" % (n, i)) for i in range(n)] for n in range(0, 13)]
    cases += [[0], [0, 0], [0, 0, 0], [FIELD_MODULUS - 1, 0, FIELD_MODULUS - 1, 1]]
    return [{"in": [word(x) for x in c], "out": word(poseidon2_hash(c))} for c in cases]


def incremental_tree():
    tree = merkle.IncrementalTree(merkle.DOCUMENT_TREE_DEPTH)
    steps = [{"root": word(tree.root()), "frontier": tree.to_bytes().hex()}]
    leaves = [field("leaf/%d" % i) for i in range(20)]
    for leaf in leaves:
        index = tree.insert(leaf)
        steps.append({"index": index, "root": word(tree.root()), "frontier": tree.to_bytes().hex()})
    return {"depth": tree.depth, "leaves": [word(x) for x in leaves], "steps": steps}


def csca_roots():
    out = []
    for n in (0, 1, 2, 3, 4, 7, 33):
        leaves = [field("csca/%d/%d" % (n, i)) for i in range(n)]
        out.append({"leaves": [word(x) for x in leaves], "root": word(csca.csca_root(leaves))})
    return out


def csca_leaves():
    out = []
    # key sizes: P-256, P-384, P-521 points; RSA-2048, 3072, 4096 moduli; and lengths around the 31-byte packing
    for i, size in enumerate((64, 96, 132, 256, 384, 512, 31, 32, 62, 63)):
        key = data("key/%d" % size, size)
        not_after = (0, 2082758399, (1 << 32) - 1)[i % 3]
        fingerprint = csca.csca_fingerprint(key)
        country = ("UTO", "DEU", "NLD", "RKS")[i % 4]
        out.append({"country": country, "public_key": key.hex(), "not_after": not_after,
                    "fingerprint": word(fingerprint),
                    "leaf": word(csca.csca_leaf(country, key, not_after, fingerprint))})
    return out


def fingerprints():
    return [{"der": d.hex(), "fingerprint": word(csca.csca_fingerprint(d))}
            for d in (b"0\x03\x02\x01\x01", data("der", 700), b"\xff" * 64)]


def requests():
    cases = [
        (bytes.fromhex("00000000000000010101"), bytes([2]) * 29, "age-check", 3, 18, 7, bytes(range(32)),
         1795953900000000000),
        (bytes.fromhex("00000000015000010101"), bytes.fromhex("00000000015000020101"), "members/2026", 7, 18, 42,
         bytes(range(32)), 1795000000000000000),
        (bytes.fromhex("00000000015000010101"), b"\x04", "s", 0, 0, 1, bytes(32), 1),
        (data("registry", 10), data("requester", 29), "Zürich ✓ \U0001F600", 15, 150, (1 << 63) - 1,
         data("nonce", 32), (1 << 64) - 1),
        (b"", data("requester", 29), "x" * 256, 8, 0, 123456789, data("nonce2", 32), 1795953600000000000),
    ]
    out = []
    for registry, requester, scope, mask, min_age, rid, nonce, expires in cases:
        scope_id = request.scope_id(registry, requester, scope)
        query = request.query_hash(mask, min_age)
        binding = request.binding(registry, rid, nonce, scope_id, requester, expires, query)
        hi, lo = request.binding_words(binding)
        out.append({"registry": registry.hex(), "requester": requester.hex(), "scope": scope, "mask": mask,
                    "min_age": min_age, "request_id": rid, "nonce": nonce.hex(), "expires_at_ns": expires,
                    "scope_id": word(scope_id), "query_hash": query.hex(), "binding": binding.hex(),
                    "binding_hi": word(hi), "binding_lo": word(lo),
                    "aa_challenge": request.aa_challenge(binding).hex()})
    return out


def layouts():
    out = {}
    for cid in ("reg_dsc_rsa4096_sha256", "reg_dsc_p384_sha384", "reg_sod_rsa2048_sha256", "reg_sod_p256_sha256",
                "reg_dg_sha256", "reg_dg_sha1_sa_sha256", "request_noaa", "request_aa_rsa", "request", "reg_dsc",
                "reg_", "unknown_x", "request_", ""):
        try:
            out[cid] = list(public_inputs.layout(cid))
        except ValueError:
            out[cid] = None
    return out


def parses():
    def words(*values):
        return b"".join(v.to_bytes(32, "big") for v in values)

    cases = [
        ("reg_dg_sha256", words(1, 2)),
        ("reg_dg_sha256", words(1)),
        ("reg_dg_sha256", words(1, 2, 3)),
        ("reg_dg_sha256", words(1, 2)[:-1]),
        ("reg_dg_sha256", words(FIELD_MODULUS, 1)),
        ("reg_dg_sha256", words(FIELD_MODULUS - 1, (1 << 256) - 1)),
        ("reg_dsc_rsa4096_sha256", words(field("a"), field("b"))),
        ("request_noaa", words(*(field("r%d" % i) for i in range(10)))),
        ("request_noaa", words(*(field("r%d" % i) for i in range(9)))),
        ("unknown_x", words(1, 2)),
        ("reg_sod_p256_sha256", b""),
    ]
    out = []
    for cid, blob in cases:
        try:
            values = {k: word(v) for k, v in public_inputs.parse(cid, blob).items()}
        except ValueError:
            values = None
        out.append({"circuit_id": cid, "data": blob.hex(), "values": values})
    return out


def issuing_states():
    """Every two-letter country that has a code, and a few inputs that have none."""
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    known = {}
    for code in (a + b for a in letters for b in letters):
        try:
            known[code] = countries.issuing_state(code)
        except ValueError:
            pass
    unknown = ["", "D", "DEU", "de", "D<<", "UT1", "UT", "ZZ", "QQ", "AA"]
    for code in unknown:
        try:
            countries.issuing_state(code)
        except ValueError:
            continue
        raise SystemExit("%r has a code" % code)
    return {"known": known, "unknown": unknown}


def build():
    vectors = {
        "source": "crypto-py (ipp_crypto); regenerate with canisters/registry/tests/vectors/generate.py",
        "field_modulus": word(FIELD_MODULUS),
        "poseidon2_permutation": permutations(),
        "poseidon2_hash": hashes(),
        "empty_roots": {str(d): [word(x) for x in merkle.empty_roots(d)]
                        for d in (merkle.CSCA_TREE_DEPTH, merkle.DOCUMENT_TREE_DEPTH)},
        "incremental_tree": incremental_tree(),
        "csca_root": csca_roots(),
        "csca_leaf": csca_leaves(),
        "csca_fingerprint": fingerprints(),
        "request": requests(),
        "layouts": layouts(),
        "public_inputs_parse": parses(),
        "issuing_state": issuing_states(),
    }
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


def main():
    text = build()
    if "--check" in sys.argv[1:]:
        if OUT.read_text() != text:
            sys.exit("%s is out of date: run %s" % (OUT.name, pathlib.Path(__file__).name))
        return
    OUT.write_text(text)


if __name__ == "__main__":
    main()
