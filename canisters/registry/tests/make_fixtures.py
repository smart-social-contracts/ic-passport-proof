"""Write the fixtures the PocketIC tests use (canisters/pocketic_tests/tests/registry.rs), from the host code:

- fixtures/synthetic-anchor-1.json, -2.json: proposals adding one synthetic Utopia CSCA each (RSA-2048, P-256);
- fixtures/synthetic-remove-1.json: a proposal removing the first;
- fixtures/pocketic-vectors.json: what the canister must compute for them, by host ipp_crypto: CSCA roots, the
  document-tree roots after registering three test leaves, and the CSCA root of csca-bootstrap-part1.json.

    PYTHONPATH=registry/src python3 -m tests.make_fixtures      (from canisters/registry)

test_fixtures.py fails when the committed files differ from what this writes.
"""
import json
import os

from ipp_crypto import merkle
from ipp_registry import dates
from tests import helpers as H

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
CREATED = "2026-11-29T00:00:00Z"


def build():
    out = {}
    a1 = H.synthetic_cert("UT", 1)
    a2 = H.synthetic_cert("UT", 2, kind="ec")
    out["synthetic-anchor-1.json"] = H.proposal_text(add=[(a1, "UT", "synthetic")], created_at=CREATED)
    out["synthetic-anchor-2.json"] = H.proposal_text(add=[(a2, "UT", "synthetic")], created_at=CREATED)
    out["synthetic-remove-1.json"] = H.proposal_text(remove=[(H.cert_sha(a1), "test removal")], created_at=CREATED)

    reg, env = H.new_registry(test_mode=True)
    roots = []
    for name in ("synthetic-anchor-1.json", "synthetic-anchor-2.json", "synthetic-remove-1.json"):
        pid = reg.propose_update(H.CONTROLLER, out[name])
        reg.apply_update(H.CONTROLLER, pid)
        roots.append(reg.csca_root().hex())
    leaves = [H.word_seed("pocketic-leaf-%d" % i) for i in range(3)]
    doc_roots = [merkle.root(leaves[: i + 1], merkle.DOCUMENT_TREE_DEPTH).to_bytes(32, "big").hex() for i in range(3)]

    vectors = {
        "csca_roots_after": dict(zip(("anchor-1", "anchor-2", "remove-1"), roots)),
        "doc_leaves": [x.to_bytes(32, "big").hex() for x in leaves],
        "doc_roots": doc_roots,
    }
    boot = os.path.join(HERE, "csca-bootstrap-part1.json")
    if os.path.exists(boot):
        with open(boot) as f:
            text = f.read()
        reg, env = H.new_registry(test_mode=False)
        env.t = dates.days_from_civil(2026, 11, 29) * 86400 * 10**9
        pid = reg.propose_update(H.CONTROLLER, text)
        reg.apply_update(H.CONTROLLER, pid)
        fps = [e["fingerprint"].hex() for e in reg.csca_entries(0, 1000)]
        vectors["bootstrap_part1"] = {"csca_root": reg.csca_root().hex(), "entries": len(fps),
                                      "fingerprints_in_order": fps[:3] + fps[-1:]}
    out["pocketic-vectors.json"] = json.dumps(vectors, indent=1, sort_keys=True) + "\n"
    return out


def main():
    for name, text in build().items():
        with open(os.path.join(HERE, name), "w") as f:
            f.write(text)


if __name__ == "__main__":
    main()
