# What the registry's Rust code is tested against

The registry's tests never compare the code with its own results. The expected values come from three places:

| File | Written by | Holds |
|---|---|---|
| `crypto-py.json` | `generate.py` here, from [crypto-py](../../../../crypto-py), the reference implementation | Poseidon2 (permutation, hash of 0 to 12 elements), the document tree leaf by leaf with its stored frontier, CSCA leaves for every key size, CSCA roots, the request identifiers, the public-input layouts and parsing, every state code |
| `crypto-py/tests/vectors/noir.json` (not here) | `circuits/vectors/generate.py`, by `nargo execute` | the same functions as the circuits compute them: permutation, hash, packing, tree paths, CSCA leaf, document leaf, nullifier, challenge |
| `registry-python.json` | the Python registry that this canister replaced, once, on 29 Nov 2026 | what it read from 163 certificates (150 real CSCAs of `../fixtures/csca-bootstrap-part1.json`, 13 synthetic) and from 4,383 single-byte changes and 70 cuts of seven of them; strict base64; dates; principal text; 68 proposals with their outcome or error text |

`python3 -I generate.py` rewrites `crypto-py.json`; `--check` fails if the committed file is not what crypto-py
computes now (`scripts/test.sh` runs it, so CI does).

`registry-python.json` cannot be rewritten: its generator (`tests/make_port_vectors.py`) went with the Python
registry, in the commit after the one that added this file. It is the record of what that code did, and the Rust
reader of certificates and proposals must keep giving the same answers. One answer differs on purpose: an RSA exponent
that does not fit 64 bits is reported as "larger than 64 bits" instead of being printed.

The fixtures in `../fixtures` were written by the Python registry's tests too: the three `synthetic-*.json` proposals
(unsigned certificates of ICAO's specimen state Utopia), and `pocketic-vectors.json`, the CSCA roots and document-tree
roots that crypto-py gives for them and for the 150 real certificates.
