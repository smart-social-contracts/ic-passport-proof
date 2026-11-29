# ipp_crypto

Reference encodings of [protocol v1](../docs/design/protocol.md) in pure Python, for the tools and the tests, and
the values every other implementation is held to: the registry canister's Rust code
(`canisters/registry/src/crypto`, tested against `canisters/registry/tests/vectors/crypto-py.json`, which
`generate.py` there writes from this package) and the app's Kotlin code. Standard library only, Python 3.10 or newer,
no `typing`, no C extensions. Copy or install the `ipp_crypto` package as it is.

| Module | What it gives |
|---|---|
| `poseidon2` | `poseidon2_permutation(state)`, `poseidon2_hash(inputs, length=None)` = Noir's `Poseidon2::hash`, `FIELD_MODULUS` |
| `merkle` | `IncrementalTree` (the document tree: `insert`, `root`, `to_bytes`/`from_bytes`), `path(leaves, index)`, `root_from_path` |
| `csca` | `csca_leaf`, `csca_fingerprint`, `csca_root(leaves)`, `csca_path` |
| `countries` | `issuing_state(certificate_country)`: the state code of a leaf (ISO alpha-3 plus the ICAO special cases), `state_from_mrz` |
| `request` | `scope_id`, `query_hash`, `binding`, `binding_words`, `aa_challenge`, `nullifier`, the mask bits |
| `public_inputs` | `pack(circuit_id, values)`, `parse(circuit_id, data)`, `layout`, the `chip_auth` values, `nationality_text` |
| `document` | `comm_1`, `comm_2`, `private_nullifier`, `dg15_hash`, `document_leaf` (the phone's side; the registry only sees them as proof outputs) |

## Formats

`Poseidon2(a, b, ...)` is `poseidon2_hash([a, b, ...])`. `pack_be_31(bytes)` splits bytes into big-endian 31-byte
integers; the first chunk is the short one and the list is reversed (`packing.pack_be_31`).

**Trees.** A node is `Poseidon2(left, right)`, an empty leaf is 0, leaves fill from index 0. The document tree has
depth 24, the CSCA tree depth 16. The registry keeps the document tree as a frontier: depth (1 byte), size (u64be),
24 words of 32 bytes. A tree holds at most 2^depth - 1 leaves.

**Trust-anchor leaf** (from the reused ZKPassport circuit code, see `csca.py` for every field):

```
leaf      = Poseidon2(0, 0, 0, int(u8(1) || country[3] || u32be(not_after)), fingerprint, *pack_be_31(public_key))
csca_root = root of the depth-16 tree of the leaves
```

`country` is the issuing-state code of the MRZ as the circuits compare it: `reg_dsc_*` puts the leaf's code into
`comm_1` and `reg_sod_*` recomputes `comm_1` with the code from DG1, after turning Germany's `D<<` into `DEU`.
`countries.issuing_state("DE") == "DEU"`, `("EU") == "EUE"`, `("UN") == "UNO"`; the module lists every special case.

**Document leaf** (ours, `circuits/lib/ipp`):

```
dg15_hash = 0                                                             if the SOD lists no DG15
          = Poseidon2(len(dg15), *pack_be_31(dg15 zero-padded to 640 bytes))   otherwise
leaf      = Poseidon2(salt, *pack_be_31(dg1 zero-padded to 95 bytes), private_nullifier, dg15_hash)
nullifier = Poseidon2(private_nullifier, scope_id)
```

`dg15` is the whole DG15 file as read from the chip, so registration does not depend on the Active Authentication
algorithm; each `request_aa_*` circuit parses the key out of it.

**Public inputs.** 32-byte big-endian words, in the order of `public_inputs.LAYOUTS`. `parse` rejects a wrong
length and words that are not below the field modulus.

## Tests

```
pip install --require-hashes -r requirements-dev.txt
python -m pytest
```

`tests/vectors/noir.json` holds the results of the Noir functions for fixed inputs. It is written by
`circuits/vectors/generate.py` (which runs `nargo execute`), and CI fails if a fresh run differs from the committed
file. The literal values in `tests/test_request.py` are the vectors for other implementations of section 3.
