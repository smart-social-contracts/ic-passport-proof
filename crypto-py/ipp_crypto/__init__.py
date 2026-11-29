"""Reference encodings of ic-passport-proof protocol v1 (docs/design/protocol.md).

Pure Python, standard library only, so that the registry canister (Basilisk), the tools and the tests share one
implementation. Each module documents the format it implements:

- poseidon2: the hash of the circuits
- merkle: the document tree and tree paths
- csca: the trust-anchor leaf and root
- countries: the state code of a leaf, from the country of a CSCA certificate
- request: scope_id, query_hash, binding, aa_challenge, nullifier
- public_inputs: packing and parsing the public inputs of every circuit
- document: the registration commitments and the document leaf (phone and tests)
"""
