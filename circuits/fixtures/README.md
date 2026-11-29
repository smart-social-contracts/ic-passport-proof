# Fixtures

Proofs made from two synthetic passports of [`tools/synthetic-passport`](../../tools/synthetic-passport), `rsa_aa`
and `ecdsa_noaa`, for the canister tests. **Synthetic test data**: the documents, their state `UTO` and their CSCAs are invented, and a
proof here verifies nothing about a real document.

Written by `circuits/scripts/make-fixtures` with the toolchain of [`TOOLCHAIN`](../TOOLCHAIN) (`bb prove -t evm`,
every proof checked with `bb verify`). Proofs are randomised, so a rerun rewrites the `.proof` files; keys and
public inputs only change when a circuit or a format changes.

| File | Content |
|---|---|
| `csca_proposal.json` | An `ipp-csca-proposal/1` that adds both test CSCAs (country `UT`, source `synthetic`). |
| `rsa_aa.json`, `ecdsa_noaa.json` | One manifest per profile; file names in it are relative to this directory. |
| `vk/<circuit_id>.vk` | The verification key of every circuit (`bb write_vk -t evm`), 1,888 bytes each: also of the circuits no proof here uses. A verifier canister must hold them all. |
| `<profile>/<name>.proof`, `.public_inputs` | A proof and its public inputs (32-byte words, see [`PUBLIC_INPUTS.md`](../PUBLIC_INPUTS.md)). |
| `<profile>/<name>.inputs.toml` | Everything the prover fed the circuit, private inputs included (the `Prover.toml`): what a phone must derive from the chip files in [`documents/<profile>`](../../tools/synthetic-passport/documents), the registry's leaves and its own salts. |

## Manifest

| Key | Content |
|---|---|
| `csca_proposal` | The proposal file. |
| `csca_root` | The trust-anchor root after applying the proposal to an **empty** registry: two leaves, appended in the proposal's `add` order. The registration proofs are made against this root. |
| `vks` | `circuit_id` → key file, for every circuit the profile uses. |
| `registration` | The three proofs of `register_document`, in order: `reg_dsc_*`, `reg_sod_*`, `reg_dg_*`. |
| `leaf`, `tree_root` | The document leaf the registration yields, and the root of a document tree that holds only this leaf. |
| `requests` | Two answered requests against that tree. `request` holds the request as a registry would (ids, nonce, `scope_id`, `binding`, …), `outputs` the proof's public inputs by name. |
| `rejected` | What a registry must refuse for `requests[0]`, with the reason in `why`. |

`request_1` asks for nationality, age 18, validity and, for `rsa_aa`, a fresh Active Authentication signature.
`request_2` is the same document in another scope without Active Authentication: `chip_auth` is `aa_skipped` for
`rsa_aa` and `none_unsupported` for `ecdsa_noaa`, and the nullifier differs from `request_1`.

A registry issues its own nonce, so its requests need new proofs: `circuits/scripts/prove-request <profile>`
answers a request read from stdin with the same documents.

## What has no fixture

These cannot exist as proofs; [`circuits/tests`](../tests) checks that the circuits refuse them:

- an Active Authentication signature over another challenge, or reused under another binding;
- a `request_noaa` proof with `chip_auth` `none_unsupported` for a document whose SOD lists DG15;
- a registration that leaves out the DG15 its SOD lists, or supplies another one.
