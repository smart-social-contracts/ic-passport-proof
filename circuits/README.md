# Circuits

Noir circuits for [protocol v1](../docs/design/protocol.md), proven with Barretenberg UltraHonk (Keccak transcript,
`bb ... -t evm`) and verified in the canister by zkVerify's `ultrahonk-no-std`.

| Circuit (`circuit_id`) | Proves | Gates |
|---|---|---:|
| `reg_dsc_rsa4096_sha256` | A CSCA under the trust-anchor root signed the DSC certificate. RSA-4096 with the public exponent 65537, PKCS#1 v1.5, SHA-256 | 116,904 |
| `reg_dsc_p384_sha384` | The same for ECDSA P-384, SHA-384 | 395,370 |
| `reg_sod_rsa2048_sha256` | That DSC signed the document's signed attributes; derives the private nullifier. RSA-2048, PKCS#1 v1.5, SHA-256 | 126,190 |
| `reg_sod_p256_sha256` | The same for ECDSA P-256, SHA-256 | 164,212 |
| `reg_dg_sha256` | DG1 and DG15 are the files the SOD lists (or it lists no DG15); outputs the document leaf. SHA-256 | 136,181 |
| `request_noaa` | A leaf of the document tree answers the query; `chip_auth` is `none_unsupported` or `aa_skipped` | 6,338 |
| `request_aa_rsa` | The same, and the chip signed this request's challenge: `chip_auth` is `aa_fresh`. RSA-1024, 1536 or 2048, e = 3 or 65537, SHA-1 or SHA-256 | 116,777 |

Registration takes one `reg_dsc_*`, one `reg_sod_*` and one `reg_dg_*` proof, chained by the commitments `comm_1`
and `comm_2`. The DSC certificate (TBS) may be up to 700 bytes, the eContent 700, the signed attributes 256 and
DG15 640. [`PUBLIC_INPUTS.md`](PUBLIC_INPUTS.md) lists every circuit's public inputs,
[`BENCHMARKS.md`](BENCHMARKS.md) proving time and memory, and [`../crypto-py`](../crypto-py) the formats
(leaf, trust-anchor leaf, trees).

The registration circuits are adapted from ZKPassport's (Apache-2.0, [`vendor/zkpassport`](vendor/zkpassport)).
What is ours: the trust-anchor root is the plain root of the CSCA tree; `reg_dg_*` reads the data group hashes
from their place in the SOD instead of searching for them, binds DG15 and outputs our leaf; and the request
circuits, with Active Authentication, are new.

## Toolchain

[`TOOLCHAIN`](TOOLCHAIN) pins nargo and bb by version, URL and sha256, and names the verifier revision they match.

| Tool | Version | Why this one |
|---|---|---|
| nargo | 1.0.0 | The reused ZKPassport circuits need `compiler_version >= 1.0.0`. |
| bb | 5.2.1 | The verifier implements the bb v5 transcript. 5.2.1 is the last v5 release. |
| verifier | `ultrahonk-no-std` @ `689f627` | Fixed by the canister ([decision 0001](../docs/decisions/0001-stack.md)). |

Measured on 29 Nov 2026 with `verifier-check` (the verifier crate, built natively):

| Prover | Proofs (`-t evm`) | Verifier result |
|---|---|---|
| bb 5.0.0, nargo 1.0.0 artifacts | a two-input Poseidon2 circuit | accepted |
| bb 5.2.1, nargo 1.0.0 artifacts | `toolchain_check`; ZKPassport `sig_check_dsc` RSA-4096, `sig_check_id_data` RSA-2048, `data_check_integrity`, `compare_age` | accepted |
| bb 6.0.0, nargo 1.0.0 artifacts | ZKPassport `sig_check_dsc` RSA-4096, `compare_age` | **rejected**: "Sumcheck Failed" |

bb 6.0.0 made the Fiat-Shamir challenges full-width, so v5 and v6 proofs and keys are incompatible in both
directions. Moving to bb 6 means a verifier for the v6 transcript first; `check-toolchain.sh` fails if the two drift.

## Commands

Third-party code (nargo, bb, cargo and what they download) runs inside [`sandbox.sh`](sandbox.sh) on a developer
machine. `B` is a build directory outside the repository (default `~/dev/ic-passport-proof-build/circuits`).

```
circuits/sandbox.sh bash -c 'circuits/install-toolchain.sh $B/home/bin'   # nargo and bb, sha256 checked
circuits/sandbox.sh circuits/deps.sh fetch                                # Noir dependencies at pinned commits
circuits/sandbox.sh circuits/check-toolchain.sh                           # prove, then verify with the verifier crate
circuits/sandbox.sh bash -c 'cd circuits && nargo test --workspace'       # Noir tests of the libraries
circuits/sandbox.sh circuits/scripts/check-diagnostics                    # compile every circuit into circuits/target; no new compiler report
circuits/sandbox.sh bash -c 'cd circuits && python -m pytest'             # execute the circuits on the synthetic passports
circuits/sandbox.sh circuits/scripts/check-fixtures                       # the committed proofs, with the verifier crate
circuits/sandbox.sh circuits/deps.sh verify                               # nothing unpinned was used
```

After a change to a circuit or a format:

```
circuits/sandbox.sh circuits/scripts/check-diagnostics --write   # DIAGNOSTICS.json; then write the verdict of each new place
circuits/sandbox.sh circuits/vectors/generate.py          # crypto-py/tests/vectors/noir.json
circuits/sandbox.sh circuits/scripts/public-inputs        # PUBLIC_INPUTS.md
circuits/sandbox.sh circuits/scripts/make-fixtures        # circuits/fixtures: new proofs and keys
circuits/sandbox.sh circuits/scripts/benchmark            # BENCHMARKS.md
circuits/sandbox.sh bash -c 'circuits/scripts/build-app-assets $B/app-assets && cp $B/app-assets/manifest.json circuits/app-assets.manifest.json'
```

## The app's circuit files

`circuits/scripts/build-app-assets <out-dir>` writes what the app ships in `assets/circuits/`: for each circuit
the compiled program (`<circuit_id>.json`: Noir version, ABI and bytecode, without the machine's paths) and its
verification key (`<circuit_id>.vk`), plus a `manifest.json` with the toolchain versions and the sha256 of every
file. It compiles everything from scratch twice and fails if the results differ.
[`app-assets.manifest.json`](app-assets.manifest.json) is the committed manifest: CI builds the files again on
another machine and compares, so the hashes there are the ones a rebuild must give. The keys are the same files
as `fixtures/vk/`, the ones the verifier canister must hold.

The Python scripts need `pytest` only (`crypto-py/requirements-dev.txt`).

CI ([`circuits.yml`](../.github/workflows/circuits.yml)) runs the same scripts without the sandbox.

## Layout

| Path | What |
|---|---|
| `TOOLCHAIN`, `install-toolchain.sh` | Pinned nargo and bb. |
| `deps.lock`, `deps.sh` | Noir dependencies pinned by commit. nargo has no lock file, so `deps.sh` fills its cache itself. |
| `verifier-check/` | Small Rust program: checks a proof with the same crate and revision as the verifier canister. |
| `toolchain_check/` | The smallest useful circuit, used by `check-toolchain.sh`. |
| `bin/<circuit_id>/` | The circuits: one thin `main.nr` each. |
| `lib/ipp/` | Our formats: the document leaf, the DG15 commitment, the nullifier, the AA challenge. |
| `lib/registration/` | The trust-anchor check, the data group hashes of the SOD, the leaf. |
| `lib/request/` | Opening a leaf, the query (age, expiry, nationality), the outputs. |
| `lib/aa/` | Active Authentication with RSA: the DG15 key and the ISO/IEC 9796-2 signature. |
| `vendor/zkpassport/` | Noir libraries reused from zkpassport/circuits (Apache-2.0), with the commit and the changes. |
| `vectors/` | Runs the Noir functions that [`ipp_crypto`](../crypto-py) mirrors and writes its test vectors. |
| `scripts/` | `check-diagnostics`, `make-fixtures`, `check-fixtures`, `prove-request` (answers a registry request with a synthetic passport), `public-inputs`, `benchmark`, `build-app-assets`. |
| `DIAGNOSTICS.json` | What `nargo compile` reports about the circuits, each place with the verdict of its review. `check-diagnostics` fails on anything else. |
| `tests/` | Executes the circuits on the [synthetic passports](../tools/synthetic-passport): outputs and refusals. |
| `fixtures/` | Proofs, keys and manifests for the canister tests. |
