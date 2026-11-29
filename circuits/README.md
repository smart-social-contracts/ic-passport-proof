# Circuits

Noir circuits for [protocol v1](../docs/design/protocol.md), proven with Barretenberg UltraHonk (Keccak transcript,
`bb ... -t evm`) and verified in the canister by zkVerify's `ultrahonk-no-std`.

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
circuits/sandbox.sh bash -c 'cd circuits && nargo test --workspace'       # Noir tests
circuits/sandbox.sh circuits/vectors/generate.py                          # rewrite crypto-py/tests/vectors/noir.json
circuits/sandbox.sh circuits/deps.sh verify                               # nothing unpinned was used
```

CI ([`circuits.yml`](../.github/workflows/circuits.yml)) runs the same scripts without the sandbox.

## Layout

| Path | What |
|---|---|
| `TOOLCHAIN`, `install-toolchain.sh` | Pinned nargo and bb. |
| `deps.lock`, `deps.sh` | Noir dependencies pinned by commit. nargo has no lock file, so `deps.sh` fills its cache itself. |
| `verifier-check/` | Small Rust program: checks a proof with the same crate and revision as the verifier canister. |
| `toolchain_check/` | The smallest useful circuit, used by `check-toolchain.sh`. |
| `lib/ipp/` | Our formats: the document leaf, the DG15 commitment, the nullifier, the AA challenge. |
| `vendor/zkpassport/` | Noir libraries reused from zkpassport/circuits (Apache-2.0), with the commit and the changes. |
| `vectors/` | Runs the Noir functions that [`ipp_crypto`](../crypto-py) mirrors and writes its test vectors. |
