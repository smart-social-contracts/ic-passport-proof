# Circuits

Noir circuits for [protocol v1](../docs/design/protocol.md), proven with Barretenberg UltraHonk (Keccak transcript,
`bb ... -t evm`) and verified in the canister by zkVerify's `ultrahonk-no-std`.

| Circuits (`circuit_id`) | Prove |
|---|---|
| `reg_dsc_<key>_<hash>` | A CSCA under the trust-anchor root signed the DSC certificate, with `<key>` and `<hash>` |
| `reg_sod_<key>_<hash>` | That DSC signed the document's signed attributes; derives the private nullifier |
| `reg_dg_<hash>` | DG1 and DG15 are the files the SOD lists (or it lists no DG15); outputs the document leaf. The data groups and the eContent are hashed with `<hash>` |
| `reg_dg_<data groups>_sa_<eContent>` | The same for a SOD whose data groups use another hash than the SignerInfo's digest of the eContent |
| `request_noaa` | A leaf of the document tree answers the query; `chip_auth` is `none_unsupported` or `aa_skipped` |
| `request_aa_rsa` | The same, and the chip signed this request's challenge: `chip_auth` is `aa_fresh`. RSA-1024, 1536 or 2048, e = 3 or 65537, SHA-1 or SHA-256 |
| `request_aa_ecdsa_<curve>` | The same for a chip with an ECDSA key on `p256` or `brainpoolp256r1`, SHA-1 or SHA-256 |

Registration takes one `reg_dsc_*`, one `reg_sod_*` and one `reg_dg_*` proof, chained by the commitments `comm_1`
and `comm_2`. There is one circuit per algorithm that real documents use
([coverage](../docs/phase0/coverage.md)), 48 in all:

| Step | `<key>`: `<hash>` |
|---|---|
| `reg_dsc` | `rsa3072`: sha256 · `rsa3072_pss`: sha256 · `rsa3072_e3_pss`: sha256 · `rsa4096`: sha1, sha256 · `rsa4096_pss`: sha256 · `rsa4096_e3`: sha1 · `rsa4096_e3_pss`: sha256 · `p256`: sha256 · `p384`: sha256, sha384 · `p521`: sha512 · `brainpoolp256r1`: sha256 · `brainpoolp384r1`: sha384 · `brainpoolp512r1`: sha512 |
| `reg_sod` | `rsa2048`: sha1, sha256 · `rsa2048_pss`: sha256 · `rsa3072`: sha256 · `rsa3072_pss`: sha256 · `rsa4096`: sha256 · `rsa4096_pss`: sha256 · `p256`: sha256 · `p384`: sha384 · `p521`: sha512 · `brainpoolp256r1`: sha256 · `brainpoolp384r1`: sha384 · `brainpoolp512r1`: sha512 |
| `reg_dg` | one hash: sha1, sha256, sha384, sha512 · two hashes (`<data groups>_sa_<eContent>`): each of the 12 pairs of different ones |

- `rsa<bits>` signs with PKCS#1 v1.5 and `rsa<bits>_pss` with RSASSA-PSS (MGF1 with the same hash, a salt of up
  to 64 bytes). The trust-anchor leaf does not hold a CSCA's public exponent, so a `reg_dsc_rsa*` circuit computes
  with one: 65537, or 3 where the key says `_e3` (China and Korea with PSS, the Holy See with SHA-1). A
  `reg_sod_rsa*` circuit reads the exponent from the DSC certificate; Ireland's is 3.
- An ECDSA key may name its curve or spell it out; the circuits read neither and verify on their own curve.
- `reg_dg_<hash>` hashes the data groups and the eContent with one hash. A SOD may name one hash for its data groups
  (the LDS Security Object's `hashAlgorithm`) and digest the eContent with another (the SignerInfo's
  `digestAlgorithm`, which the signed attributes hold): SHA-1 data groups under SHA-256, for example. Each of the 12
  pairs has `reg_dg_<data groups>_sa_<eContent>`, `sa` standing for the signed attributes, as in ZKPassport's
  `data_check_integrity_sa_<x>_dg_<y>`. The circuit reads the LDS Security Object for the OID of the first hash only,
  and looks for the digest under the second in the signed attributes. A circuit refuses a document of any other pair.
- The DSC certificate (TBS) may be up to 1200 bytes, the eContent 700, the signed attributes 256 and DG15 640.
- Four circuits have more than 2^19 gates and need a 2^20 SRS: `reg_dsc` and `reg_sod` for `p521` and
  `brainpoolp512r1`. Every other one fits 2^19.

[`PUBLIC_INPUTS.md`](PUBLIC_INPUTS.md) lists every circuit's public inputs, [`BENCHMARKS.md`](BENCHMARKS.md) its
gates, proving time and memory, and [`../crypto-py`](../crypto-py) the formats (leaf, trust-anchor leaf, trees).

**A new variant** is a line in [`scripts/generate-circuits`](scripts/generate-circuits), which writes
`bin/<circuit_id>/` from one template per kind of circuit, and a profile in
[`tools/synthetic-passport`](../tools/synthetic-passport) whose document exercises it; then the commands under
"After a change" below. `request_noaa` and `request_aa_rsa` are written by hand.

The registration circuits are adapted from ZKPassport's (Apache-2.0, [`vendor/zkpassport`](vendor/zkpassport)).
What is ours: the trust-anchor root is the plain root of the CSCA tree; `reg_dg_*` reads the data group hashes
from their place in the SOD instead of searching for them, binds DG15 and outputs our leaf; a CSCA's RSA exponent
is fixed; and the request circuits, with Active Authentication, are new.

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
circuits/sandbox.sh bash -c 'app/prover-native/srs.sh $HOME/.bb-crs'      # the pinned SRS where bb looks for it, once (see below)
circuits/sandbox.sh circuits/check-toolchain.sh                           # prove, then verify with the verifier crate
circuits/sandbox.sh bash -c 'cd circuits && nargo test --workspace'       # Noir tests of the libraries
circuits/sandbox.sh circuits/scripts/check-diagnostics                    # compile every circuit into circuits/target; no new compiler report
circuits/sandbox.sh bash -c 'cd circuits && python -m pytest'             # execute the circuits on the synthetic passports; prove a sample
circuits/sandbox.sh circuits/scripts/check-fixtures                       # the committed proofs, with the verifier crate
circuits/sandbox.sh circuits/deps.sh verify                               # nothing unpinned was used
```

After a change to a circuit or a format:

```
circuits/sandbox.sh circuits/scripts/generate-circuits    # bin/reg_*, bin/request_aa_ecdsa_* and Nargo.toml, after a change to its tables or templates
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
as `fixtures/vk/`, the ones the registry canister must hold.

The Python scripts need `pytest` only (`crypto-py/requirements-dev.txt`).

The sandbox has a network of its own, empty, and downloads only through a proxy that tunnels to the hosts of
`tools/sandbox-net/hosts/circuits.txt` (GitHub, crates, the SRS host): see
[tools/sandbox-net/README.md](../tools/sandbox-net/README.md) for how it works and how to add a host. bb fetches its SRS
over plain http with a client that ignores proxies, so in the sandbox it must find the pinned one (sha256 checked) in
`~/.bb-crs` first: that is the `srs.sh` line above, once per build folder.

CI ([`circuits.yml`](../.github/workflows/circuits.yml)) runs the same scripts without the sandbox.

## Layout

| Path | What |
|---|---|
| `TOOLCHAIN`, `install-toolchain.sh` | Pinned nargo and bb. |
| `deps.lock`, `deps.sh` | Noir dependencies pinned by commit. nargo has no lock file, so `deps.sh` fills its cache itself. |
| `verifier-check/` | Small Rust program: checks a proof with the same crate and revision as the registry canister's verifier. |
| `toolchain_check/` | The smallest useful circuit, used by `check-toolchain.sh`. |
| `bin/<circuit_id>/` | The circuits: one thin `main.nr` each, all but two written by `scripts/generate-circuits`. |
| `lib/ipp/` | Our formats: the document leaf, the DG15 commitment, the nullifier, the AA challenge. |
| `lib/registration/` | The trust-anchor check, the data group hashes of the SOD, the leaf. |
| `lib/request/` | Opening a leaf, the query (age, expiry, nationality), the outputs. |
| `lib/aa/` | Active Authentication: the RSA or EC key of DG15, the ISO/IEC 9796-2 signature of an RSA key, the digest an ECDSA key signs. |
| `vendor/zkpassport/` | Noir libraries reused from zkpassport/circuits (Apache-2.0), with the commit and the changes. |
| `vectors/` | Runs the Noir functions that [`ipp_crypto`](../crypto-py) mirrors and writes its test vectors. |
| `scripts/` | `generate-circuits`, `check-diagnostics`, `make-fixtures`, `check-fixtures`, `prove-request` (answers a registry request with a synthetic passport), `public-inputs`, `benchmark`, `build-app-assets`. |
| `DIAGNOSTICS.json` | What `nargo compile` reports about the circuits, each place with the verdict of its review. `check-diagnostics` fails on anything else. |
| `tests/` | Executes the circuits on the [synthetic passports](../tools/synthetic-passport): outputs and refusals. `test_variants.py` registers one document per algorithm family and proves a sample. |
| `fixtures/` | Proofs and manifests of two documents for the canister tests, and the key of every circuit. |
