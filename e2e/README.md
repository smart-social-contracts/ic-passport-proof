# Host end-to-end test

`e2e/run.sh` runs the whole system on one machine: the two canisters on a local IC, the requester example, and the
Android app's core on a JVM with the phone's prover library built for x86-64. There is no phone, so this is the closest
the project has to "the product works". **Synthetic test data only:** a registry installed in test mode, the two
synthetic passports of [`tools/synthetic-passport`](../tools/synthetic-passport) (state `UTO`), their made-up trust
anchors. Every result says `environment = "test"` and verifies nothing about a real document.

```
e2e/run.sh          # about 2 GB of build folder on the first run; IPP_E2E_BUILD sets where (default ~/dev/ic-passport-proof-build/e2e)
```

CI runs it nightly, by hand, and on pull requests that change the test ([`e2e.yml`](../.github/workflows/e2e.yml)).
On a developer machine every third-party step runs in its area's sandbox (`canisters/sandbox.sh`,
`circuits/sandbox.sh`, `app/prover-native/sandbox.sh`, `app/tools/sandbox.sh`).

## What it does

1. **Builds** the canister wasm files (`canisters/scripts/build.sh`), `libippprover.so` for this machine from the
   prover's own sources and compiler ([`prover-host.sh`](prover-host.sh)), the SRS (`srs.sh`, sha256 checked), and the
   app's circuit files (`build-app-assets`, compared with `circuits/app-assets.manifest.json`).
2. **Starts** `canisters/scripts/deploy-local.sh`: PocketIC 16.1.0 with its HTTP gateway, the verifier with the
   circuits' keys, a test-mode registry with the synthetic trust anchors.
3. **Asks**: the requester ([`examples/requester`](../examples/requester)) creates four requests with its own
   Ed25519 identity, through signed v3 calls whose certificates it checks.
4. **Answers**, in the JVM test [`HostEndToEndTest`](../app/core/src/test/kotlin/org/smartsocialcontracts/passportproof/core/e2e/HostEndToEndTest.kt)
   (Gradle task `:core:e2eTest`), with the app's own classes in the order the app uses them:
   `request_info` as a certified call through `IcAgent` and `IcHttpTransport` to the gateway, with the local root key
   (which recomputes scope id, binding and the AA challenge); `Consent`; the MRZ typed as zone lines (`MrzParser`); the
   chip, replayed from the synthetic document, with the Active Authentication answer to the request's challenge made by
   the synthetic-passport tool; `ChipChecks`; then `ProofFlow` with `NoirWitnessBuilder` and `libippprover.so` over
   JNI: trust anchors, three registration proofs, `register_document`, the latest tree, the request proof, its check
   against the request, `submit_proof`. Every proof is verified by the verifier canister.
5. **Reads** the results with the requester, and checks them against what the app received.

| Request | Document | Asks | Must give |
|---|---|---|---|
| 1 | `rsa_aa` (RSA-4096 CSCA, RSA-2048 DSC, RSA-1024 AA) | nationality, age 18, not expired, fresh AA | `UTO`, 18, expiry checked, `aa_fresh`, `test` |
| 2 | `ecdsa_noaa` (P-384 CSCA, P-256 DSC, no DG15) | nationality, age 18, not expired | `UTO`, 18, expiry checked, `none_unsupported`, `test` |
| 3 | `ecdsa_noaa` | the same and fresh AA | refused by the app before any proof is made; the request stays open |
| 4 | the proof of request 1, sent again to request 1 and to request 4 (same scope) | | both refused; request 4 stays open |

The step times are printed at the end and kept in `$IPP_E2E_BUILD/run/timings.txt` (CI: the `e2e-report` artifact).

## Measured

The maintainers' laptop (Ryzen 5 PRO 4650U, shared with other jobs at a load of 8 to 11), 29 Nov 2026, main at
`c1ce83c` plus this test; the proofs use four threads.

| Step | Wall time |
|---|---:|
| `deploy-local.sh` up (install, keys, trust anchors) | 7.1 s |
| requester `create-request` (two certified calls, each BLS check in pure Python) | 2.3–2.8 s |
| requester `result` | 1.3–1.4 s |
| `request_info`, certified call through the app's client | 0.2–0.6 s |
| `rsa_aa`: Active Authentication answer by the synthetic-passport tool (it regenerates the document each time) | 7.7 s |
| `rsa_aa`: prove `reg_dsc_rsa4096_sha256` / `reg_sod_rsa2048_sha256` / `reg_dg_sha256` | 3.9 / 3.4 / 3.5 s |
| `rsa_aa`: `register_document` (3 proofs verified by the verifier canister) | 0.54 s |
| `rsa_aa`: prove `request_aa_rsa`, then `submit_proof` | 3.5 s, 0.33 s |
| `rsa_aa`: the whole `ProofFlow.run` | 15.4 s |
| `ecdsa_noaa`: prove `reg_dsc_p384_sha384` / `reg_sod_p256_sha256` / `reg_dg_sha256` | 16.0 / 7.4 / 3.7 s |
| `ecdsa_noaa`: `register_document`; prove `request_noaa`; `submit_proof` | 0.39 s; 0.31 s; 0.30 s |
| `ecdsa_noaa`: the whole `ProofFlow.run` | 28.2 s |
| `ecdsa_noaa` with fresh AA required: refused | before any proof (0.00 s) |
| each refused replay | 0.24 s |
| the JVM test task, Gradle included | 66 s |

Builds on the laptop: `libippprover.so` for x86-64 in 11 minutes the first time (8.5 of them compiling, six jobs), the
circuit files in 4.6 minutes, the canister wasm files in 1.5 minutes once the crates were downloaded. Built outputs are
kept: the library is built again only when its sources change, the circuit files when the manifest does.

On a GitHub `ubuntu-24.04` runner with nothing cached (the first CI run, 29 Nov 2026), `run.sh` took 14 minutes:
`libippprover.so` 7.0 min, the circuit files 1.9, Gradle 1.3, the canister wasm files and `deploy_local` 1.7. Then
`rsa_aa`'s whole flow took 13.1 s (proofs 3.2 / 3.0 / 3.2 s and 2.9 s for the request), `ecdsa_noaa`'s 18.8 s
(10.2 / 4.6 / 3.2 s and 0.24 s), `register_document` 0.27–0.29 s, `submit_proof` 0.20–0.25 s, a refused replay 0.21 s.

## What it proves, and what it does not

It shows that the pieces built separately work together, over the real interfaces: the requester's signed calls and
certificate checks; the app's IC client against a real replica's certificates and delegations; the app's witness
builder with the real circuits and the real prover code (same Rust, same Barretenberg, same compiler, built for
x86-64), checked by the real verifier canister; the binding of each proof to its request; refusal of replays; the
test-mode marking all the way to the requester.

It does **not** show:

- **a phone.** No Android runtime, no APK, no arm64 library, no phone's speed or memory (R8), no Android Keystore;
- **a real chip or NFC.** No BAC or PACE, no secure messaging, no APDUs, no reading over the air; the chip's files are
  replayed and its Active Authentication answer is computed from the synthetic document's private key;
- **a real passport or real trust anchors.** The documents, their issuer and their CSCAs are made up;
- **the IC mainnet.** PocketIC's subnets, keys and costs stand in for it;
- the app's screens and the user's choices: the test takes the decisions the holder would.

## Notes

- Gradle runs for the `core` module only (`--configure-on-demand`), with `app/tools/build.sh`'s flags: a JVM test needs
  neither the Android modules nor the APK's assets.
- `IPP_E2E_CANISTER_ARTIFACTS=<canister build folder>` copies an existing build's `pocket-ic`, `ipp_verifier.wasm` and
  `registry.wasm` instead of building them (it checks that the registry wasm embeds every source file of this
  checkout unchanged). `GRADLE`, `TOOLS` and `GRADLE_RO_DEP_CACHE` are passed to `app/tools/sandbox.sh`.
- Ubuntu 22.04 has libstdc++ 12, and Barretenberg needs the headers of 13. `prover-host.sh` then compiles against the
  headers of the installed runtime's own `libstdc++-12-dev` (downloaded, sha256 pinned, unpacked into the build folder)
  with [`host/format_shim.hpp`](host/format_shim.hpp) for the one `std::format` call. CI (Ubuntu 24.04) needs neither.
- `libippprover.so` is built again only when its sources change (a stamp next to it; in CI, a cache).
