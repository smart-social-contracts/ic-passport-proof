# 0001: Proof stack, canister stack and app stack

**Status:** accepted for phase 1 (29 Nov 2026). The maintainer waived the phase-0 review gate for this run, so the
lead decided; the maintainer may revisit. Measurements are in `spikes/` and `docs/phase0/`.

## Decision

1. **Proofs: Noir circuits proven with Barretenberg UltraHonk, Keccak transcript.** We reuse ZKPassport's
   per-algorithm registration circuits (Apache-2.0) and write our own request circuit, all at one pinned nargo/bb
   version. There is no outer recursive proof: the canister verifies the sub-proofs itself.
2. **Register once, prove per request** ([protocol](../design/protocol.md) section 2). Registration proves the
   document chain once and adds a salted leaf to a document tree in the canister. Each request needs only one small
   proof of membership, disclosure, nullifier and binding.
3. **Chip presence: Active Authentication inside the request proof**, with the challenge derived from the request
   binding (R4, R5). Chip Authentication is not reported. Its transcripts can be simulated by the phone itself, so
   they prove nothing to a third party ([aa-ca.md](../phase0/aa-ca.md)). This narrows R5's "AA and/or CA" to AA, and
   the maintainer should accept that in writing. The result says `aa_fresh`, `aa_skipped` or `none_unsupported`, and a
   requester can demand `aa_fresh`.
4. **Canisters: Basilisk for the API, registries, nullifiers and change log; a small Rust canister for verification**
   (R17). *Replaced on 29 Nov 2026 by [decision 0002](0002-one-rust-canister.md): one Rust canister does both. The
   numbers below are why verification was in Rust from the start; what Basilisk was kept for is now Rust too.*
5. **App: native Kotlin**, using JMRTD/scuba (LGPL, unchanged, from Maven Central), BouncyCastle, Camera2 and
   Tesseract built from source. Our own small IC client. The prover is built from source with the NDK and called over
   JNI.

## Numbers that decided it

**Canister verification** (PocketIC, instructions per proof; [spikes/canister-verify](../../spikes/canister-verify/RESULTS.md)):

| Verifier | Groth16 (1 / 24 public inputs) | UltraHonk (log n 12 / 20) |
|---|---:|---:|
| Rust | 0.07B / 0.19B | 0.19B / 0.22B |
| Basilisk, pure Python (py_ecc) | 12.9B / 16.1B (+7.5B to prepare the key) | not attempted; estimated near or over the 40B limit |

A registration (three proofs) costs about 0.7B cycles in Rust (~$0.001), and a request (one proof) about 0.25B. Pure
Python costs 60–190 times more and comes near the limit, hence the Rust verifier. Basilisk handles the work around
the proof cheaply: an empty call is 3–4M, RSA-4096 certificate check 42M, ECDSA P-256 65M.

**Circuit sizes** (UltraHonk gates, nargo 1.0.0 / bb 6.0.0; [spikes/proving](../../spikes/proving/RESULTS.md)):

| Circuit | Gates |
|---|---:|
| CSCA→DSC, RSA-4096 SHA-256 | 204,744 |
| CSCA→DSC, ECDSA P-256 SHA-256 | 153,530 |
| DSC→SOD, RSA-2048 SHA-256 | 125,041 |
| DSC→SOD, ECDSA P-256 SHA-256 | 162,290 |
| SOD→DG integrity, SHA-256 | 77,901 |
| Disclosure (bytes / age) | 73,706 / 80,053 |
| AA in-circuit, RSA-1024 / RSA-2048, ISO 9796-2 SHA-1 | 32,210 / 58,479 |
| ZKPassport's outer aggregation of 4 proofs | 3,014,439 |

All per-document circuits are 2^17–2^20 gates. The P-521 and brainpoolP512r1 checks (up to 685k gates) need 2^20,
so the app ships a 2^20-point SRS (64 MiB); see [circuits/BENCHMARKS.md](../../circuits/BENCHMARKS.md). Only ZKPassport's outer recursion circuit (2^22) is heavy, and it is what pushed
them to a cloud prover. We drop it, so nothing heavy remains for the phone. Requests take 0.7 s (no AA) and about 2.3–3.8 s (RSA AA) on this laptop.

**Proving time on this laptop** (Ryzen 5 4650U, median of 3, bb 6.0.0; [spikes/proving](../../spikes/proving/RESULTS.md)):

| Part | 1 / 4 / 8 threads | Peak RAM |
|---|---:|---:|
| CSCA→DSC RSA-4096 | 6.4 / 2.5 / 2.2 s | 340 MB |
| DSC→SOD RSA-2048 | 3.9 / 1.6 / 1.4 s | 227 MB |
| Integrity | 2.8 / 1.2 / 1.0 s | 154 MB |
| Request-sized (`compare_age`, 80k gates) | 2.4 / 1.3 / 1.0 s | 166 MB |
| ZKPassport outer aggregation (dropped) | 87 / 39 / 37 s | 3.85 GB |
| Rarimo register (Groth16, rapidsnark) | 23.5 / 8.4 / 7.0 s | 1.08 GB + 694 MB key |

**Phone estimate (not measured, no phone available):** 16–27 s once per document, 4–6 s per request, under 0.4 GB,
against R8's 60 s on a 4 GB phone. The estimate scales by mopro's published device ratios.
`spikes/proving/phone/run-on-phone.sh` measures it on a phone with one command.

**Toolchain:** nargo 1.0.0 + bb **5.2.1** ([circuits/TOOLCHAIN](../../circuits/TOOLCHAIN)). bb 6.0.0 changed the
Fiat–Shamir challenges, and the verifier rejects its proofs. bb 5.2.1 proofs of the current ZKPassport circuits verify
with the unchanged verifier. The circuits re-measure on 5.2.1 in `circuits/BENCHMARKS.md`.

**Coverage** ([coverage](../phase0/coverage.md)): 713 CSCA certificates from 4 free official master lists (135
states). At the algorithm level, ZKPassport's circuits cover all 135 states for CSCA→DSC, and all 53 states that have
DSC data. Rarimo's circuits cover 83% of those 53 by count (90% by population), and miss P-384, RSA-3072, RSA-4096
PSS and exponent-3 RSA.

## Alternatives rejected

- **Rarimo's Circom/Groth16 circuits.** They are cheaper to verify, but:
  - they cover fewer documents;
  - each circuit variant needs its own trusted-setup ceremony;
  - their current SDK sends the SOD, the DSC and the AA signature to a server, against R1 and R18.
- **ZKPassport's app or SDK as a base.**
  - The app breaks R2, R3, R7, R9, R12 and R13 (ML Kit, Play Integrity, Firebase, 17 permissions).
  - It needs JitPack prebuilts.
  - `@zkpassport/utils` declares no licence, so we neither copy nor depend on it. We use only the circuits repo (Apache-2.0).
- **ZKPassport's OPRF-salted nullifier.** It needs their server (R18). Our nullifier is computed without one, and its
  limit is documented (protocol section 3).
- **Verifying in Basilisk.** Measured above: possible for Groth16, but expensive, and UltraHonk would come near or
  over the limit.
- **React Native / Flutter.** Worse reproducibility record. Flutter relies on Google's prebuilt engine (R12).

## Risks and what we do about them

- **Prover build for Android from source** (R12) is the largest risk: Barretenberg's Android build uses Zig and
  unhashed downloads. Phase 2 owns that build in CI. Until then the app's prover is a native-library interface.
- **bb version pinning.** The Rust verifier matches one proof format, so circuits, app prover and verifier must move
  together. `circuits/TOOLCHAIN` pins them, and CI checks a fresh proof against the verifier canister.
- **R7 and QR codes.** QR codes carry a deep link scanned by the phone's own camera app, so our app uses the camera
  only for MRZ.
- **Small AndroidX native libraries** (CameraX, DataStore) would be prebuilt binaries under R12. We avoid them; CI
  fails on any `.so` we did not build.
