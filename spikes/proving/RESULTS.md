# Phase 0: proof generation cost (R8)


> **Licence note.** `zkpassport/gen.ts` builds its inputs with `@zkpassport/utils`, which declares no licence. It is
> used here only to measure, and is not part of the product: the product's input generation is our own
> (`tools/synthetic-passport/`, `crypto-py/`). Don't copy code from it.

Measured 28–29 Nov 2026 on the maintainers' laptop. **No phone was attached**, so every phone figure
below is an estimate or a third-party claim, and is labelled as one. Everything in "Measured" ran on this host:

- CPU: AMD Ryzen 5 PRO 4650U (Zen 2), 6 cores / 12 threads, boosting to about 3.8 GHz.
- 38 GB RAM, shared with other jobs.
- Load average 2.3–11 during the runs.

Each figure is the median of 3 runs. Thread counts were set with both `taskset` (distinct physical cores
first) and the prover's own setting (`HARDWARE_CONCURRENCY` for bb, `OMP_NUM_THREADS` for rapidsnark).
Peak RSS comes from `/usr/bin/time -v`. Synthetic documents only.

## 1. Measured, host

Profile: CSCA RSA-4096 + SHA-256 signs the DSC; DSC RSA-2048 PKCS#1 v1.5 + SHA-256 signs the SOD;
data-group hashes are SHA-256. Times are prove times in seconds at 1 / 4 / 8 threads, without witness
generation (that column is separate).

| Stack | Circuit (part) | Gates / constraints | Witness gen | Prove 1 / 4 / 8 thr | Peak RSS | Proof | VK | Key / SRS to ship |
|---|---|---|---|---|---|---|---|---|
| ZKPassport, UltraHonk, bb 6.0.0 | `sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256` (doc) | 204,744 gates (2^18) | 0.40 s | 6.35 / 2.45 / 2.21 | 340 MB | 14,656 B | 3,680 B | SRS 2^18 pts = 16 MiB (shared) + 1.4 MB ACIR |
| ″ | `sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256` (doc) | 125,041 (2^17) | 0.32 s | 3.93 / 1.59 / 1.41 | 227 MB | 14,656 B | 3,680 B | 1.5 MB ACIR |
| ″ | `data_check_integrity_sa_sha256_dg_sha256` (doc) | 77,901 (2^17) | 0.05 s | 2.81 / 1.17 / 1.01 | 154 MB | 14,656 B | 3,680 B | 0.4 MB ACIR |
| ″ | `compare_age` (request) | 80,053 (2^17) | 0.19 s | 2.44 / 1.27 / 0.98 | 166 MB | 14,656 B | 3,680 B | 1.6 MB ACIR |
| ″ | `disclose_bytes` (request) | 73,706 (2^17) | 0.18 s | 2.32 / 1.02 / 0.95 | 165 MB | 14,656 B | 3,680 B | 1.5 MB ACIR |
| ″ | `outer_count_4` aggregation (cloud-proved by ZKPassport) | 3,014,439 (2^22) | 0.02 s ¹ | 87.1 / 38.5 / 36.6 | **3,853 MB** | 14,656 B | 3,680 B | SRS 2^22 pts = 256 MiB |
| ″ ECDSA | `sig_check_dsc_tbs_700_ecdsa_nist_p256_sha256` (doc) | 153,530 (2^18) | 1.27 s | 5.49 / 2.09 / 1.78 ² | 268 MB | 14,656 B | 3,680 B | 2.5 MB ACIR |
| ″ ECDSA | `sig_check_id_data_tbs_700_ecdsa_nist_p256_sha256` (doc) | 162,290 (2^18) | 1.24 s | 5.22 / 2.14 / 1.89 ² | 299 MB | 14,656 B | 3,680 B | 3.0 MB ACIR |
| Rarimo, Groth16, rapidsnark 0.0.7 | `registerIdentity_1_256_3_5_576_248_NA` (doc) | 1,509,183 constraints, 1,485,680 wires (2^21) | 5.52 s (wasm) | 23.5 / 8.40 / 6.95 | 1,079 MB ³ | 256 B (810 B JSON) | 832 B (3,252 B JSON) | **zkey 694 MB** (327 MB zipped) + 12.9 MB witness .dat |
| ″ | `queryIdentity` (request) | 23,427 (2^15) | 0.17 s (wasm) | 0.86 / 0.32 / 0.25 | 29 MB | 256 B | 1,984 B (6,959 B JSON) | zkey 14.5 MB + 3.3 MB wasm |
| (R5) AA in-circuit, Noir | RSA-2048, ISO/IEC 9796-2 scheme 1 + SHA-1, 8-byte challenge | 58,479 gates (2^16) | – | not proven | – | – | – | – |
| ″ | the same with RSA-1024 | 32,210 (2^15) | – | not proven | – | – | – | – |

¹ For the outer circuit the recursive verification is a bb black box, so almost all the work is in "prove".
² Measured at load 6–10, against 2–4 for the RSA rows. bb at 1 thread runs about 1.7× slower at load 10
(the RSA DSC took 10.8 s vs 6.35 s), so the ECDSA 1-thread figures are pessimistic.
³ This includes the zkey's 694 MB of mmapped file pages. The kernel can drop those clean pages under pressure.

"Peak RSS" is the largest of the three per-thread-count medians. "VK" for Groth16 is the computed
uncompressed size of α, β, γ, δ and the IC points; the published JSON size is in brackets.

Totals for one document, RSA profile, host:

| | Per document (CSCA→DSC + DSC→SOD + integrity) | Per request | Notes |
|---|---|---|---|
| ZKPassport | witness 0.8 s; prove 13.1 / 5.2 / 4.6 s; peak 340 MB | `compare_age` 0.2 + 2.4 / 1.3 / 1.0 s, 166 MB | plus `outer_count_4` (37–87 s, 3.9 GB) if the proofs must be aggregated |
| Rarimo | witness 5.5 s (wasm); prove 23.5 / 8.4 / 7.0 s; 1.1 GB | `queryIdentity` 0.2 + 0.9 / 0.3 / 0.25 s, 29 MB | CSCA→DSC and AA happen on chain, outside ZK (section 4) |

Other measured facts:

- **bb's low-memory mode saves nothing in 6.0.0.**
  - `--slow_low_memory` (also `BB_SLOW_LOW_MEMORY=1`) ran from −4% to +28% slower on the subcircuits at
    4 threads, and its peak RSS was the same or higher on every circuit. Subcircuits: e.g. DSC 385 vs 336 MB.
    Outer at 4 threads: 3,829 vs 3,845 MB.
  - Under a hard 3 GB memory cap (`systemd-run -p MemoryMax=3G -p MemorySwapMax=0`, TMPDIR on disk),
    `outer_count_4` was OOM-killed after about 7 s in both modes ([logs/misc/outer-cap3G-*](logs/misc)).
  - The cause is in `polynomials/backing_memory.hpp` (aztec-packages v6.0.0): it maps its temp files
    `MAP_PRIVATE`. Written pages become private anonymous memory and never go back to the file. The 34
    sparse temp files it left behind held no data (`du` of their directory: 4 KB).
  - So **`outer_count_4` cannot be proven in under ~3.9 GB**, which rules it out on a 4 GB phone.
- **The transcript hash barely matters.** `-t evm` (Keccak) vs the default `noir-recursive` (Poseidon2),
  same circuits at similar load:
  - DSC: 6.30 / 2.57 / 2.26 s vs 6.35 / 2.45 / 2.21 s.
  - `compare_age`: 3.03 / 1.21 / 0.96 s vs 2.44 / 1.27 / 0.98 s.
  - Peak RSS is the same: 325–341 MB (DSC) and 152–166 MB (`compare_age`).
  - The evm proofs are 9,152 B (`compare_age`) and 9,536 B (DSC). The evm vk is 1,888 B.
  - The fixtures for the canister cost test are under `/home/user/dev/ic-passport-proof-build/canister/fx/zkp_compare_age/`
    and `.../zkp_sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256/` (`vk`, `proof`, `pubs`, `zk`).
- **Load sensitivity.** The first pass ran at load about 10 ([logs/zkpassport-rsa.tsv](logs/zkpassport-rsa.tsv)).
  bb was 1.3–1.7× slower there than in the load-3 rerun used above. rapidsnark changed by under 5%.
- **Every proof was verified.** bb proofs with `bb verify`, Groth16 proofs with the rapidsnark verifier
  against Rarimo's *published* `verification_key.json`. The phone request files were also replayed on this
  host through bb's `msgpack run` (the same bbapi code path the phone driver calls); all five proofs verified.
- **The SRS checks out.** The G1 points bb downloaded match the first 1 MiB of `https://crs.aztec.network/g1.dat`,
  and bb itself verifies the chunk hashes. G2 is `g2.dat`, sha256 `01797bfc…c32f`.

## 2. Phone estimate (an estimate, not a measurement)

Target device: a 4 GB mid-range arm64 phone. Typical examples are the Galaxy A15/A16 and Moto G-series:
2 × Cortex-A76/A78 at 2.0–2.4 GHz plus 6 × Cortex-A55. That matches the "baseline Android" of 7–8 cores at
about 2.0–2.3 GHz and 3.4–4.2 GB RAM in [the EF client-side-proving baseline](https://hackmd.io/@clientsideproving/AvgMobileHardware).

| | ZKPassport (bb) | Rarimo (rapidsnark) |
|---|---|---|
| Slowdown vs this host at 8 threads | 3–5× | 2–4× |
| Per document, proving + witness | **≈ 16–27 s**, ≈ 0.35 GB | **≈ 15–33 s**, ≈ 1.1 GB, plus a 694 MB zkey per document layout |
| Per request | **≈ 4–6 s** (`compare_age`) | **≈ 0.5–1 s** (`queryIdentity`) |
| Outer aggregation on the phone | ≈ 110–180 s and ≈ 3.9 GB: **not feasible** (measured OOM at 3 GB) | not needed |

Basis:

1. **bb on phones.** [mopro's benchmark page](https://zkmopro.org/docs/performance) (their claims: nargo
   1.0.0-beta.3, bb 0.82.2) shows a Pixel 6 is 3.8–6.0× slower than the bb CLI on a MacBook Air M3. The
   circuits were Keccak256, RSA-2048 (ZKPassport's `noir_rsa`), zkEmail and Anon Aadhaar; Semaphore was
   9×, but it is small and dominated by fixed costs.
   - An M3 is about 2× this host in multi-core throughput (approximate public Geekbench 6 figures, not
     measured), so a Pixel 6 is about 2–3× slower than this host.
   - A 4 GB A76/A78 phone has roughly 1.3–1.7× less multi-core throughput than a Pixel 6.
   - Hence **3–5× this host's 8-thread time**.
2. **rapidsnark on phones.** Same page: a Samsung S23 Ultra is about 1.4× slower than an M1 Max (RSA
   950 vs 676 ms, Anon Aadhaar 3,394 vs 2,421 ms). An M1 Max is about 2× this host, so a flagship roughly
   matches this host.
   - rapidsnark has hand-written arm64 field arithmetic.
   - A mid-range phone has about 2.5× less throughput than an S23 Ultra.
   - Hence **2–4× this host**.
3. **Cross-check from single-thread figures.** If the phone's eight cores add up to only 1–1.5 host
   cores, ZKPassport's per-document 13.1 s at 1 thread becomes 13–20 s, which agrees with the estimate above.
4. **Memory carries over as is.** It is the same algorithm on the same data sizes, so the host RSS is a
   fair proxy. On a 4 GB phone a foreground app gets roughly 1.5–2.5 GB before the low-memory killer.
5. **Not included:**
   - Thermal throttling: it matters less for runs of about 20 s than for minutes-long ones.
   - Witness generation on the phone: ZKPassport's app uses a native ACVM; Rarimo used the circom C++
     generator, and mopro reports 155 ms for an RSA circuit on an S23U.
   - Cold-start costs: loading a 694 MB zkey or a 256 MiB SRS from flash.

**What this means for R8 (estimate):**

- On both stacks, the once-per-document proofs plus one per-request proof fit in about 60 s on a 4 GB phone.
  This holds as long as **nothing at the size of ZKPassport's outer aggregation is proven on the phone**.
- ZKPassport's own app agrees. Its source (`mobile-app@c52f5ef`) proves exactly these sub-circuits on the device:
  - It switches to the low-memory prover for circuits ≥ 2^18 when RAM is under 4 GB.
  - It sends disclosure circuits ≥ 2^20 (≥ 2^19 when RAM is under 3.5 GB) and *always* the outer proof to
    `cloud-prover.zkpassport.id`.
  - All the circuits measured here are ≤ 2^18; the sanctions check is 121,211 gates (2^17).

**A design consequence of dropping the outer proof (for decision 0001).** ZKPassport's base proofs
chain through salted commitments in their public inputs. Caching the three per-document proofs and
re-sending the same ones with every request would give every verifier the same values, which are linkable
across scopes (R5). The outer proof is what hides them. Without it, there are two options:

- (a) Re-prove the three base proofs per request with fresh salts. That is about 16–27 s on the phone,
  still inside 60 s together with the disclosure proof.
- (b) Register a commitment in the canister once, and per request prove membership plus a scoped nullifier,
  as Rarimo does with `queryIdentity`. That needs a small new Noir circuit.

## 3. Active Authentication in-circuit (R5)

`aa/` holds a Noir circuit that verifies an ICAO AA response: RSA with e = 65537, ISO/IEC 9796-2 scheme 1
with partial recovery, SHA-1, trailer 0xBC, over the 8-byte challenge M2.

- It is built on ZKPassport's own `noir-bignum` v0.11.0-1 and `sha1` v0.11.
- It keeps the AA key private and outputs a Poseidon2 commitment to it.
- **RSA-2048: 58,479 gates (2^16). RSA-1024: 32,210 (2^15)** (`bb gates`).
- At the integrity circuit's rate (77,901 gates proved in 2.8 s at 1 thread), that is about 1.5 s on the
  host and about 3–5 s on a phone (estimate).
- In-circuit AA is cheap. The open part is design, not cost:
  - tie the key to DG15's hash in the SOD (one more SHA-256 over about 300 bytes, which the integrity
    circuit could absorb);
  - derive the 8-byte challenge from the R4 request nonce, as a public input the canister checks;
  - ECDSA AA keys;
  - Chip Authentication, which is a key agreement, not a signature.
- Not covered: the 0x33CC explicit-hash trailer, and an actual proof (gate count only, as the brief allowed).

## 4. What each stack does outside ZK, and where its proving happens

**Rarimo**, from `passport-zk-circuits@7e2c2e6`, `passport-contracts@49a66b3` and `rarime-rn-sdk@29b80fd`:

- **CSCA→DSC is on chain, not in ZK.** `Registration2.registerCertificate` checks the CSCA's membership in
  an ICAO master-list Merkle tree (keccak), verifies the CSCA signature over the DSC in Solidity, and adds
  the DSC key to a certificates SMT. `registerIdentity` only proves that SHA-256(DSC modulus) >> 8 is a leaf
  of that tree (`slaveMerkleRoot` is a public input).
- **AA is on chain.** `_passportValidation` → `_authenticate` checks the AA signature over a challenge
  derived from the identity key, with the DG15 public key in calldata. The passport key comes from the AA key
  and is public, as the uniqueness key. The circuit also outputs `dg15PubKeyHash`. The README says so too.
- **Their current SDK no longer proves the passport on the phone.** `rarime-rn-sdk` sends
  the SOD, signed attributes, encapsulated content, signature, DSC PEM, DG15 and AA signature to Rarimo's
  `/integrations/incognito-light-registrator/v1/registerid`.
  - It gets back a signature that `RegistrationSimple.registerSimpleViaNoir` accepts from an allow-listed
    signer, next to a Noir `register_light_*` proof that covers only DG1 and the commitment.
  - The SDK proves with Noir/UltraPlonk (`ultraPlonkTrustedSetup.dat`), not rapidsnark.
  - That flow breaks R1 and R18.
  - The full-ZK Circom circuits measured here are the older path. Their releases still ship them as
    `-mobile.zip` (circom C++ witness generator) plus `-download.zip` (zkey), the layout rapidsnark-based
    apps use.
  - I did not read the old RariMe app's source, so "the mobile app used rapidsnark" is not verified here.
- **Each document layout needs its own zkey.** v0.2.14 ships about 25 `registerIdentity` variants, each
  313–632 MB zipped (`universal` RSA-2048: 526 MB).

**ZKPassport** (`circuits@2e0bcec`, app `mobile-app@c52f5ef`):

- Everything is in ZK, including CSCA→DSC against a certificate-registry Merkle root.
- The outer aggregation is proven on their cloud prover, with DG1 zeroed and the private nullifier set to 0.
- There is no AA in the circuits.

**Self:** proving is server-side. Its [`tee-prover-server`](https://github.com/selfxyz/tee-prover-server)
generates the register, dsc and disclose Groth16 proofs (circom C++ witness generator plus rapidsnark) from
inputs the client encrypts to the TEE. That is off-device, so it is not an R8 option.

## 5. Published mobile benchmarks (the sources' own claims)

| Source | Claim |
|---|---|
| [mopro performance](https://zkmopro.org/docs/performance) | Noir/bb 0.82.2. Pixel 6: RSA-2048 PKCS#1 SHA-256 1,091 ms; Anon Aadhaar 8,179 ms; zkEmail header 4,757 ms; Keccak256 1,303 ms. bb CLI on MacBook Air M3: 221 / 1,366 / 804 / 345 ms. |
| ″ | Circom on S23 Ultra: rapidsnark RSA 950 ms, Anon Aadhaar 3,394 ms; witnesscalc RSA 155 ms. M1 Max: 676 / 2,421 ms. |
| ″ | Halo2 RSA: crashes on iPhone 15 Pro and Pixel 6 Pro; "needs around 5 GB", while phones "usually limit app memory to 3 GB". |
| [EF client-side proving, avg mobile hardware](https://hackmd.io/@clientsideproving/AvgMobileHardware) | Baseline Android: 7–8 cores, ~2.0–2.3 GHz, 3.4–4.2 GB RAM. Baseline iPhone: 6 cores, 5.7 GB. |
| [EF client-side proving report Q1'26](https://hackmd.io/@clientsideproving/report-q1) | Desktop M1 only. Barretenberg: SHA-256 (2 KB) at 584 MB RAM; ECDSA 1.14 s. No passport circuits. |
| ZKPassport app source `mobile-app@c52f5ef` (local copy) | No timings. The cloud and low-memory thresholds are given in section 2. |
| [World ProveKit](https://github.com/worldfnd/provekit) (MIT; Noir → R1CS → Spartan + WHIR, no trusted setup), [TNW, 2 Sep 2026](https://thenextweb.com/news/world-provekit-private-id-checks-smartphones) | "Within seconds on a typical smartphone", "under 30 s on a low-end device". The repo shows no circuit or device details. A candidate worth a look as "something else". |
| Rarimo, ZKPassport, Self | No published per-phone proving times found. |

## 6. Phone tooling, and what is left

`phone/run-on-phone.sh` does everything in one command: it builds whatever is missing (`setup.sh` →
`prepare.sh` → `phone/build.sh`), pushes to `/data/local/tmp/zkbench`, runs 1/4/8 threads × 3 runs pinned to
the fastest cores with cool-downs and temperature logging, then pulls the proofs back and verifies them on the
host. `OUTER=1` adds the 2^22 outer circuit. adb runs inside the sandbox, with `/dev/bus/usb` bound by
`SANDBOX_USB=1`. Its key stays in the build dir, so the phone asks once to allow USB debugging.

- **Rapidsnark:** the official `rapidsnark-android-arm64-v0.0.8` `prover` (digest checked), unchanged.
- **bb:** Aztec publishes no Android `bb` CLI, only `libbb-external.a` (static, arm64, built with zig's
  clang 20.1.2 and libc++). NDK r27 (clang 18) cannot link it. `phone/bbapi_bench.cpp` is a 100-line driver:
  - It replays length-prefixed msgpack bbapi requests, made by `phone/bbreq.py` (SRS + CircuitProve), through
    bb's C entry point `bbapi()`.
  - It is linked with zig 0.15.1 into a static-pie arm64 binary (21 MB).
  - It resets and reads VmHWM per request, so the SRS load is not counted in a proof's peak.
  - The same request files were checked on this host with `bb msgpack run`, and all proofs verified.
- **Not yet done:**
  - The two arm64 binaries have never run on a device. There is no qemu-user here and no phone.
  - If `bbapi_bench` fails to start, the fallbacks are, in order:
    1. Link it dynamically against the NDK's `libc.so` stubs, with zig's `-dynamic`.
    2. Build bb from aztec-packages v6.0.0 with the NDK. The upstream `arm64-android` preset is zig-based
       and static-lib-only.
  - Witness generation on the phone is not measured: witnesses come from the host. For ZKPassport that
    means building ACVM (`noir-execute`) for aarch64-linux-android with cargo and the NDK (not tried). For
    Rarimo it means the circom C++ generator, which needs gmp for arm64; its `fr.asm` is x86-only.
  - bb's low-memory mode can't be tested on the phone through bbapi beyond the `BB_SLOW_LOW_MEMORY=1`
    environment variable, and section 1 shows it doesn't help anyway.

## 7. Not done, and why

- **No phone measurement:** no device attached.
- **Brainpool profile:** not measured. NIST P-256 was measured instead (the brief allowed either).
- **Rarimo's C++ witness generator:** not built on the host. nasm, gmp headers and nlohmann-json are
  missing, so its figures are for the wasm witness generator (node).
- **Own Groth16 setup:** not done. Per the disk rule, no ptau was downloaded. Rarimo's published zkeys were
  used instead, with sha256 recorded in `setup.sh` and `logs/misc/rarimo-circuit-info.txt`.
  - Constraint counts come from the zkey's A/B coefficient section (`rarimo/circuit-info.py`).
  - The method reproduces queryIdentity's r1cs count exactly (23,427).
- **rapidsnark version:** v0.0.7 on the host, because the v0.0.8 x86_64 build needs GLIBCXX 3.4.32 and
  this is Ubuntu 22.04. The phone script uses v0.0.8.
- **bb's sanctions-exclusion circuit:** compiled and counted (121,211 gates), not benchmarked.
- **AA circuit:** gate count only, no proof.

## 8. Reproduce

```
bash spikes/proving/setup.sh      # pinned downloads with sha256, circuits at the measured commits, npm ci (sandboxed)
bash spikes/proving/prepare.sh    # compile, gate counts, synthetic inputs, witnesses, first proofs + vks, verify
HEAVY_GB=6 bash /home/user/dev/smartsocialcontracts/some-repos-3/.cto/heavy.sh bash spikes/proving/zkpassport/run-bench.sh rsa spikes/proving/logs/x.tsv 3
HEAVY_GB=3 bash /home/user/dev/smartsocialcontracts/some-repos-3/.cto/heavy.sh bash spikes/proving/rarimo/run-bench.sh spikes/proving/logs/y.tsv 3
python3 -I spikes/proving/summarize.py spikes/proving/logs/*.tsv
bash spikes/proving/phone/run-on-phone.sh   # with a phone attached
```

**Versions:**

- nargo 1.0.0 and bb 6.0.0, as pinned by `zkpassport/circuits@2e0bcec` (its CI and `package.json`).
- `@zkpassport/utils` 0.40.0-beta.3, which generates the synthetic passports (`zkpassport/gen.ts`).
- Rarimo `passport-zk-circuits` v0.2.14 / v0.1.2-query release artefacts, with my own synthetic input builders
  `rarimo/make-input.js` and `make-query-input.js`.
- rapidsnark v0.0.7 (host) / v0.0.8 (Android), zig 0.15.1, NDK 27.1.12297006.

All third-party code ran in `sandbox.sh` (a copy of `~/dev/zkpassport-build/tools/sandbox.sh` with this
spike's build dir), under `heavy.sh`.

**Raw data:** [logs/](logs) has one TSV row per run (wall time, max RSS, CPU, load before and after,
exit code). The tables above use `zkpassport-rsa-rerun.tsv` (the load-3 rerun), `zkpassport-outer.tsv`,
`zkpassport-ecdsa.tsv`, `zkpassport-evm.tsv` and `rarimo-rerun.tsv`. `zkpassport-rsa.tsv` and `rarimo.tsv`
are the first pass at load about 10. `logs/gates/` has the `bb gates` output, and `logs/misc/` has bb's
verbose prove logs, the memory-cap runs and the Rarimo artefact facts.
