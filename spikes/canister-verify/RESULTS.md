# Canister verification cost: Rust vs Basilisk (phase 0)

Measured 28 Nov 2026 on a local PocketIC 16.1.0, 13-node application subnet. Raw output:
[results/pocketic-2026-11-28.json](results/pocketic-2026-11-28.json). Reproduce with `./run.sh`.

**Instructions** are counted inside the canister with `ic0.performance_counter(0)` from method entry, so they include
decoding the proof argument but not the fixed per-message overhead. **Cycles** are the drop in the canister's balance
across the call, so they include the 5M update fee and the ingress fees (1.2M per message, 2,000 per byte). On a 13-node
subnet 1 instruction costs 1 cycle, and 1T cycles = 1 XDR, about $1.37 at the docs' rate of 22 May 2026
([cycle costs](https://docs.internetcomputer.org/references/cycle-costs/)). An update may use 40B instructions, a query
5B ([resource limits](https://docs.internetcomputer.org/references/resource-limits/)).

## Results

| Verifier | Proof | Instructions | Cycles per call | ≈ USD |
|---|---|---:|---:|---:|
| Rust, ark-groth16 0.5 (BN254), key prepared once | Groth16, 1 public input | 66–69M | 77M | $0.0001 |
| same | Groth16, 8 public inputs | 102–105M | 113M | $0.00015 |
| same | Groth16, 24 public inputs | 184–187M | 196M | $0.00027 |
| Rust, zkVerify `ultrahonk-no-std` @689f627 (bb v5.0.0, Keccak transcript) | UltraHonk ZK, log n = 12, 7.2 KB | 188M | 211M | $0.0003 |
| same | UltraHonk plain, log n = 12, 6.4 KB | 175M | 195M | $0.0003 |
| same | UltraHonk ZK, log n = 20, 10.3 KB | 224M | 253M | $0.00035 |
| same | UltraHonk plain, log n = 20, 9.2 KB | 211M | 238M | $0.0003 |
| Basilisk 0.17.0 (CPython 3.13), py_ecc 8.0.0 pure Python | Groth16, 1 public input | 12.9B (+8.1B to prepare the key) | 21.1B | $0.029 |
| same | Groth16, 8 public inputs | 13.9B (+7.5B) | 21.4B | $0.029 |
| same | Groth16, 24 public inputs | 16.1B (+7.5B) | 23.6B | $0.032 |

Tampered inputs (a changed public input, a flipped proof byte) are rejected in every case; the rows are in the JSON.

Where Basilisk's Groth16 time goes (1 public input): point checks incl. the G2 subgroup check 0.55B, the public-input
sum 0.14B per input, three Miller loops 7.1B, the final exponentiation 5.1B.

Work the canister would do outside the proof, in Basilisk:

| Operation (Basilisk 0.17.0) | Instructions |
|---|---:|
| Empty update method | 3.2–3.9M |
| RSA-4096 PKCS#1 v1.5 + SHA-256 signature check (`pow` and `hashlib`, native in the runtime) | 42M |
| ECDSA P-256 + SHA-256 signature check, pure Python | 65M |
| SHA-256 of 64 KB (`hashlib`, native) | 12M |

## What this means

1. **Verifying in Rust is cheap for both proof systems.** The cost is 0.07–0.25B instructions, at most 0.6% of the
   update limit and under a twentieth of the query limit, for about $0.0003 a proof.
2. **UltraHonk costs about the same as Groth16 with 24 public inputs**, and grows slowly with circuit size: 188M at log n = 12,
   224M at log n = 20. Verifying the four separate document proofs of a ZKPassport-style split costs about 0.9B (~$0.0012).
3. **Verifying in pure Python is possible but about 190 times dearer.** A Groth16 check takes 13–16B instructions, a
   third of the update limit, which needs deterministic time slicing over several rounds, and costs ~$0.03. UltraHonk
   in Python wasn't attempted: it would add a Keccak transcript in Python and a ~70-point multi-scalar multiplication
   (~9B at the measured 0.14B per scalar multiplication) to the same pairings, so it would land near or above the limit.
4. **Basilisk is fine for everything around the proof.** Checking a CSCA→DSC certificate signature costs 42M for RSA-4096
   and 65M for ECDSA P-256. Storing requests, nullifiers and registry entries costs a few million instructions per call.

**Recommendation (R17):** keep the API, registries and nullifiers in Basilisk, and put the verifier in a small Rust
canister that Basilisk calls. Linking Rust into the Basilisk wasm would need a custom CPython template, and Basilisk's
build downloads a fixed, checksummed template, so a separate canister is the supported route. A same-subnet
inter-canister call adds 260K cycles plus 1K per byte (~10M for a 10 KB proof), which is small next to the verification.

## Caveats

- The UltraHonk fixtures are zkVerify's test proofs (bb v5.0.0), not our circuits. Real ZKPassport-sized circuits
  (log n ≈ 20–22) are covered by the log n = 20 row; a run on our own circuits replaces this in phase 1.
- py_ecc is the common reference implementation, not the fastest possible Python: it works in a degree-12 extension
  without towers and uses a naive final exponentiation. A tuned version might be 3–10 times faster, which would
  still be 20–60 times the Rust cost.
- PocketIC executes the same Wasm with the same instruction metering as a replica, so instruction counts are exact.
  Cycles follow the 13-node price list; a 34-node subnet charges ~2.6 times more.
