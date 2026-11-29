# Proving benchmarks

Written by `circuits/scripts/benchmark` on 2026-11-29; do not edit.

- Machine: AMD Ryzen 5 PRO 4650U with Radeon Graphics, 12 hardware threads, 38 GB RAM (a laptop, not a phone).
- Load average when the run started and ended: 15.8 and 16.6. Other builds were running on the machine,
  so an idle machine is faster.
- `bb prove -t evm` of bb 5.2.1 on a witness from nargo 1.0.0. Each figure is the median wall time of 3 runs
  and the largest peak resident memory (`/usr/bin/time -v`). Witness generation (`nargo execute`) is not
  included.
- Gates are `bb gates -t evm`; the prover works on the next power of two.

| Circuit | Gates | Size | Time, 12 threads | Peak memory | Time, 4 threads | Peak memory |
|---|---:|---:|---:|---:|---:|---:|
| `reg_dg_sha256` | 136,181 | 2^18 | 5.2 s | 237 MiB | 4.5 s | 222 MiB |
| `reg_dsc_p384_sha384` | 395,370 | 2^19 | 10.8 s | 648 MiB | 11.2 s | 613 MiB |
| `reg_dsc_rsa4096_sha256` | 204,787 | 2^18 | 6.3 s | 354 MiB | 6.4 s | 340 MiB |
| `reg_sod_p256_sha256` | 164,212 | 2^18 | 5.6 s | 310 MiB | 5.5 s | 295 MiB |
| `reg_sod_rsa2048_sha256` | 126,190 | 2^17 | 3.9 s | 238 MiB | 4.0 s | 221 MiB |
| `request_aa_rsa` | 118,916 | 2^17 | 3.8 s | 217 MiB | 3.8 s | 203 MiB |
| `request_noaa` | 6,307 | 2^13 | 0.7 s | 35 MiB | 0.4 s | 28 MiB |
