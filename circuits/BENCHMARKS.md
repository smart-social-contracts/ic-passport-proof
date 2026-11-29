# Proving benchmarks

Written by `circuits/scripts/benchmark` on 2026-11-29; do not edit.

- Machine: AMD Ryzen 5 PRO 4650U with Radeon Graphics, 12 hardware threads, 38 GB RAM (a laptop, not a phone).
- Load average when the run started and ended: 5.4 and 7.4. Other builds were running on the machine,
  so an idle machine is faster.
- `bb prove -t evm` of bb 5.2.1 on a witness from nargo 1.0.0. Each figure is the median wall time of 3 runs
  and the largest peak resident memory (`/usr/bin/time -v`). Witness generation (`nargo execute`) is not
  included.
- Gates are `bb gates -t evm`; the prover works on the next power of two.

| Circuit | Gates | Size | Time, 12 threads | Peak memory | Time, 4 threads | Peak memory |
|---|---:|---:|---:|---:|---:|---:|
| `reg_dg_sha256` | 136,181 | 2^18 | 2.1 s | 237 MiB | 2.5 s | 222 MiB |
| `reg_dsc_p384_sha384` | 395,370 | 2^19 | 5.1 s | 646 MiB | 6.4 s | 611 MiB |
| `reg_dsc_rsa4096_sha256` | 116,904 | 2^17 | 1.9 s | 215 MiB | 2.1 s | 200 MiB |
| `reg_sod_p256_sha256` | 164,212 | 2^18 | 2.5 s | 310 MiB | 3.0 s | 295 MiB |
| `reg_sod_rsa2048_sha256` | 126,190 | 2^17 | 1.9 s | 237 MiB | 2.1 s | 222 MiB |
| `request_aa_rsa` | 116,777 | 2^17 | 1.7 s | 216 MiB | 2.1 s | 202 MiB |
| `request_noaa` | 6,338 | 2^13 | 0.3 s | 36 MiB | 0.2 s | 28 MiB |
