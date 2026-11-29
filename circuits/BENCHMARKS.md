# Proving benchmarks

Written by `circuits/scripts/benchmark` on 2026-11-29; do not edit.

- Machine: AMD Ryzen 5 PRO 4650U with Radeon Graphics, 12 hardware threads, 38 GB RAM (a laptop, not a phone).
- Load average when the run started and ended: 10.6 and 6.8. Other builds were running on the machine,
  so an idle machine is faster.
- `bb prove -t evm` of bb 5.2.1 on a witness from nargo 1.0.0. Each figure is the median wall time of 3 runs
  and the largest peak resident memory (`/usr/bin/time -v`). Witness generation (`nargo execute`) is not
  included.
- Gates are `bb gates -t evm`; the prover works on the next power of two.

| Circuit | Gates | Size | Time, 12 threads | Peak memory | Time, 4 threads | Peak memory |
|---|---:|---:|---:|---:|---:|---:|
| `reg_dg_sha1` | 293,516 | 2^19 | 5.0 s | 493 MiB | 4.7 s | 475 MiB |
| `reg_dg_sha256` | 136,181 | 2^18 | 1.8 s | 237 MiB | 2.2 s | 222 MiB |
| `reg_dg_sha384` | 399,106 | 2^19 | 4.4 s | 624 MiB | 5.6 s | 608 MiB |
| `reg_dg_sha512` | 399,482 | 2^19 | 4.6 s | 635 MiB | 5.6 s | 611 MiB |
| `reg_dsc_brainpoolp256r1_sha256` | 192,896 | 2^18 | 2.4 s | 353 MiB | 3.0 s | 338 MiB |
| `reg_dsc_brainpoolp384r1_sha384` | 514,429 | 2^19 | 6.8 s | 825 MiB | 8.1 s | 800 MiB |
| `reg_dsc_brainpoolp512r1_sha512` | 675,471 | 2^20 | 7.4 s | 1040 MiB | 9.2 s | 1025 MiB |
| `reg_dsc_p256_sha256` | 192,896 | 2^18 | 2.9 s | 351 MiB | 3.7 s | 336 MiB |
| `reg_dsc_p384_sha256` | 304,600 | 2^19 | 4.2 s | 518 MiB | 4.8 s | 503 MiB |
| `reg_dsc_p384_sha384` | 514,429 | 2^19 | 5.9 s | 824 MiB | 7.4 s | 796 MiB |
| `reg_dsc_p521_sha512` | 685,203 | 2^20 | 9.2 s | 1058 MiB | 10.3 s | 1040 MiB |
| `reg_dsc_rsa3072_e3_pss_sha256` | 197,937 | 2^18 | 2.8 s | 328 MiB | 3.1 s | 311 MiB |
| `reg_dsc_rsa3072_pss_sha256` | 197,937 | 2^18 | 2.4 s | 321 MiB | 3.3 s | 304 MiB |
| `reg_dsc_rsa3072_sha256` | 134,905 | 2^18 | 2.1 s | 239 MiB | 2.4 s | 221 MiB |
| `reg_dsc_rsa4096_e3_pss_sha256` | 236,199 | 2^18 | 2.9 s | 379 MiB | 3.5 s | 360 MiB |
| `reg_dsc_rsa4096_e3_sha1` | 281,722 | 2^19 | 3.1 s | 467 MiB | 4.0 s | 448 MiB |
| `reg_dsc_rsa4096_pss_sha256` | 236,199 | 2^18 | 2.9 s | 375 MiB | 4.5 s | 358 MiB |
| `reg_dsc_rsa4096_sha1` | 281,722 | 2^19 | 3.5 s | 470 MiB | 4.2 s | 442 MiB |
| `reg_dsc_rsa4096_sha256` | 155,247 | 2^18 | 1.9 s | 265 MiB | 2.6 s | 251 MiB |
| `reg_sod_brainpoolp256r1_sha256` | 191,254 | 2^18 | 2.4 s | 358 MiB | 3.0 s | 344 MiB |
| `reg_sod_brainpoolp384r1_sha384` | 371,529 | 2^19 | 4.7 s | 635 MiB | 5.6 s | 606 MiB |
| `reg_sod_brainpoolp512r1_sha512` | 532,628 | 2^20 | 7.3 s | 851 MiB | 8.2 s | 836 MiB |
| `reg_sod_p256_sha256` | 191,254 | 2^18 | 2.4 s | 360 MiB | 3.0 s | 342 MiB |
| `reg_sod_p384_sha384` | 371,529 | 2^19 | 4.8 s | 612 MiB | 6.3 s | 599 MiB |
| `reg_sod_p521_sha512` | 542,200 | 2^20 | 6.1 s | 864 MiB | 7.5 s | 846 MiB |
| `reg_sod_rsa2048_pss_sha256` | 200,400 | 2^18 | 2.8 s | 345 MiB | 4.4 s | 330 MiB |
| `reg_sod_rsa2048_sha1` | 192,584 | 2^18 | 3.7 s | 347 MiB | 4.2 s | 335 MiB |
| `reg_sod_rsa2048_sha256` | 155,232 | 2^18 | 2.5 s | 286 MiB | 2.9 s | 270 MiB |
| `reg_sod_rsa3072_pss_sha256` | 256,978 | 2^18 | 3.8 s | 441 MiB | 4.0 s | 426 MiB |
| `reg_sod_rsa3072_sha256` | 194,018 | 2^18 | 2.4 s | 340 MiB | 2.8 s | 325 MiB |
| `reg_sod_rsa4096_pss_sha256` | 328,906 | 2^19 | 3.7 s | 534 MiB | 4.6 s | 516 MiB |
| `reg_sod_rsa4096_sha256` | 248,155 | 2^18 | 2.9 s | 428 MiB | 3.4 s | 413 MiB |
| `request_aa_ecdsa_brainpoolp256r1` | 129,405 | 2^17 | 1.7 s | 242 MiB | 2.0 s | 229 MiB |
| `request_aa_ecdsa_p256` | 129,405 | 2^17 | 2.0 s | 240 MiB | 1.9 s | 229 MiB |
| `request_aa_rsa` | 116,777 | 2^17 | 1.7 s | 217 MiB | 1.9 s | 202 MiB |
| `request_noaa` | 6,338 | 2^13 | 0.3 s | 36 MiB | 0.2 s | 29 MiB |
