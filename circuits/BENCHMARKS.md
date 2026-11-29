# Proving benchmarks

Written by `circuits/scripts/benchmark` on 2026-11-29; do not edit.

- Machine: AMD Ryzen 5 PRO 4650U with Radeon Graphics, 12 hardware threads, 38 GB RAM (a laptop, not a phone).
- Load average when the run started and ended: 2.1 and 5.0. Other builds were running on the machine,
  so an idle machine is faster.
- `bb prove -t evm` of bb 5.2.1 on a witness from nargo 1.0.0. Each figure is the median wall time of 3 runs
  and the largest peak resident memory (`/usr/bin/time -v`). Witness generation (`nargo execute`) is not
  included.
- Gates are `bb gates -t evm`; the prover works on the next power of two.

| Circuit | Gates | Size | Time, 12 threads | Peak memory | Time, 4 threads | Peak memory |
|---|---:|---:|---:|---:|---:|---:|
| `reg_dg_sha1` | 293,516 | 2^19 | 3.7 s | 490 MiB | 4.6 s | 467 MiB |
| `reg_dg_sha1_sa_sha256` | 219,510 | 2^18 | 3.0 s | 364 MiB | 3.7 s | 348 MiB |
| `reg_dg_sha1_sa_sha384` | 347,336 | 2^19 | 4.4 s | 560 MiB | 5.6 s | 540 MiB |
| `reg_dg_sha1_sa_sha512` | 347,524 | 2^19 | 4.4 s | 556 MiB | 5.6 s | 541 MiB |
| `reg_dg_sha256` | 136,181 | 2^18 | 2.1 s | 236 MiB | 2.5 s | 222 MiB |
| `reg_dg_sha256_sa_sha1` | 221,940 | 2^18 | 3.1 s | 371 MiB | 3.7 s | 349 MiB |
| `reg_dg_sha256_sa_sha384` | 265,668 | 2^19 | 3.6 s | 433 MiB | 4.5 s | 417 MiB |
| `reg_dg_sha256_sa_sha512` | 265,856 | 2^19 | 3.6 s | 444 MiB | 4.5 s | 431 MiB |
| `reg_dg_sha384` | 399,106 | 2^19 | 5.0 s | 638 MiB | 6.3 s | 609 MiB |
| `reg_dg_sha384_sa_sha1` | 364,892 | 2^19 | 4.6 s | 590 MiB | 5.8 s | 566 MiB |
| `reg_dg_sha384_sa_sha256` | 281,249 | 2^19 | 3.8 s | 470 MiB | 4.7 s | 452 MiB |
| `reg_dg_sha384_sa_sha512` | 399,294 | 2^19 | 5.0 s | 629 MiB | 6.4 s | 605 MiB |
| `reg_dg_sha512` | 399,482 | 2^19 | 5.1 s | 635 MiB | 6.4 s | 619 MiB |
| `reg_dg_sha512_sa_sha1` | 365,080 | 2^19 | 4.6 s | 593 MiB | 5.8 s | 566 MiB |
| `reg_dg_sha512_sa_sha256` | 281,437 | 2^19 | 3.8 s | 476 MiB | 4.7 s | 448 MiB |
| `reg_dg_sha512_sa_sha384` | 399,294 | 2^19 | 5.1 s | 633 MiB | 6.3 s | 609 MiB |
| `reg_dsc_brainpoolp256r1_sha256` | 192,896 | 2^18 | 2.8 s | 352 MiB | 3.4 s | 338 MiB |
| `reg_dsc_brainpoolp384r1_sha384` | 514,429 | 2^19 | 6.6 s | 829 MiB | 8.4 s | 792 MiB |
| `reg_dsc_brainpoolp512r1_sha512` | 675,471 | 2^20 | 9.4 s | 1047 MiB | 11.1 s | 1020 MiB |
| `reg_dsc_p256_sha256` | 192,896 | 2^18 | 3.5 s | 350 MiB | 3.9 s | 335 MiB |
| `reg_dsc_p384_sha256` | 304,600 | 2^19 | 4.5 s | 517 MiB | 5.2 s | 499 MiB |
| `reg_dsc_p384_sha384` | 514,429 | 2^19 | 7.0 s | 818 MiB | 8.6 s | 783 MiB |
| `reg_dsc_p521_sha512` | 685,203 | 2^20 | 8.6 s | 1046 MiB | 12.0 s | 1030 MiB |
| `reg_dsc_rsa3072_e3_pss_sha256` | 197,937 | 2^18 | 3.2 s | 331 MiB | 3.9 s | 310 MiB |
| `reg_dsc_rsa3072_pss_sha256` | 197,937 | 2^18 | 3.3 s | 322 MiB | 3.7 s | 305 MiB |
| `reg_dsc_rsa3072_sha256` | 134,905 | 2^18 | 2.4 s | 238 MiB | 2.6 s | 221 MiB |
| `reg_dsc_rsa4096_e3_pss_sha256` | 236,199 | 2^18 | 3.5 s | 381 MiB | 4.2 s | 359 MiB |
| `reg_dsc_rsa4096_e3_sha1` | 281,722 | 2^19 | 4.0 s | 481 MiB | 5.2 s | 455 MiB |
| `reg_dsc_rsa4096_pss_sha256` | 236,199 | 2^18 | 5.6 s | 383 MiB | 6.5 s | 361 MiB |
| `reg_dsc_rsa4096_sha1` | 281,722 | 2^19 | 4.2 s | 470 MiB | 5.1 s | 442 MiB |
| `reg_dsc_rsa4096_sha256` | 155,247 | 2^18 | 2.9 s | 263 MiB | 3.5 s | 247 MiB |
| `reg_sod_brainpoolp256r1_sha256` | 191,254 | 2^18 | 3.1 s | 354 MiB | 3.8 s | 336 MiB |
| `reg_sod_brainpoolp384r1_sha384` | 371,529 | 2^19 | 6.2 s | 632 MiB | 7.3 s | 609 MiB |
| `reg_sod_brainpoolp512r1_sha512` | 532,628 | 2^20 | 10.5 s | 862 MiB | 12.4 s | 836 MiB |
| `reg_sod_p256_sha256` | 191,254 | 2^18 | 4.2 s | 352 MiB | 5.0 s | 335 MiB |
| `reg_sod_p384_sha384` | 371,529 | 2^19 | 6.4 s | 627 MiB | 6.8 s | 615 MiB |
| `reg_sod_p521_sha512` | 542,200 | 2^20 | 7.4 s | 869 MiB | 8.9 s | 852 MiB |
| `reg_sod_rsa2048_pss_sha256` | 200,400 | 2^18 | 4.0 s | 344 MiB | 5.0 s | 329 MiB |
| `reg_sod_rsa2048_sha1` | 192,584 | 2^18 | 2.8 s | 345 MiB | 3.6 s | 332 MiB |
| `reg_sod_rsa2048_sha256` | 155,232 | 2^18 | 2.6 s | 285 MiB | 3.1 s | 266 MiB |
| `reg_sod_rsa3072_pss_sha256` | 256,978 | 2^18 | 4.1 s | 442 MiB | 4.3 s | 424 MiB |
| `reg_sod_rsa3072_sha256` | 194,018 | 2^18 | 3.2 s | 342 MiB | 3.7 s | 328 MiB |
| `reg_sod_rsa4096_pss_sha256` | 328,906 | 2^19 | 5.2 s | 551 MiB | 5.9 s | 530 MiB |
| `reg_sod_rsa4096_sha256` | 248,155 | 2^18 | 3.9 s | 425 MiB | 4.6 s | 410 MiB |
| `request_aa_ecdsa_brainpoolp256r1` | 129,405 | 2^17 | 2.5 s | 242 MiB | 2.8 s | 228 MiB |
| `request_aa_ecdsa_p256` | 129,405 | 2^17 | 2.4 s | 239 MiB | 2.7 s | 228 MiB |
| `request_aa_rsa` | 116,777 | 2^17 | 2.1 s | 217 MiB | 2.4 s | 202 MiB |
| `request_noaa` | 6,338 | 2^13 | 0.3 s | 36 MiB | 0.3 s | 28 MiB |
