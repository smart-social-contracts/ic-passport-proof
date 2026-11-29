# Second circuit review, 29 Nov 2026

**What:** the fixes of the first review (PR #36) and the circuit variants and ECDSA Active Authentication (PR #40),
at `2c05aca`: the 34 generated circuits, `lib/aa`, the generator, the diagnostics allow-list and the 1200-byte TBS
change. **Who:** a separate AI reviewer with fresh context, not the author. It is not an external audit.

**Verdict:** approve. No soundness defect. Two low items, plus doc notes.

## Probes run

| Probe | Cases | Result |
|---|---|---|
| ECDSA AA, signatures from pyca/cryptography (independent of the repo's signer), plain r‖s with low s | 33 | All 7 valid accepted with `chip_auth = 1` (P-256 and brainpoolP256r1, SHA-1 and SHA-256, a digest ≥ n). All 26 bad rejected: wrong `aa_hash_size`, high s, r and s swapped, a signature over the whole binding or over `binding[8:16]`, the other curve's circuit, a leaf for key A with key B's DG15 and signature |
| PSS salt length on reg_dsc_rsa4096_pss, reg_dsc_rsa3072_e3_pss and reg_sod_rsa2048_pss | 29 | Only the real length (32) accepted; 0, 31, 33, 64, 65 and 2^32−1 refused. A proof for the e = 3 CSCA in the 65537 circuit is refused |
| check-diagnostics with a planted under-constrained value | 1 | Fails with "the compiler reports something new"; passes again once removed |
| The generator | 34 circuits | Output byte-identical to the committed `bin/` and `Nargo.toml` |

Test suites: `nargo test --workspace`, all pass; `circuits` pytest, 96 passed; crypto-py, 85 passed.

## Findings

| # | Severity | Finding | Fix | Status |
|---|---|---|---|---|
| 1 | Low (tooling) | check-diagnostics keys an entry on its first location only and drops the call stack, so a new path into an already-listed place passes silently | Key on the normalised call stack, or a hash of the whole report | open |
| 2 | Low (process) | #36's check had no recorded red run | The planted-defect probe above supplies one | done |
| 3 | Info (docs) | Finding 8 of the first review should name the weakest hash (SHA-1) | Reworded | done |
| 4 | Info (docs) | Stale example id `request_aa_rsa2048`; PUBLIC_INPUTS.md said "within a day" | Fixed | done |
| 5 | Info (app) | The app does not build ECDSA AA witnesses yet. When it does, it can pick `aa_hash_size` by checking the chip's answer under SHA-1 and SHA-256, without trusting DG14 | App teammate (in progress) | in progress |
| 6 | Info (tests) | Salt and exponent cross-use tests cover fewer cases than the probes | Optional: add salt +1, 0, 65 and the PSS e = 3 ↔ 65537 case | open |

## Checked and sound

- **The first review's fixes.** Every `reg_dsc_rsa*` has a `global CSCA_EXPONENT`: 65537, or 3 in the `_e3` circuits. No
  exponent input remains, and the e = 7 test is present. The month and day checks are in both the age and expiry
  paths. All 22 allow-list entries are true false positives; the sha512 slice widths, table sizes and field bounds
  were rechecked. The `lib/aa` indices stay in range.
- **Generator wiring.** In every circuit, key size, PSS, hash size, TBS 1200, exponent, curve and the reg_dg OIDs
  match the tables. Any reg_dsc/reg_sod pair agrees on comm_1. An RSA key can't pass as an EC key (no sizes
  coincide), and a curve swap fails the on-curve check. Every value is checked below its modulus, so a document has
  one private nullifier.
- **Prover-chosen inputs.** The PSS salt length is fixed by the zero run and the 0x01 separator. For
  `aa_hash_size`, only the chip's hash verifies, so `aa_fresh` needs a real chip signature over `binding[0:8]`.
- **ECDSA AA.** The key is the leaf's own DG15. Its parser is bounded by DER lengths, and the curve is bound by the
  on-curve check. Low s and r ≠ 0 are enforced. The challenge matches `ipp_crypto.aa_challenge`. The signature is
  the plain r‖s format of BSI TR-03111.
- **TBS 1200** is used consistently in the circuits, both `ipp_crypto` copies (byte-identical), the app and the generator.
- **First review's finding 8** is still sound with the variants.
