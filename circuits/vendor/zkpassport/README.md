# Vendored from zkpassport/circuits

| | |
|---|---|
| Source | https://github.com/zkpassport/circuits |
| Commit | `2e0bcec3a835921d137a6d5c5256f33ffc29ac14` (18 Nov 2026) |
| Licence | Apache-2.0, see [LICENSE](LICENSE). Copyright the ZKPassport authors. |

`lib/<path>` here is `src/noir/lib/<path>` upstream.

| Library | Used for |
|---|---|
| `lib/utils` | Byte packing, MRZ fields, DER lengths, sub-array search |
| `lib/commitment/common` | The trust-anchor leaf, Merkle paths, the commitments between the registration circuits, the private nullifier |
| `lib/commitment/dsc-to-id` | `commit_to_id`: what `reg_sod_*` checks and outputs |
| `lib/sig-check/common`, `rsa`, `ecdsa` | Hashing the signed data and verifying the CSCA's and the DSC's signature |
| `lib/data-check/tbs-pubkey` | The DSC's public key is the one in its certificate |
| `lib/data-check/integrity` | The length of DG1 (`get_checked_dg1_size`); `reg_dg_*` does the rest in `circuits/lib/registration` |

The circuits in `circuits/bin/reg_*` are adapted from upstream's generated `sig_check_dsc_*`, `sig_check_id_data_*`
and `data_check_integrity_*` circuits; each says from which.

## Changes

[`changes.patch`](changes.patch) is the complete difference from upstream. Changed files carry a notice in their
first line.

- `lib/utils`: removed the `ordered_mt` module and the `OPRFProof` type with its `babyjubjub` dependency
  (TaceoLabs/oprf-nr). We use neither: there is no sanctions list and no OPRF server (R18).

## Checking and updating

```
circuits/vendor/zkpassport/vendor.sh <checkout of zkpassport/circuits at the commit above>
git status circuits/vendor/zkpassport      # clean: the vendored code is exactly upstream + changes.patch
```

To move to a newer upstream commit, change `COMMIT` in `vendor.sh`, run it, fix `changes.patch` if it no longer
applies, and regenerate the vectors (`circuits/vectors/generate.py`): a change in a commitment format shows there.
