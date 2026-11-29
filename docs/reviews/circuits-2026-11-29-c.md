# Third circuit review, 29 Nov 2026

**What:** PR #52 at `ca3b3a9`, the `reg_dg` variants for documents whose data-group hash (the LDS Security Object's
`hashAlgorithm`) differs from their eContent hash (the SignerInfo's `digestAlgorithm`). `commit_to_leaf` takes two
hash sizes, the generator builds all 16 pairs of SHA-1/256/384/512, and the app selects the pair. **Who:** a separate
AI reviewer with fresh context, not the author. It is not an external audit.

**Verdict:** approve. No soundness defect. No `reg_dg` variant can output a leaf for a DG1, DG15 or private nullifier
that the DSC-signed SOD does not vouch for, short of a preimage under the eContent hash, a bound unchanged by the PR.

## Probes run

| Probe | Cases | Result |
|---|---|---|
| Every document (the 12 mixed profiles and four same-hash ones) against every `reg_dg` circuit | 272 | Each accepted only by its own circuit, with the reference leaf (16). The other 240 refused: 192 "The signed attributes do not sign this eContent", 24 "Malformed hash algorithm", 24 "The data groups are hashed with another algorithm" |
| Targeted | 34 | Refused: a messageDigest under another hash than the circuit's eContent hash, SHA-256 truncated to 20 bytes, SHA-384 in a SHA-512 circuit and the reverse, a changed DG1, a missing or changed DG15, all 16 OID and entry-size mismatches, a changed nullifier without a new comm_2. Accepted as expected: the honest mixed document; a digest only in another attribute (first review, finding 8); two digests in one SOD (one leaf from two circuits); a hash identifier without NULL or with `04 00` in its place (finding 2 below) |
| Proof | 3 | `bb prove` and verify of `reg_dg_sha1_sa_sha256` under `fixtures/vk`: accepted. A flipped comm_2 or leaf: rejected. The proof under another circuit's key: rejected |
| Build | 16 circuits | Rebuilt programs and keys equal to `app-assets.manifest.json` and `fixtures/vk`; all fit 2^19 gates (largest 399,482); compiler warnings equal to DIAGNOSTICS.json (29 places); `generate-circuits` gives no diff |

## Findings

| # | Severity | Finding | Fix | Status |
|---|---|---|---|---|
| 1 | Info (existing) | First review's finding 8 now covers 16 circuits: the eContent digest is not tied to the messageDigest attribute (`circuits/lib/registration/src/lib.nr`). Not exploitable | If it is ever tied, do it once in `commit_to_leaf` | open |
| 2 | Info (existing) | The parameter bytes of the hash algorithm identifier are not checked (`data_groups.nr`): `04 00` is accepted where NULL belongs. Not exploitable, since the signed digest binds the eContent and the OID is compared by value | Optional: require `05 00` when present | open |
| 3 | Low (docs) | `app/README.md` called the digest algorithm "the hash of the signed attributes"; the generated `reg_dg` headers say "the eContent (so the signed attributes) with X" | README fixed. The generated headers stay until the circuits are next regenerated: changing them changes every compiled file's hash | README done, headers open |
| 4 | Info (operations) | The 12 new keys must be loaded into every deployed verifier; until then such documents fail verification (safe) | Part of any deployment | noted |
| 5 | Info (product) | The 12 programs add about 21 MiB to the APK; most pairs are not seen in real documents | Maintainer's call; matches ZKPassport's 5x5 | open |
| 6 | Info (tests) | No synthetic document signs with a hash different from its SignerInfo digest algorithm, although the app selects them separately | Optional profile | open |

## Checked and sound

- **Which hash goes where:** in all 16 circuits the OID and DG1/DG15 use the data-group hash and the eContent uses the
  eContent hash, as named; `read_data_group_hashes` takes its size from the data-group digest.
- **The OID checked is the data-group hash's,** compared whole at a position fixed by the DER lengths, and every entry
  must have its length, so one eContent parses under one hash only.
- **The eContent digest** must be a whole window of the signed attributes, whose padding every `reg_sod` circuit
  forces to zero. A shorter SHA-1 digest adds no risk: a 20-byte search was already open through `reg_dg_sha1`.
- **`reg_sod`'s hash and the `reg_dg` variant** need no binding: comm_2 carries the signed attributes' bytes.
- **One document, one private nullifier:** DG1 and the nullifier come from comm_2, DG15 from the SOD; a document
  accepted by two variants gives the same leaf.
- **Dispatch:** the registry takes `reg_dg_` ids by prefix with layout (comm_2, leaf); the app picks the data-group hash
  from the LDS Security Object and the eContent hash from the SignerInfo, and names a hash outside the four.

Not checked by the reviewer: the full three-step registration of the 12 new documents and the app's Gradle tests
(both passed in CI), the hash libraries' internals, and real passports. A real passport of this kind was registered
and proven on a phone the same day.
