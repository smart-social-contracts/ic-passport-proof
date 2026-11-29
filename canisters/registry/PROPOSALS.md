# CSCA update proposals (`ipp-csca-proposal/1`)

The registry's trust anchors (the countries' CSCA certificates, requirement R16) change only through a proposal file.
`tools/csca-update` writes it from the verified master lists; a controller submits it with `propose_update` and
applies it with `apply_update`. This page is the exact format and every check the registry makes. The procedure is in
[docs/MAINTENANCE.md](../../docs/MAINTENANCE.md), "Certificate updates".

## Format

One JSON object, written compactly the way Python's `json.dumps(p, separators=(",", ":"))` writes it (ASCII only,
other characters as `\uXXXX`), optionally followed by one newline:

```
{"format":"ipp-csca-proposal/1",
 "created_at":"2026-11-29T00:00:00Z",
 "sources":[{"url":"https://…","sha256":"<64 hex>","signer_subject":"…"}],
 "add":[{"der_b64":"<base64 DER>","country":"DE","source":"https://…"}],
 "remove":[{"cert_sha256":"<64 hex>","reason":"expired on 2026-01-01"}]}
```

| Field | Rule |
|---|---|
| `format` | exactly `ipp-csca-proposal/1` |
| `created_at` | a UTC time, exactly `YYYY-MM-DDTHH:MM:SSZ` |
| `sources[]` | at most 64; each has exactly `url`, `sha256`, `signer_subject` |
| `sources[].url` | an `http://` or `https://` URL, at most 512 characters, listed once. Integrity comes from the list's CMS signature, which the tool checks, not from the transport (Sweden publishes over `http`). |
| `sources[].sha256` | 64 lower-case hex digits: the hash of the verified list file |
| `sources[].signer_subject` | non-empty text, at most 1,024 characters |
| `add[]` | at most **150** certificates (the tool splits larger updates into parts); each has exactly `der_b64`, `country`, `source` |
| `add[].der_b64` | standard base64 with padding, nothing else; a DER X.509 certificate of 64 to 16,384 bytes |
| `add[].country` | the certificate's subject `C=` in upper case: two or three capital letters, and it must equal the certificate's own `C=` |
| `add[].source` | the `url` of one of `sources`, or `synthetic` (test mode only, see below) |
| `remove[]` | at most 2,000; each has exactly `cert_sha256` and `reason` |
| `remove[].cert_sha256` | 64 lower-case hex digits: sha256 of the DER of a current trust anchor |
| `remove[].reason` | non-empty text, at most 256 characters |

The proposal is refused if it is not canonical (no other whitespace, key duplicates, escapes or trailing data), has
other keys than these, adds or removes nothing, lists a certificate twice, or both adds and removes one. An escaped
surrogate without its pair (`\ud800` alone) is not valid JSON here and is refused. The text a
reviewer reads is therefore the text that is applied. `proposal_sha256` in the change log is the sha256 of the
submitted text, final newline included.

## What the registry reads from each certificate

It parses the DER itself (`registry/src/der.rs`) and does not verify the certificate's signature: a CSCA is
trusted because a controller applied it.

- `C=` of the subject, which must equal `country`;
- the validity: a certificate already expired (by UTC date) is refused;
- the public key: for RSA (`rsaEncryption` or `id-RSASSA-PSS`) the modulus, big-endian, in key-size bytes; for EC
  (`id-ecPublicKey`, named or explicit curve) the uncompressed point's X ‖ Y. Compressed points are refused.
- for RSA, the public exponent: it must be **65537 or 3**. The leaf does not commit to the exponent; each RSA
  CSCA→DSC circuit hard-codes one (65537, or 3 in the `_e3` circuits for CN, KR and VA), so a CSCA with another
  exponent is refused (`tools/csca-update` leaves such certificates out and lists them in the diff under "Refused:
  RSA exponent not 3 or 65537"). In the four master lists of 28 Nov 2026 that is 7 of 706 certificates (NG 5,
  IR 1, SN 1).

Each certificate gets one leaf per issuing-state code of its country (today exactly one,
`ipp_crypto` `issuing_state`: ISO 3166-1 alpha-3, Germany `DEU`, `EU`→`EUE`, `UN`→`UNO`, `XO`→`XOM`, `KS`/`XK`→`RKS`).
An unknown country is refused. The leaf is `ipp_crypto.csca.csca_leaf(code, public_key, not_after, fingerprint)` with
`not_after` the Unix time of the certificate's notAfter (capped at 2^32 − 1) and `fingerprint` =
`field31(sha256(DER))`.

## Calls

- `propose_update(text) -> Result<nat64, text>`: controllers only (`is_authorised`). Checks everything above, computes
  the new leaves, stores the proposal as pending and logs a `propose` entry. Returns the proposal id.
- `apply_update(id) -> Result<LogEntry, text>`: controllers only. Applies a pending proposal as one change and logs a
  `csca_update` entry. It is refused, changing nothing, if a certificate to add is already a trust anchor or has
  expired since, or a certificate to remove is not a trust anchor: the proposal is stale, so generate a new one.
- `proposal(id)`, `trust_anchors(from, limit)`, `csca_entries(from, limit)`, `csca_root()`, `change_log(from, limit)`:
  queries.

The CSCA tree (depth 16) holds the leaves in the order the certificates were added: a proposal's `add` order, one
leaf per issuing-state code, after the leaves already there. A removal deletes the certificate's leaves and the later
ones move up. So the root follows from the applied proposals in order, which `change_log` records with their
sha256; `csca_entries` lists the leaves with their index. A proposal that **removes** anything (it may be a revocation) makes the new root the only accepted
one; a proposal that only adds keeps the current root and the eight before it, so registrations proven against them
still pass.

## Instruction budget

Each call is refused with a clear error, before doing the work, when its estimated cost exceeds 20B instructions
(half of an update call's 40B limit). The estimate counts the proposal's size, the Poseidon2 permutations of the new
leaves, and the leaves of the rebuilt tree, with constants measured on PocketIC (canisters/README.md). A call that
would still run out traps and changes nothing.

## Test mode

A registry installed with `test_mode = true` also accepts `"source":"synthetic"` (no `sources` entry needed) and
the country `UT` (Utopia, ICAO's specimen state, as `UTO`), for synthetic test passports. Its results carry
`environment = "test"`. Outside test mode both are refused.
