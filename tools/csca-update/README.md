# csca-update

Keeps the registry's CSCA trust anchors (the countries' passport signing certificates, requirement R16) up to date
without a server. It downloads the free official master lists, verifies them, compares them with the current set and
writes a **proposal** and a human-readable **diff**. It never changes anything itself: a controller reviews the diff
and applies the proposal to the registry (see `docs/MAINTENANCE.md`, "Certificate updates"). It runs in GitHub Actions
(`.github/workflows/csca-update.yml`).

## Use

```
pip install --require-hashes --only-binary=:all: -r requirements.txt
python3 -I csca-update propose --out-dir out [--max-add 150] [--created-at 2026-11-29T00:00:00Z]
python3 -I csca-update record-applied out/proposal-*.json   # after a controller applied them, in this order
```

`propose` writes `out/proposal-001.json`, `out/proposal-002.json`, ... and one `out/diff.md`, and prints one line of
counts. It exits with 1, writing nothing, if any list is refused or cannot be fetched, so a bad list never gives a
partial proposal; it also refuses an `--out-dir` that already holds proposal files, so that an old part is never
mistaken for a new one. Run `python3 -I` so that Python does not read modules from the current folder.

`--max-add` is the most certificates in one proposal file (default 150, about 0.3 MB). A larger change is split into
numbered files that the registry applies one after the other, each as its own logged change. Every file stays under
1 MiB; `propose` fails, naming the file, if one would not (lower `--max-add`). `record-applied` takes all the files, in
the order they were applied, and changes `current.json` only if every one of them fits.

`--created-at` is the proposal's creation time and also the moment certificates are checked against (a certificate
whose `notAfter` is earlier is expired). Without it the latest signing date among the lists is used. The same lists,
current set and `--created-at` give byte-identical output.

On the maintainer's laptop run everything through `sandbox.sh` (bubblewrap: no access to keys, tokens or the home
folder; build folder in `$CSCA_BUILD`; a network of its own, empty, that reaches only PyPI and the four publishers of
`sources.json` through a proxy, see [../sandbox-net/README.md](../sandbox-net/README.md). A new source needs its host in
`../sandbox-net/hosts/csca-update.txt`; a test checks that):

```
tools/csca-update/sandbox.sh python3 -m venv "$CSCA_BUILD/venv"
tools/csca-update/sandbox.sh pip install --require-hashes --only-binary=:all: -r "$PWD/tools/csca-update/requirements-dev.txt"
tools/csca-update/sandbox.sh python3 -m pytest -p no:cacheprovider "$PWD/tools/csca-update/tests"
tools/csca-update/sandbox.sh python3 -I "$PWD/tools/csca-update/csca-update" propose --out-dir "$CSCA_BUILD/out"
```

## What is verified

Per list in `sources.json`:

1. The download (a zip for Germany and Italy) is read in memory, at most 32 MiB.
2. The CMS signature holds, with SHA-256, 384 or 512 only, and the signed digest equals the hash of the content.
3. The signer certificate was **issued by the publisher's CSCA pinned in `sources.json`** (`signer_ca`: a file in
   `anchors/` and its fingerprints). Another signer, or an anchor file that differs from its pinned fingerprint, is
   refused.
4. The signer and that CSCA were valid on the signing date, and the signer carries the ICAO master-list-signing key
   usage (2.23.136.1.1.3), so a document signer of the same CSCA cannot publish a list.
5. Entries that are not readable certificates, or have no country, are reported in the diff and not added.

Then the certificates of all lists are merged by SHA-256 of the DER; expired ones are reported and not added.

Not checked: revocation lists of the list signers. The anchors were downloaded from the publishers' own sites and
match the fingerprints printed there (2026-11-29); each is also carried by the other publishers' lists, which the diff
shows. An independent channel (the ICAO PKD) needs a terms agreement, so it is not used.

## What goes in the proposal

The proposal is cut into **parts**, `proposal-001.json` onward. Each part is a complete `ipp-csca-proposal/1` with the
same `created_at` and `sources`; the removals are in the first part, and the additions follow in order of country and
certificate hash, at most `--max-add` per part. An empty proposal is one part with empty `add` and `remove`; the diff
then says `No change` and there is nothing to apply.

- **add**: certificates in a verified list, not expired, not in the current set, and, for RSA keys, with the public
  exponent 65537 or 3. Circuits exist for no other (the trust-anchor leaf does not commit to the exponent) and the
  registry refuses any other, so such certificates are left out and listed in the diff under "Refused: RSA
  exponent not 3 or 65537".
- **remove**: certificates in the current set that are expired (`expired on <date>`), or that no list carries any more
  (`no longer in any source list`). The second reason applies only to certificates whose recorded `source` is one of
  the configured lists: anything added by hand, or from a url that has since changed, is kept until it expires.

Format `ipp-csca-proposal/1`, compact JSON on one line, implemented by the registry:

```
{"format":"ipp-csca-proposal/1","created_at":"2026-11-29T00:00:00Z",
 "sources":[{"url","sha256","signer_subject"}],
 "add":[{"der_b64","country","source"}],
 "remove":[{"cert_sha256","reason"}]}
```

- `sources` is sorted by `url`. `sha256` is the hash of the list file that was verified (for a zip, the file inside),
  `signer_subject` the subject of the list's signer certificate.
- `add` is sorted by `country` and certificate hash. `der_b64` is the certificate as it appears in the list,
  `country` its `C=` in upper case, and `source` the `url` of the first list (by source id) that carries it. The
  diff shows every list that carries it.
- `remove` is sorted by `cert_sha256` (SHA-256 of the DER, hex), and only in the first part.

## Files

| File | What |
|---|---|
| `sources.json` | The lists: id, url, terms, credit line, and the pinned publisher CSCA. Anchor files are named relative to it. |
| `anchors/*.der` | The publishers' CSCA certificates that issued the list signers. |
| `current.json` | Snapshot of the registry's current set (`ipp-csca-snapshot/1`, one certificate per line, no DER). Empty until the first proposal is applied; `record-applied` updates it. Later the registry's listing replaces it. |
| `known_curves.json` | Parameters of the named EC curves, to recognise the many CSCAs that spell their curve out. |
| `requirements*.txt` | Pinned dependencies with hashes (wheels only). |
| `csca_update/`, `tests/` | The code and its tests (synthetic lists signed by a test CA; no network). |

## Credits and terms

The Dutch list is from [npkd.nl](https://www.npkd.nl/), published by the Justitiële Informatiedienst under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); the diff carries the credit line and the date of the run.
Its terms allow automated retrieval at most once per day. The German list's terms forbid advertising with it and
suggesting cooperation with the BSI. The ICAO PKD and the ICAO master list are not used: they need a terms agreement.
