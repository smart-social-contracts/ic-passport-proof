# Maintenance

Recurring tasks, written down so that a new maintainer can do them.

## Certificate updates

The registry holds the countries' CSCA certificates (R16). Countries rotate them and publish them in national master
lists, so the set must be refreshed. `tools/csca-update` does the fetching, the verification and the diff; a
controller decides and applies.

### What runs

`.github/workflows/csca-update.yml`:

- On every pull request that touches `tools/csca-update/`: the tests (no network).
- Every Monday 04:23 UTC, and when started by hand (Actions, csca-update, Run workflow): the tests, then
  `csca-update propose`. It downloads the four free official lists (Germany BSI, Italy, Netherlands NPKD, Sweden),
  verifies each one against the publisher's CSCA pinned in `tools/csca-update/sources.json`, compares the result with
  `tools/csca-update/current.json`, and uploads the proposal files (`proposal-001.json`, ...) and `diff.md` as the workflow artifact
  `csca-proposal` (kept 90 days).

It commits nothing and applies nothing. If a list is refused (wrong signer, broken signature, not reachable) the job
fails and there is no proposal; read the log. The ICAO PKD and the ICAO master list are not used because they need a
terms agreement. GitHub switches off scheduled workflows of a public repository after 60 days without repository
activity: if the Monday run is missing, enable it again in the Actions tab.

How it verifies and what the files mean: `tools/csca-update/README.md`.

### Reviewing the diff

Open `diff.md` of the run. Check, in this order:

1. **Sources.** Each list is signed recently, and not earlier than in the previous proposal (the NPKD server was seen
   serving an older list from one of two backends; the other lists make up for it, but note it). The last column, the
   lists that also carry the publisher's own CSCA, should not say `none`.
2. **Removals.** `expired` is routine. `no longer in any source list` needs a reason: look at the issuing state's
   own publication, because a CSCA that vanishes from every list may have been revoked or may have been dropped by
   mistake.
3. **Additions** per country. A new certificate that only one list carries (the `In lists` column) deserves a second
   source, for example the state's own site. Check `Signed with` and `Valid` look like that state's earlier
   certificates.
4. **Expired** and **unreadable** sections are information: they are not in the proposal.

The first proposal adds everything: about 700 certificates in 5 files of at most 150 additions. The diff lists the
files with their sizes and SHA-256. An empty proposal says `No change`: there is nothing to apply.

### Applying a proposal (controllers only)

1. Download the proposal files and `diff.md` from the run's artifact. To check them, run the tool again with the same
   `--created-at` (the `created_at` inside the files): if the publishers' lists have not changed since, the output is
   byte-identical; the `sha256` of each list is in the files, and the SHA-256 of each file is in the diff.
2. Apply the files **in order** (`proposal-001.json` first, which also holds the removals). For each file, call
   `propose_update` on the registry with it, then `apply_update` with the id it returns. Each file is its own logged
   change, under 1 MiB so that it fits one call. The exact calls and the argument encoding are in
   [canisters/registry/PROPOSALS.md](../canisters/registry/PROPOSALS.md). Both calls are controller-only. The change
   log records the SHA-256 of each file. If one file fails, stop: the earlier ones stay applied, and the next run
   proposes what is still missing.
3. Record what was applied in the snapshot and commit that in a pull request, so that the next run compares with the
   right set: `python3 -I tools/csca-update/csca-update record-applied proposal-*.json` (the files you applied, in
   order) updates `tools/csca-update/current.json`. If you stopped early, list only the files that were applied.
   (When the registry can list its anchors, that listing replaces the snapshot.)

### Changing a source or a publisher's CSCA

`tools/csca-update/sources.json` is the trust root together with `tools/csca-update/anchors/`. When a publisher
introduces a new CSCA for signing its lists, add the new certificate to `anchors/`, pin its SHA-256 in `sources.json`,
and check it against the fingerprint printed on the publisher's own page (listed there as `fingerprint_page`) and
against the other publishers' lists. Do not take a fingerprint from the same download as the certificate. If a source
`url` changes, certificates recorded under the old one are no longer removed automatically when they leave the lists
(they still go when they expire); remove them by hand if needed.

Terms of the lists are in `sources.json`. The Dutch list is CC BY 4.0: the diff carries the credit line, and the
NPKD terms allow automated retrieval at most once per day.

## Build toolchain and releases

The tools that build the APK are pinned in four places, each with a SHA-256, and the build container installs them by
calling those files, so a bump is a change to the file and nothing else:

| Tool | File |
|---|---|
| JDK, Gradle, Android platform and build-tools, NDK, CMake (the app's build) | `app/tools/fetch-toolchain.sh` |
| NDK and Rust (the prover) | `app/prover-native/TOOLCHAIN` (the NDK is pinned here and in `fetch-toolchain.sh`: bump both) |
| nargo and bb | `circuits/TOOLCHAIN` (they move together with the circuits and the registry canister's verifier and Poseidon2) |
| Debian base image and apt snapshot | `build/Dockerfile` (the digest of `debian:trixie-slim`, and the snapshot date of the day that image was made) |

After a bump, run the **release** workflow by hand (Actions, release, Run workflow, without `draft`): it builds twice and
compares. Pull requests that touch `build/` run it as well. A bump of the NDK, the JDK or a Gradle plugin is the kind that
changes the bytes, so expect the SBOM and the APK hash to change.

How to rebuild a release: [REBUILDING.md](REBUILDING.md). How the maintainer signs and publishes one:
[RELEASING.md](RELEASING.md). The source jars of the LGPL libraries (JMRTD, SCUBA, cert-cvc) are pinned in
`build/lgpl-sources.lock`: change it when one of those versions changes, and the workflow fails until you do.
