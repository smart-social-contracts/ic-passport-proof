# ic-passport-proof

Prove facts from your passport's NFC chip to an Internet Computer canister without revealing the passport data:
an Android app that proves on the phone, and canisters that verify on chain. Open source and reproducibly built.

**Status:** pre-release (1 Dec 2026). Everything below builds and is tested in CI with synthetic passports. One
real passport has been verified from one phone, against a local test IC. The registry runs on the IC mainnet
(`p7rgz-myaaa-aaaac-qhraa-cai`), but takes no requests yet and has answered none; nothing has been externally audited. Don't rely on it for anything that matters. What's done and what's open: [docs/STATUS.md](docs/STATUS.md).

## Screenshots

<p>
  <img src="docs/ui/readme/home.png" width="168" alt="Home: scan a request or paste its link">
  <img src="docs/ui/readme/consent.png" width="168" alt="Consent: who asks and what, in plain words">
  <img src="docs/ui/readme/chip-waiting-antenna-known.png" width="168" alt="Reading the chip: where to hold the passport">
  <img src="docs/ui/readme/proving-new-document.png" width="168" alt="Proving: the steps and their times">
  <img src="docs/ui/readme/done.png" width="168" alt="Done: what the requester can now see">
</p>

Home, consent, reading the chip, proving, done. The app does not let itself be photographed (its window is
`FLAG_SECURE`), so these are drawn from its own screens by a test. Every screen, in light and dark:
[docs/ui/](docs/ui/).

## How it works

1. A service creates a request on the registry canister: a scope, what it wants to know (nationality, age ≥ N, not
   expired, chip-authenticated), and an expiry. It shows the user a QR code with a deep link.
2. The app shows who asks and what, in plain words. If the user approves, the app reads the passport chip over NFC
   (MRZ by camera or by hand; PACE or BAC; DG1, DG15 and the SOD, never the photo).
3. The first time, the app proves on the phone that the document is signed by a country's CSCA, and registers a
   salted commitment in the canister's document tree.
4. For the request, it proves membership in that tree, the asked facts, and a per-scope identifier (nullifier).
   If the chip supports Active Authentication, it also proves a fresh chip signature over a challenge from the
   request. The proof is bound to the canister, request, nonce, scope, requester and expiry.
5. The registry canister verifies the proof itself, records the nullifier, and the service reads
   the result.

The passport data never leaves the phone. The app talks only to IC boundary nodes; there is no server, no
telemetry and no Google dependency. The details are in [docs/design/protocol.md](docs/design/protocol.md), the
reasons for these choices in [docs/decisions/0001-stack.md](docs/decisions/0001-stack.md), and what it defends
against in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## What's here

| Path | What |
|---|---|
| [circuits/](circuits/README.md) | Noir circuits (48: registration per algorithm, requests with and without AA), proven with Barretenberg 5.2.1 |
| [canisters/](canisters/README.md) | The registry canister (Rust), which also verifies the proofs; PocketIC tests; `scripts/deploy-local.sh`, `scripts/deploy.sh` |
| [app/](app/README.md) | The Android app (Kotlin, JMRTD), its IC client, and the on-device prover built from source ([app/prover-native](app/prover-native/README.md)) |
| [crypto-py/](crypto-py/README.md) | Reference encodings (Poseidon2, trees, leaves, identifiers): the values the canister, the app and the tests are held to |
| [sdk/](sdk/README.md) | The requester side: a TypeScript client (`sdk/js`) and a web component for the QR code and status (`sdk/widget`); how to use them: [docs/INTEGRATING.md](docs/INTEGRATING.md) |
| [examples/local-demo/](examples/local-demo/README.md) | `deploy-test-registry` (the registry in test mode on a local IC) and `answer` (a stand-in phone that answers a request with a made-up passport): try a requester without a phone |
| [tools/csca-update/](tools/csca-update/README.md) | Builds trust-anchor updates from official master lists, in CI |
| [tools/synthetic-passport/](tools/synthetic-passport/) | Synthetic test passports for every supported algorithm family |
| [build/](docs/REBUILDING.md) | The pinned build container, the release build, and the one-command rebuild check |
| [docs/](docs/) | Status, decisions, protocol, threat model, reviews, phase-0 research |
| [spikes/](spikes/) | Phase-0 measurements |

## Try it

- **The canister, end to end with real proofs:** `canisters/sandbox.sh bash canisters/scripts/test.sh` (see
  [canisters/README.md](canisters/README.md)).
- **A local IC with the canister and synthetic trust anchors:** `IPP_LOCAL_PORT=<port> canisters/sandbox.sh bash canisters/scripts/deploy-local.sh`.
- **Rebuild a release and compare it with the published APK:** `build/rebuild.sh <tag> [release.apk]`
  ([docs/REBUILDING.md](docs/REBUILDING.md)). How releases are made and signed is in [docs/RELEASING.md](docs/RELEASING.md).
- **Run it for your own project** (your own canister, app build and services): [docs/OWN_DEPLOYMENT.md](docs/OWN_DEPLOYMENT.md).

Licence: Apache-2.0. Third-party notices are in [NOTICE](NOTICE).
