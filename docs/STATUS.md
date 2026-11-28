# Status

_Updated 29 Nov 2026._

## Done
- Phase 0. The decision is in [decisions/0001-stack.md](decisions/0001-stack.md) and the protocol draft in
  [design/protocol.md](design/protocol.md). Measurements:
  - [canister verification cost](../spikes/canister-verify/RESULTS.md);
  - [document coverage](phase0/coverage.md);
  - [chip authentication](phase0/aa-ca.md);
  - [app stack](phase0/app-stack.md);
  - proving cost (in progress).

## Next
- Phase 1: circuits (registration + request), the verifier and registry canisters, PocketIC tests with synthetic passports.
- Phase 2: the Android app.
- Phase 3: the reproducible pipeline.

## Open questions for the maintainer
1. **R5 narrowed to AA.** Chip Authentication can't be shown to a third party, so the result reports only AA.
   Accept in writing?
2. **QR codes.** They carry a deep link scanned by the phone's own camera app; our app's camera is for MRZ only.
   Is that the intended reading of R7?
3. **R12 and AndroidX.** Small AndroidX native libraries (CameraX, DataStore) are prebuilt. We avoid them. Is an
   exception wanted instead?
4. **Product name and `applicationId`.** Working name `ic-passport-proof`, `org.smartsocialcontracts.passportproof.dev`.
5. **No phone was available.** The R8 phone measurement needs one.
6. **Private vulnerability reporting.** SECURITY.md points to GitHub's private reporting. Please enable it in the repository settings if it is off.
