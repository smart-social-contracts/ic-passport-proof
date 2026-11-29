# Status

_Updated 29 Nov 2026._

## Done
- Phase 0. The decision is in [decisions/0001-stack.md](decisions/0001-stack.md) and the protocol draft in
  [design/protocol.md](design/protocol.md). Measurements:
  - [canister verification cost](../spikes/canister-verify/RESULTS.md);
  - [document coverage](phase0/coverage.md);
  - [chip authentication](phase0/aa-ca.md);
  - [app stack](phase0/app-stack.md);
  - [proving cost](../spikes/proving/RESULTS.md).
- Phase 1, in progress:
  - toolchain pinned: nargo 1.0.0 + bb 5.2.1, checked against the verifier in CI;
  - `crypto-py/ipp_crypto`, the reference encodings, with 84 tests against Noir;
  - the synthetic passport generator;
  - the seven circuits (registration: RSA-4096 and P-384 CSCA, RSA-2048 and P-256 DSC, SHA-256 integrity; requests
    without AA and with RSA AA), with fixtures and `circuits/scripts/prove-request`;
  - the verifier and registry canisters. 81 host tests and 19 PocketIC tests, including **end to end with real
    proofs** for both synthetic profiles: registration, request, replay and rebinding refused, `aa_skipped`, then
    an `aa_fresh` takeover. A registration costs 1.0–1.15B cycles (~$0.0015), a request ~0.3B (~$0.0004);
  - `canisters/scripts/deploy-local.sh`: a local PocketIC with an HTTP gateway, both canisters and the synthetic trust
    anchors;
  - `tools/csca-update`: the four free master lists, signatures verified, 706 CSCAs, split proposals, a weekly CI run.
- Phase 2, in progress: the app skeleton with policy checks, the IC client (certified calls, BLS), request intake,
  consent, MRZ entry and NFC.
  - The on-device prover ([app/prover-native](../app/prover-native/README.md)): `libippprover.so` for arm64 builds
    from source with the NDK, twice to the same bytes, and the same code proves on x86-64 what `nargo` and `bb`
    prove. It has not run on a phone.

## Next
- More circuit variants for the target countries, and ECDSA Active Authentication (in progress).
- An independent soundness review of the circuits (in progress).
- The native prover wired into the app's build, and its first run on a phone.
- A host end-to-end run of the app's core against the local deployment.
- Phase 3: the release pipeline (container image, double build, SBOM, draft release).

## Open questions for the maintainer
1. **R5 narrowed to AA.** Chip Authentication can't be shown to a third party, so the result reports only AA.
   Accept in writing?
2. **QR codes.** They carry a deep link scanned by the phone's own camera app; our app's camera is for MRZ only.
   Is that the intended reading of R7?
3. **R12 and AndroidX.** Small AndroidX native libraries (CameraX, DataStore) are prebuilt. We avoid them. Is an
   exception wanted instead?
4. **Product name and `applicationId`.** Working name `ic-passport-proof`, `org.smartsocialcontracts.passportproof.dev`.
5. **No phone was available.** The R8 phone measurement needs one.
6. **CSCA revocation (T9b).** Removing a trust anchor doesn't yet invalidate documents registered under it. Is the
   v2 fix in the threat model acceptable as the plan?
7. **NPKD retrieval limit.** While the CSCA tool was being built, npkd.nl was fetched about five times in an hour,
   against its once-a-day limit. The weekly CI job is within it.
