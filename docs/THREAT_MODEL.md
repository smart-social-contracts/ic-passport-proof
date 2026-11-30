# Threat model

**Status:** draft, 29 Nov 2026, written with protocol v1 ([design/protocol.md](design/protocol.md)). Nothing here
has been externally audited.

## What we protect

| Asset | Where it lives | Harm if exposed or forged |
|---|---|---|
| Chip data: MRZ, DG1, DG2, DG15, SOD | the phone only (R1) | identity theft; linking a person to everything they prove |
| The leaf opening (salts, data) | the phone, encrypted, only if the user opts in | lets the holder prove as that document |
| Nullifiers | the registry, per scope | a pseudonym per service; linking them across services would track the person |
| Trust anchors (CSCA certificates, verification keys) | the registry | a forged anchor lets anyone prove anything |
| Requests (nonce, binding) | the registry | a reused binding would allow replay |

## Who might attack

- **A requester** that wants more than it asked, or wants to track users across services.
- **A user** who wants to prove false facts, or to get several identifiers from one document.
- **A copy-holder**: anyone who has once read the chip (a hotel, a border, a malware app) or got a dump.
- **Canister controllers**, who can change trust anchors and code.
- **IC node providers and boundary nodes**, who see ingress messages and can tamper with unverified responses.
- **The supply chain**: a dependency, build tool or CI step that changes the app.

## Threats and what stops them

| # | Threat | Mitigation | What remains |
|---|---|---|---|
| T1 | A forged or altered document | The registration circuits check CSCA→DSC→SOD→DG hashes in zero knowledge, against the registry's trust-anchor root | Only as good as the trust anchors (T9) and the circuits (T13) |
| T2 | A copy-holder proves as the holder | Active Authentication inside the request proof, over a challenge from the canister's fresh nonce (`aa_fresh`). A document with DG15 can't be presented as `none_unsupported`. Requesters can demand `aa_fresh`, and an `aa_fresh` proof takes over a nullifier first claimed without AA | Documents without AA: a copy-holder can register and prove exactly as the holder can (R5 risk text below) |
| T3 | Replay of a proof, or reuse for another request or canister | The public inputs carry the binding (canister id, request id, nonce, scope, requester, expiry, query). Each request is answered once. Nullifiers are single-use per scope. `current_date` must be the registry's UTC date (10 minutes of grace across midnight) | None known |
| T4 | Linking a user across services | `scope_id` is namespaced by the requester principal. `nullifier = Poseidon2(private_nullifier, scope_id)`. Request proofs reveal only the tree root, not the leaf | Timing between a registration and the first request. Anyone who has read the chip can compute a person's nullifiers, because there is no server-side OPRF (R18) |
| T5 | Learning which leaf a phone uses by watching what it fetches | There is no per-leaf API. The phone downloads the leaves and computes its own path | Scales to about 10^5 documents (protocol section 8) |
| T6 | A requester asks for more than the user saw | The consent screen shows the request as the canister stored it. The registry requires the proof's mask to equal the request's. Undisclosed facts never leave the circuit | None known |
| T7 | A boundary node alters what the phone sees | `request_info` is fetched with a replicated call and its certificate is checked against the IC root key. Data a wrong answer can't exploit (leaves) comes from plain queries | A compromised subnet: out of scope |
| T8 | Draining cycles with invalid submissions, or with requests nobody needs | Only requesters on the registry's list (set by the controllers, logged) can create requests, and a fresh install lists none. A registration needs an open request of a listed requester, and each request allows 3 registrations. Cheap checks run before verification. A request closes after 5 rejected proofs. Registration proofs are verified one at a time, stopping at the first failure, under a global token bucket (30, refilled 5 a minute). Request ids are random, so requests can't be enumerated. Calls that would be refused are dropped before they run (`inspect_message`). **Files:** anyone may upload a chunk of the circuit and SRS files (`upload_chunk`), but only one that the manifest compiled into the canister names, of its length and sha256, that is not stored yet; the door checks this, so a wrong, repeated, misplaced or oversized chunk costs nothing, and what can be stored is bounded by the manifest (243 different chunks, 169 MiB). The two methods the HTTP gateway reads files with are queries, and the door does not let them in as replicated calls | **Who can spend the operator's cycles:** a listed requester, up to 120 requests a minute, each with 3 registrations (about 2.3B cycles) and 5 proofs (about 1.2B), so list only services you trust; removing one stops it at once. Anyone who sees a request id (it's in the QR code) can fail that request with 5 garbage proofs or use up its 3 registrations, and the requester has to make a new one. Anyone who keeps sending garbage can keep registration paused. Total cycle burn is bounded by the caps. A compromised controller can list itself. **If a proof existed that makes the verifier trap, sending it would be free and unlimited:** the proofs are verified inside the call (one canister), and a trap undoes the whole call, so the attempt is not counted, the registration is not counted and the bucket is not charged, while the canister pays the instructions up to the trap (at most about 0.25B cycles each time). Anyone who sees the id of an open request could then send that proof again and again until the request expires, up to 24 hours, limited only by the network. It is believed that no such proof exists: the verifier crate reads a proof as fixed-size words after checking its length and returns an error for whatever is malformed, and a test changes every word of a valid proof in five ways and cuts and extends it (all are rejected, none traps). That is evidence, not a proof. **A call that is let in is paid for:** the door (`inspect_message`) turns away, for nothing, every call that no method would act on (strangers' calls to the controllers' methods, proofs that fail a check that needs no verification, oversized arguments, unknown methods), but a query sent as a replicated call is let in and costs about 7M cycles, and anyone can send those. **The files** cost the canister what the right chunks cost, and anyone can make it take them in (they are public): the ingress of each, 2.2B cycles for a MiB, **0.37T cycles (≈ US$0.5) for all of them, once**, and then 1.7T cycles (≈ US$2.4) a year to keep them (PocketIC's prices, canisters/README.md, "Cost"). **Copies in the ingress pool.** The door looks at the canister's state when a node accepts a message, and an accepted message waits in the ingress pool, up to its expiry of 5 minutes, until a block includes it; the canister is charged then. So copies of a chunk that were accepted before the first copy ran are all charged (2.2B each), and the method refuses all but the first. What bounds this is what the subnet can include while they wait: some 1,000 messages of this size in 5 minutes (blocks of about 4 MiB, about one a second: an estimate from the IC's limits, not a measurement), about 2.2T cycles (≈ US$3) for one chunk. An attacker can go on to the next chunk and repeat it, so for all 243 chunks the worst case is about 243 times that (≈ 535T cycles, ≈ US$730), at the rate at which the subnet takes ingress, so over hours; and none of it for a chunk that is stored. The files should therefore be uploaded right after the install, by the deployment itself, before anyone can know the canister: `deploy.sh` does. The chunks of a manifest that an upgrade replaced stay, and are paid for, until a controller calls `prune_chunks` (logged) |
| T9 | Controllers or their keys are compromised | Every trust-anchor and key change is logged and queryable. Proposals come from `tools/csca-update`, reproducibly and from signed master lists, in CI. Planned: a governance canister takes over `is_authorised` | Until then, controllers are trusted |
| T9b | A compromised CSCA is removed, but documents already registered under it keep working | None yet: a leaf doesn't record its CSCA, so the registry can't tell which leaves to drop. Removing a CSCA only stops new registrations | Fix planned for v2: the leaf commits to its CSCA leaf, and each request proof shows that CSCA is still in the current trust-anchor tree (about 16 Poseidon2 hashes more per request) |
| T10 | A tampered app build | Reproducible builds checked by a double build, pinned and verified dependencies, sandboxed builds, no JitPack, the maintainer's hardware-key signature | Trust in the maintainer's key and in the GitHub-hosted runners |
| T11 | Data left on the phone | Nothing is stored unless the user opts in. Stored data is encrypted with an Android Keystore key and deleted in one tap. No DG2 is read | A rooted or compromised phone: out of scope |
| T12 | Test results passed off as real | `test_mode` canisters mark results `environment = "test"`. Synthetic trust anchors are refused outside test mode | None known |
| T13 | A soundness bug in a circuit, prover or verifier | Reuse of ZKPassport's circuits (internally audited only), zkVerify's port of the Solidity verifier, negative tests, fuzzing (phase 4), and a scoped external audit | Real until audited |
| T14 | Telemetry or hidden network calls | No analytics or crash SDKs. A test fails on any host other than the IC boundary hosts. Network security config allowlist | None known |
| T15 | A wrong circuit or SRS file reaches the app: a hostile uploader, controller or boundary node | The app checks the sha256 of every file it downloads against the manifest built into the app (the pins of `circuits/app-assets.manifest.json` and `srs.sh`, as for the files in its APK), and uses none that differs. The canister takes only chunks whose sha256 its manifest names, so what it holds are the manifest's chunks whoever uploaded them. Its answers are not certified, so a boundary node can alter them, and the app's check is what catches that. A return link (`return_url`) is the requester's claim, bound to nothing: the app shows its host and opens it only after a verified answer, on a tap | Withholding or altering files makes a download fail: the app has to keep working from what it ships, or retry, and a controller who upgrades the canister with another manifest changes what it serves (not what the app accepts). The app side is not built: nothing downloads these files yet, and the app that does must make the check above. A return link can lead to any https host a listed requester names: it shows the user a site, not proof of anything |

## Plain-words risk for documents without Active Authentication (R5)

Some passports and ID cards can't prove that the physical chip is present. For those documents, anyone who has
once copied the chip's data can prove the same facts as the holder and claim the holder's identifier for a service
first. The result marks such proofs `none_unsupported`, so a service can refuse them or treat them with care. If
the holder later proves with a document that supports chip authentication, the identifier moves to that proof.

## Out of scope

- A compromised phone OS.
- A compromised IC subnet.
- Coercion of the user.
- Side channels on the phone.
- The privacy of the requester's own application.
