# Threat model

**Status:** draft, 29 Nov 2026, written with protocol v1 ([design/protocol.md](design/protocol.md)). Nothing here
has been externally audited.

## What we protect

| Asset | Where it lives | Harm if exposed or forged |
|---|---|---|
| Chip data: MRZ, DG1, DG2, DG15, SOD | the phone only (R1) | identity theft; linking a person to everything they prove |
| The holder's photo, if the user turned on "Show photo" for a document | the phone only: a small JPEG in the sealed record of My documents (R1, R9) | a face linked to a name, to a document and to the use of the app by anyone who gets at the unlocked phone |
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
| T8 | Draining cycles with invalid submissions, or with requests nobody needs | Only requesters on the registry's list (set by the controllers, logged) can create requests, and a fresh install lists none. A registration needs an open request of a listed requester, and each request allows 3 registrations. Cheap checks run before verification. A request closes after 5 rejected proofs. Registration proofs are verified one at a time, stopping at the first failure, under a global token bucket (30, refilled 5 a minute). Request ids are random, so requests can't be enumerated. Calls that would be refused are dropped before they run (`inspect_message`) | **Who can spend the operator's cycles:** a listed requester, up to 120 requests a minute, each with 3 registrations (about 2.3B cycles) and 5 proofs (about 1.2B), so list only services you trust; removing one stops it at once. Anyone who sees a request id (it's in the QR code) can fail that request with 5 garbage proofs or use up its 3 registrations, and the requester has to make a new one. Anyone who keeps sending garbage can keep registration paused. Total cycle burn is bounded by the caps. A compromised controller can list itself. **If a proof existed that makes the verifier trap, sending it would be free and unlimited:** the proofs are verified inside the call (one canister), and a trap undoes the whole call, so the attempt is not counted, the registration is not counted and the bucket is not charged, while the canister pays the instructions up to the trap (at most about 0.25B cycles each time). Anyone who sees the id of an open request could then send that proof again and again until the request expires, up to 24 hours, limited only by the network. It is believed that no such proof exists: the verifier crate reads a proof as fixed-size words after checking its length and returns an error for whatever is malformed, and a test changes every word of a valid proof in five ways and cuts and extends it (all are rejected, none traps). That is evidence, not a proof. **A call that is let in is paid for:** the door (`inspect_message`) turns away, for nothing, every call that no method would act on (strangers' calls to the controllers' methods, proofs that fail a check that needs no verification, oversized arguments, unknown methods), but a query sent as a replicated call is let in and costs about 7M cycles, and anyone can send those |
| T9 | Controllers or their keys are compromised | Every trust-anchor and key change is logged and queryable. Proposals come from `tools/csca-update`, reproducibly and from signed master lists, in CI. Planned: a governance canister takes over `is_authorised` | Until then, controllers are trusted |
| T9b | A compromised CSCA is removed, but documents already registered under it keep working | None yet: a leaf doesn't record its CSCA, so the registry can't tell which leaves to drop. Removing a CSCA only stops new registrations | Fix planned for v2: the leaf commits to its CSCA leaf, and each request proof shows that CSCA is still in the current trust-anchor tree (about 16 Poseidon2 hashes more per request) |
| T10 | A tampered app build | Reproducible builds checked by a double build, pinned and verified dependencies, sandboxed builds, no JitPack, the maintainer's hardware-key signature | Trust in the maintainer's key and in the GitHub-hosted runners |
| T11 | Data left on the phone | Nothing is stored unless the user opts in. Stored data is encrypted with an Android Keystore key that works only shortly after the screen lock was confirmed, and deleted in one tap. DG2 is read only for a document whose "Show photo" switch the user turned on, and then only a small picture of it is kept, in that sealed record; turning the switch off deletes it at once | A rooted or compromised phone: out of scope. A thief who holds the phone **unlocked** (or knows its lock) can open My documents and see the face, the nickname, the country, the expiry date and the last three characters of the number of every document, and the name where the user turned it on. The photo is only there if the user chose so for that document |
| T12 | Test results passed off as real | `test_mode` canisters mark results `environment = "test"`. Synthetic trust anchors are refused outside test mode | None known |
| T13 | A soundness bug in a circuit, prover or verifier | Reuse of ZKPassport's circuits (internally audited only), zkVerify's port of the Solidity verifier, negative tests, fuzzing (phase 4), and a scoped external audit | Real until audited |
| T14 | Telemetry or hidden network calls | No analytics or crash SDKs. A test fails on any host other than the IC boundary hosts. Network security config allowlist | None known |
| T15 | A crafted photo file attacks the picture decoder | The photo is read only when the user asked for it. Its hash is checked against the SOD before any decoder sees it (`FacePhotos`, the one way to a decoder), but the SOD's signature is checked only inside the proof, so a chip that is not a real one can still give a file that matches its own SOD. JPEG is decoded by the system; JPEG 2000 by OpenJPEG built from source, without its HTJ2K part, linked with exactly the imports of `tools/libippjp2-imports.txt` (nothing that opens a file or a connection; a tripwire, not a proof: a system call needs no import). What the file promises is read and limited before OpenJPEG is given the file, and exactly this is bounded: the input (1 MiB; for a JP2 file the codestream box must reach the end of the input, and a palette is refused); the SIZ segment (at most 4 components, 4096 px a side, 2 megapixels, 1024 tiles); every later marker segment, against an allow-list (a marker OpenJPEG would skip by hunting for the next one it knows is refused, since it could hide a coding style from the walk), with at most 16 quality layers, 10 wavelet levels, precincts of 16 samples or more, no progression order changes and no coding style in tile-part headers; a palette, which OpenJPEG would apply after these checks and which turns one component into up to 255, is refused and OpenJPEG is told to ignore it; and the size of every component after its header. A decode still has no time limit of its own: what a file may ask is bounded, not timed, and the decoding runs on the worker thread. Decoding is off the main thread and out-of-memory ends in "no picture". A fixed set of 600 damaged variants runs on every CI build (a regression test: it missed the one-level crash found in review), and `openjpeg/fuzz.sh` runs libFuzzer with AddressSanitizer on request | A memory-safety bug in OpenJPEG or the system decoder reached through a hostile chip held to the phone by the user; one libFuzzer run is not a proof. A chip asked for DG2 because the user chose a document may be another one: its DG2 is hash-checked but then dropped unused unless it is a remembered document with its own switch on |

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
