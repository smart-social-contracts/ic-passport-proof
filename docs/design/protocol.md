# Protocol v1 (draft)

**Status:** draft, 29 Nov 2026. This is the contract between the circuits, the canisters and the Android app. Change it
only in a PR that updates all three sides, or with a version bump. Reasons for the choices are in
[decisions/0001-stack.md](../decisions/0001-stack.md).

Byte strings are written `a || b` (concatenation). `u32be(x)`, `u64be(x)` and `u256be(x)` are big-endian integers of 4, 8 and 32 bytes. `lp(b)` is
`u32be(len(b)) || b` (length-prefixed). `sha256` is SHA-256. `F` is the BN254 scalar field
(r = 21888242871839275222246405745257275088548364400416034343698204186575808495617). `field31(h)` is the first 31
bytes of a 32-byte hash read as a big-endian integer, which is always `< r`.

## 1. Components

| Component | Language | Job |
|---|---|---|
| `canisters/registry` | Rust | The one canister. Public API: requests, document tree, nullifiers, trust anchors, change log; verifies the UltraHonk proofs against the verification keys it stores ([decision 0002](../decisions/0002-one-rust-canister.md)) |
| `circuits/` | Noir | Registration circuits (document → leaf) and request circuits (leaf → disclosed facts) |
| `crypto-py/` (`ipp_crypto`) | Python | Reference encodings: Poseidon2, leaves, tree, hashes below. The canister's Rust code is tested against its values |
| `app/` | Kotlin | Android app: MRZ, NFC, proving, consent, submission |
| `tools/csca-update/` | Python | Fetch master lists, verify, diff, write a registry update proposal (runs in GitHub Actions) |

Proof system: Noir + Barretenberg UltraHonk with the Keccak transcript (`bb ... -t evm`), so that the Rust verifier
(zkVerify's `ultrahonk-no-std`, a port of the audited Solidity verifier) can check it. The exact nargo and bb versions
are pinned in `circuits/TOOLCHAIN` and must match the verifier crate.

## 2. Two phases: register once, prove per request

Proving a whole passport (certificate, signature, data groups) is heavy; doing it for every request would also
reveal the same values every time and let the canister link requests. So:

1. **Registration (once per document per phone).** The phone proves the document chain with three circuits (the
   ZKPassport split, Apache-2.0): CSCA→DSC, DSC→SOD, SOD→data groups. Their outputs chain through salted commitments.
   The last one, the **leaf**, is a Poseidon2 commitment to the document data the request circuit needs. The registry
   verifies the three proofs, checks the chain and the trust-anchor root, and appends the leaf to its **document
   tree**. The leaf is random-looking (salted); it reveals nothing about the person.
2. **Request.** The phone proves with one small circuit: "I know an opening of some leaf in the document tree with
   root R; it satisfies the query; here is my nullifier for this scope; and (if the chip supports Active
   Authentication) the chip signed a challenge derived from this request." The proof reveals R, not the leaf, so
   requests are unlinkable to each other and to the registration, except by timing (documented in the threat model).

The phone keeps the leaf opening encrypted with an Android Keystore key, only if the user opts in (R1): the salt and
the private nullifier for a document the user remembers, so that it is not registered again, and the data (DG1, DG15)
only if the user also lets that document answer without its chip. Without the opening, the phone registers again
before the next request. With the data, a request that does not set mask bit 8 can be answered without the chip: the
proof is the one without a signature check (`chip_auth` 2 or 0, section 4), which is why a requester that needs the
chip itself sets bit 8.

## 3. Identifiers

```
scope_id      = field31(sha256("ipp/v1/scope"   || lp(registry_canister_id) || lp(requester_principal) || lp(utf8(scope))))
query_hash    = sha256("ipp/v1/query" || u8(mask) || u8(min_age))
binding       = sha256("ipp/v1/binding" || lp(registry_canister_id) || u64be(request_id) || nonce[32]
                       || u256be(scope_id) || lp(requester_principal) || u64be(expires_at_ns) || query_hash)
binding_hi    = int(binding[0:16]),  binding_lo = int(binding[16:32])          (two public inputs, each < 2^128)
aa_challenge  = binding[0:8]                                                    (the 8-byte Active Authentication challenge)
nullifier     = Poseidon2(private_nullifier, scope_id)
```

- Principals and canister ids are their raw bytes (not text). `nonce` is 32 bytes from `raw_rand`, drawn by the
  registry at `create_request`. It is unpredictable, so a chip signature for it can't be collected in advance.
- A scope is namespaced by the requester principal, so a requester can't reuse another service's scope to link users.
- `private_nullifier` is derived inside the registration circuits from DG1, eContent and the SOD signature (as in
  ZKPassport's `calculate_private_nullifier`). It needs data only the chip holds. Anyone who has read the chip can
  compute a person's nullifiers. Without a server-side OPRF (R18 forbids one), that is the floor; the threat model
  states it.
- A request's `return_url` (the address the app may offer to open after an answer, section 8) is **not** in the
  binding, and no circuit sees it. The proof does not depend on it, so choosing one cannot change what a proof says;
  and nothing in a proof vouches for it either. It is the requester's claim, which the app shows with its host and
  opens only after the registry has verified the answer.

## 4. Query (v1)

`mask` bits: `1` disclose nationality (the 3-letter code from DG1), `2` age ≥ `min_age` on `current_date`,
`4` document not expired on `current_date`, `8` require `chip_auth = aa_fresh`. Uniqueness is always proven (the
nullifier). Age and expiry are **asserted** in the circuit, not disclosed: if they don't hold, there is no proof.

**Chip authentication** ([phase0/aa-ca.md](../phase0/aa-ca.md)): only Active Authentication gives a third party
evidence of the chip; Chip Authentication and PACE-CAM transcripts can be simulated by the phone, so they are never
reported. The request circuit outputs one of:

| `chip_auth` | Meaning | How the circuit decides |
|---|---|---|
| 1 `aa_fresh` | the chip signed `aa_challenge` for this request | DG15 is in the SOD; the AA signature verifies under the DG15 key |
| 2 `aa_skipped` | the document has AA but this proof doesn't use it | DG15 is in the SOD; no signature checked |
| 0 `none_unsupported` | the document has no AA | the SOD has no DG15 (proven from eContent at registration) |

So a copy-holder can never present an AA-capable document as `none_unsupported`. The registry stores the level with
each nullifier. A later `aa_fresh` proof with the same nullifier **takes over** an identifier first claimed at a lower
level, and the earlier result is marked superseded. The AA signature is a private input and never leaves the phone:
anyone with the same DG15 could recognise it.

## 5. Request circuit public inputs (in this order)

| # | Name | Set by | Registry checks |
|---|---|---|---|
| 0 | `tree_root` | prover | is one of the last 64 document tree roots |
| 1 | `scope_id` | prover | equals the request's `scope_id` |
| 2 | `binding_hi` | prover | equals the request's binding |
| 3 | `binding_lo` | prover | equals the request's binding |
| 4 | `current_date` (YYYYMMDD) | prover | equals the registry's UTC date (the previous date is accepted until 00:10 UTC, the next from 23:50) |
| 5 | `mask` | prover | equals the request's mask |
| 6 | `min_age` | prover | equals the request's min_age (0 if not asked) |
| 7 | `nullifier` | circuit | not yet used for this `scope_id` |
| 8 | `nationality` (3 ASCII bytes, big-endian; 0 if not asked) | circuit | reported in the result |
| 9 | `chip_auth` (0 `none_unsupported`, 1 `aa_fresh`, 2 `aa_skipped`) | circuit | must be 1 if mask bit 8 |

There is one request circuit per Active Authentication algorithm family, plus one without a signature check
(`chip_auth` 0 or 2). `request_aa_rsa` covers ISO/IEC 9796-2 with 1024/1536/2048-bit keys, e = 65537 or 3, and the
SHA-1 and SHA-256 trailers (BC, 33CC, 34CC). Other trailers or key sizes get a separate circuit later; until then such
documents can answer only `aa_skipped`. ECDSA AA gets one circuit per curve. Each has a `circuit_id`
(`request_aa_rsa`, `request_aa_ecdsa_p256`, `request_aa_ecdsa_brainpoolp256r1`, `request_noaa`); the registry stores one key per `circuit_id`.
The leaf therefore commits to whether the SOD contains DG15 and, if so, to the DG15 public key.

## 6. Registration circuit public inputs

| Circuit | Public inputs | Registry checks |
|---|---|---|
| CSCA→DSC (`reg_dsc_<alg>`) | `csca_root`, `comm_1` | `csca_root` is a current or recent (last 8) trust-anchor root |
| DSC→SOD (`reg_sod_<alg>`) | `comm_1`, `comm_2` | `comm_1` equals the previous proof's |
| SOD→DGs (`reg_dg_<hash>`, `reg_dg_<dg hash>_sa_<eContent hash>`) | `comm_2`, `leaf` | `comm_2` equals the previous proof's; `leaf` not already in the tree |

Each RSA CSCA circuit hard-codes its exponent, because the trust-anchor leaf does not commit to it: 65537, or 3 in the
`_e3` circuits. The registry and `tools/csca-update` refuse RSA CSCAs with any other exponent (review finding 1,
[reviews](../reviews/circuits-2026-11-29.md)). Using the other exponent's circuit for a CSCA would need an e-th root
modulo its modulus, the same as forging its signature; committing the exponent in the leaf (v2) would rule it out.
No circuit checks certificate validity dates or key usage, as in ZKPassport's.

The exact input lists are fixed in `circuits/PUBLIC_INPUTS.md`, generated
from the compiled circuits. That file and `ipp_crypto` are the source of truth for the registry. The encodings
(document leaf, trust-anchor leaf, trees, frontier bytes) are defined in [crypto-py/README.md](../../crypto-py/README.md):

- **Document leaf:** `Poseidon2(salt, pack_be_31(DG1)…, private_nullifier, dg15_hash)`. `dg15_hash` is 0 when the SOD
  lists no DG15. Registration therefore doesn't depend on the AA algorithm; each `request_aa_*` circuit parses its
  key type from DG15.
- **Trust-anchor leaf:** ZKPassport's leaf v1. The tree has depth 16 and holds at most 2^16 - 1 leaves; the document
  tree has depth 24. `country` is the MRZ issuing-state code, mapped from the certificate's `C` by
  `ipp_crypto.countries.issuing_state`. Germany is the one exception: its MRZs say `D<<`, the circuits convert that
  before comparing, and so its leaves say `DEU`.
- **Circuit ids:** `reg_dsc_<alg>_<hash>`, `reg_sod_<alg>_<hash>`, `reg_dg_<hash>`, `reg_dg_<dg hash>_sa_<eContent hash>`,
  `request_noaa`, `request_aa_rsa`, `request_aa_ecdsa_<curve>`. `reg_dg_<hash>` is for a SOD that hashes the data groups
  and, in its SignerInfo, the eContent with one hash. The other twelve pairs of SHA-1, SHA-256, SHA-384 and SHA-512 have
  `reg_dg_<dg hash>_sa_<eContent hash>` (`sa` for the signed attributes, which hold the eContent's digest). The registry
  tells them apart by the `reg_dg_` prefix alone, and holds one key per id.

## 7. Trust anchors (R16)

- The registry stores each CSCA certificate (DER), its leaf in the CSCA tree, and its provenance (source list, list
  hash, date). `csca_root` is computed by the registry from the stored leaves, never supplied.
- Verification keys live in the registry too, keyed by `circuit_id`, with a hash of each. Controllers store and
  remove them with `set_vk` and `remove_vk`; each change is a change-log entry (`set_vk`, `remove_vk`) with the
  circuit in the summary and the key's sha256 in `proposal_sha256`. Anyone can read a key back (`vk`, `vkeys`).
- Changes go through `propose_update(proposal) -> id` and `apply_update(id)`. Both are controller-only for now. The
  check is a single `is_authorised(caller, action)` function, so a governance canister can take it over later.
- Each applied change is appended to a change log: `{seq, at, by, kind, summary, proposal_sha256}`. It's queryable
  with `change_log(from, limit)`. The log is never rewritten.

## 8. Registry API (Candid sketch)

```
create_request : (RequestSpec { scope : text; mask : nat8; min_age : nat8; expires_at_ns : nat64; return_url : opt text }) -> (Result<nat64, text>)
request_info   : (nat64) -> (opt RequestInfo) query          // the app calls it as a replicated call (certified)
register_document : (nat64, vec Proof) -> (Result<LeafInfo { index : nat64; root : blob }, text>)   // (request id, proofs)
submit_proof   : (nat64, Proof) -> (Result<Verified, text>)
result         : (nat64) -> (opt RequestResult) query
document_tree  : () -> (TreeInfo { size : nat64; root : blob; recent_roots : vec blob }) query
leaves         : (nat64, nat32) -> (vec blob) query            // leaves[from .. from+limit], for the phone's own path
csca_root      : () -> (blob) query
csca_entries   : (nat64, nat32) -> (vec CscaEntry) query     // all trust-anchor leaves, so the phone builds its own path
change_log     : (nat64, nat32) -> (vec LogEntry) query
propose_update / apply_update                                   // controllers only
requesters     : () -> (vec principal) query                    // who may create requests
add_requester / remove_requester : (principal) -> (Result<LogEntry, text>)   // controllers only
upload_chunk   : (text, nat32, blob) -> (Result<FileStatus, text>)  // anyone: file id, chunk index, the chunk (files, below)
prune_chunks   : () -> (Result<LogEntry, text>)                  // controllers only: forget chunks the manifest no longer names
files          : () -> (vec FileStatus) query                    // which files the canister holds completely
http_request / http_request_streaming_callback                  // the HTTP gateway's reads of /files/<file id>
set_vk         : (text, blob, variant { zk; plain }) -> (Result<blob, text>)  // controllers only: circuit_id, key, flavour
remove_vk      : (text) -> (Result<null, text>)                 // controllers only
vkeys / vk     : () -> (vec VkInfo) query / (text) -> (opt blob) query
verify         : (text, blob, blob) -> (Result<null, text>)     // controllers only: one proof against a stored key
init argument  : record { test_mode : bool; requesters : vec principal }
Proof    = record { circuit_id : text; proof : blob; public_inputs : blob }   // public_inputs: 32-byte big-endian words
RequestInfo = record { requester : principal; scope : text; mask : nat8; min_age : nat8; expires_at_ns : nat64;
                       nonce : blob; scope_id : blob; binding : blob; aa_challenge : blob;
                       status : variant { Open; Verifying; Verified; Expired; Failed; Closed };
                       return_url : opt text }
CscaEntry = record { index : nat64; leaf : blob; country : text; not_after : nat64; fingerprint : blob; public_key : blob }
Result<T, E> = variant { Ok : T; Err : E }
Verified = record { request_id : nat64; nullifier : blob; nationality : opt text; age_over : opt nat8;
                    expiry_checked : bool; chip_auth : ChipAuth; verified_at_ns : nat64 }
```

- `create_request` rejects the anonymous principal and any principal that is not on the requester list (below).
  `submit_proof` and `register_document` accept anonymous callers: the app calls as anonymous (section 6 of the brief).
  What they need is a request (next points).
- `submit_proof` verifies the proof inside the call. The call is one message: it runs to its end before the next
  one starts, so of two racing submissions the second finds the request answered. A request is answered once; later
  submissions are rejected. `register_document` is one message too.
- The status `Verifying` is from the two-canister registry, where a request waited for the verifier canister's reply.
  It stays in the type so that clients written for that registry still decode a `RequestInfo`, but no request is
  ever in it now, and a client need not handle it. For the same reason `status().verifier` stays: it is the
  registry's own id.
- If a verification traps, the IC undoes the whole call: the caller gets a reject, and nothing is counted. So a proof
  that made the verifier trap would not use up one of the request's attempts (docs/THREAT_MODEL.md, T8).
- `expiry_checked` is true when the request asked for "not expired" (mask bit 4) and the proof showed it. It is never
  false because the document has expired: an expired document gives no proof at all.
- A nullifier already used in the scope is rejected, except by a proof with a higher `chip_auth` rank
  (`aa_fresh` > `none_unsupported` = `aa_skipped`), which takes the nullifier over (section 4).
- There is deliberately no "path for leaf i" call: asking for one would tell the node answering it which leaf the
  phone is about to use. The phone downloads the leaves (32 bytes each, cached incrementally) and computes its own
  path. That is fine to about 10^5 documents (3 MB); beyond that, v2 needs a better scheme.

### The return link

`create_request` takes an optional `return_url`, and `request_info` returns it: where the app offers to send the user
after they have answered (so that a user who scanned a QR code on a desktop screen, or opened the link in a mobile
browser, lands back on the service). Both fields are `opt text`, so a client written before the field existed neither
sends nor needs it, and a request made without one reads as `null`.

- **Not bound.** It is not in the `binding`, so it is not a public input and no circuit knows it (section 3). The app
  uses it only after the registry's answer to the proof is `Verified` (never when the request is scanned, and never
  before the user has consented), shows it as a button that says its host, and opens it on the user's tap. Because
  nothing vouches for it, the host is what the user is shown, not a label the requester chose.
- **What the registry accepts**, refusing anything else with a reason: `https://` in lower case; at most 512 bytes;
  printable ASCII only (no spaces, no control characters, a host written in another script as punycode, `xn--...`, so
  a look-alike letter cannot pass for another one); a host of DNS labels, with an optional port, and not an IP address
  (a host whose last label is a number is one to a browser: `https://2130706433/` and `https://1.1/` are 127.0.0.1
  and 1.0.0.1); no user name or
  password (a name before the `@` is what makes `https://bank.example@evil.example/` look like the bank); no
  backslash (some readers take it for a slash, and read another host); no fragment (`#...`), which never reaches a
  server and so cannot say where the service wants the user. The fragment rule is the one choice that could go
  either way: it can be relaxed later without breaking anyone, whereas a rule that was loose could not be tightened.
- The check runs in `create_request`, before the request is counted against the requester's rate, so a link that is
  refused costs the requester nothing. The door (`inspect_message`) does not run it: only listed requesters get that
  far, and a refusal costs the registry about 7M cycles.

### Circuit files and the SRS

The app needs 48 compiled circuits (109 MiB) and the 2^20 SRS (64 MiB). The SRS is in its APK. The circuits are not:
the registry holds and serves them, and the app downloads the ones a document needs, with others so that the download
says less about the document. The files are not part of the protocol's security: the app checks the sha256 of every
chunk and of every file it downloads against the pins it was built with, so this canister is a place to download from,
not a source of trust. The app asks with a query to `http_request` through the API, as the HTTP gateway would, and not
through the gateway's own address of the canister, which would show the canister id to every network on the way. The
design, the limits and the costs are in [canisters/README.md](../../canisters/README.md), "Files"; what the app does is
in [app/README.md](../../app/README.md), "Circuit files"; the interface is `upload_chunk`, `files` and the `http_request`
pair in registry.did.

### Who may ask, and what a registration needs

The operator pays for every verification, and the registry is public, so it answers only the services the operator
lists. Without this anyone could make requests and registrations until the cycles ran out.

- **Requester list.** `create_request` succeeds only for a principal on the list. The installer gives the first list
  (`requesters` in the init argument); an empty list is a closed registry, which is the safe default for a fresh
  install. Controllers change it with `add_requester` and `remove_requester` (the same `is_authorised` as the trust
  anchors, so a governance canister can take it over). Each change is a change-log entry (`requester_add`,
  `requester_remove`, the principal in the summary), and so is each principal of the init list. `requesters()` is
  public, so a holder can see who may ask. A change that changes nothing is refused and not logged.
- **A registration belongs to a request.** `register_document(request_id, proofs)` runs only if the request exists, is
  `Open` (not expired, answered or failed) and its requester is still on the list. The phone knows the request id
  (it came in the link) and registers while answering it, so honest use is unchanged.
- **The bound: 3 registrations per request**, counted when the registry decides to verify, whether the registration
  then succeeds or not. One document needs one. The others cover a retry: if the reply is lost, an app that keeps no
  opening makes a new leaf and registers again. Three
  registrations are at most about 2.3B cycles, next to the 5 verifications (about 1.2B) a request already allows
  (`max_attempts`). A refusal that costs no verification (wrong number of proofs, a leaf already in the tree) does not
  count. The global token bucket of failed registrations stays as the second limit.
- **A removed requester.** Open requests of a requester that is removed stay stored and `request_info` still answers,
  but `register_document` and `submit_proof` refuse them: removing a requester must stop the spending at once, and a
  request could otherwise run for up to 24 hours. The answered requests and their results are untouched, and the
  requester still reads them. Adding the principal again makes its open requests work again. (The alternative, ending
  those requests, would need an index of requests by requester that the registry does not keep.)
- **`inspect_message`.** The IC charges a canister for every ingress message it accepts, by the byte, whatever the
  method then answers. So an ingress call is let in only if its method would act on it: a controllers' method only
  from a controller; `create_request` only from a listed requester; `submit_proof` and `register_document` only if
  they pass every check of sections 5 and 6 that needs no verification, and are no larger than the largest proofs;
  `upload_chunk` only for a chunk the files manifest names, of its length and sha256, that is not stored yet; a
  query sent as a replicated call (the phone reads `request_info` that way) with at most 1 KiB of arguments, except
  the three that read files (`http_request`, its streaming callback and `files`), which are not let in as replicated calls; no other method name. A call that is turned away costs no cycles, and the caller gets the reason as a reject instead of an
  `Err`: a client must treat both as a refusal. It is only an optimisation: the IC does not run it for calls from
  other canisters, and the methods check the same rules.

## 9. Request delivery to the phone

A QR code or link carries `ipp://request?c=<registry canister id>&r=<request id>`. The phone's own camera app
scans it and our app opens it as a deep link, or our app scans the QR code itself (R7 allows the camera for the MRZ
and request QR codes). A pasted or typed code works too.

The link names a registry, and a link can come from anyone, so a build answers only the registries it was built for:
the canister ids are a committed list in the app's source (`KnownRegistries.kt`: the mainnet registry), and a request for any other canister is refused before the app asks anything. A debug build pointed at a local replica
accepts the link's registry instead (app/README.md). This is the phone's side of "who may ask"; the registry's list
is the other.
