# Canisters

Two canisters, tested on a local PocketIC. Nothing here deploys to the IC mainnet.

| Canister | Language | Job |
|---|---|---|
| `registry/` | Basilisk 0.17.0 (Python) | Public API: requests, the document tree, nullifiers, trust anchors, change log |
| `verifier/` | Rust | Verifies UltraHonk proofs against the keys it stores by `circuit_id` |

`registry/src/ipp_crypto` is `crypto-py/ipp_crypto`, copied unchanged (a test fails if it differs).
`mock_verifier/` is a test double with the verifier's `verify` interface: it checks no proof and is never deployed.
`pocketic_tests/` holds the PocketIC tests, `registry/tests/` the host unit and property tests.

## Registry API ([registry/registry.did](registry/registry.did), protocol section 8)

Results are `variant { Ok : T; Err : text }`. A refused call returns `Err` with a reason and changes nothing.

**Who may ask.** Only principals on the registry's requester list can create requests, and the list starts as the
installer made it: **a registry installed with an empty list takes no request from anyone** (the installer says so by
writing `requesters = vec {}`). Controllers change the list; every change is an entry of `change_log`.

- `requesters() -> vec principal` (query): who may create requests. Anyone can read it.
- `add_requester(principal) -> Result<LogEntry>` and `remove_requester(principal) -> Result<LogEntry>`: controllers
  only, through the same `is_authorised` as the trust anchors; kinds `requester_add` and `requester_remove`, the
  principal in the summary. Adding a requester that is listed, removing one that is not, and adding the anonymous
  principal are refused and not logged. At most 1,000 requesters.
- A removed requester's open requests stay stored and readable, but nothing that spends cycles goes through for them
  any more: `register_document` and `submit_proof` refuse them. What was answered stays readable to its requester.
  Adding the principal again revives them.
- `inspect_message` drops an ingress call to `create_request` from a principal that is not listed, and one to
  `register_document` for a request that would refuse it (unknown, not open, requester no longer listed, or its three
  registrations used), before the call runs: it costs the registry no cycles and the caller sees the reason. This is an
  optimisation, not the check: the IC does not run it for calls from other canisters, and the methods check everything
  again. It only drops a call it understood, so a call it cannot read goes on to the method.

**Requests** (the app calls as anonymous)

- `create_request({scope, mask, min_age, expires_at_ns}) -> Result<nat64>`: the caller, which must be a listed
  requester, becomes the requester. The registry draws a 32-byte nonce from `raw_rand`, computes `scope_id`,
  `query_hash`, `binding` and `aa_challenge` (protocol section 3) and returns a random 63-bit request id. `mask` bits:
  1 nationality, 2 age ≥ `min_age`
  (then `min_age` is 1–150, otherwise 0), 4 not expired, 8 require `aa_fresh`. The expiry is at most 24 hours ahead.
  At most 120 requests per requester per minute.
- `request_info(id) -> opt RequestInfo` (query; also works as a replicated call, for a certified answer): what the
  phone needs to prove: requester, scope, mask, min_age, expiry, nonce, scope_id, binding, aa_challenge, status,
  attempts.
- `submit_proof(id, Proof) -> Result<Verified>`: anyone. Runs every check of protocol section 5 that needs no
  verifier (request open and unexpired, its requester still listed; tree root among the last 64; scope_id, binding, mask and min_age equal the
  request's; current_date is the registry's UTC date (yesterday's until 00:10, tomorrow's from 23:50: age and expiry are
  judged on that date); chip_auth valid and `aa_fresh` if required;
  nationality a 3-letter code when asked, else 0; nullifier unused in the scope, or a takeover). Only then it marks the
  request `Verifying`, counts the attempt, locks the nullifier and calls the verifier. If the call fails or the proof
  is rejected, the request reopens; after 5 rejected proofs it is `Failed`. A request is answered once.
- `result(id) -> opt RequestResult` (query, **requester only**: it holds the disclosed facts): status, the
  `Verified` record, `superseded_by`, `environment`.
- Statuses: `Open`, `Verifying`, `Verified`, `Superseded` (a later `aa_fresh` proof took the nullifier over, protocol
  section 4), `Expired`, `Failed`.
- `Verified = {request_id, nullifier, nationality, age_over, expiry_checked, chip_auth, verified_at_ns, environment}`.
  `environment` is `"test"` on a registry installed in test mode: such a result is never a real verification.

**Documents**

- `register_document(request_id, vec Proof) -> Result<{index, root}>`: anyone, **for an open request of a listed
  requester**. The `reg_dsc_*`, `reg_sod_*`, `reg_dg_*` proofs in this order. A request allows **3 registrations**,
  successful or not (an attempt that reaches the verifier counts; a refusal before it does not). One document needs
  one; the other two cover a retry after a lost reply (the phone then makes a new leaf) or a trust-anchor change while
  the proofs were verified. A registration costs about 1B cycles, so a request costs the operator at most about 3.5B
  for registrations and 1.4B for proofs. Checks first, without the verifier: the request, `csca_root` is current or
  recent, `comm_1` and `comm_2` chain, the leaf is not zero, not in the tree and not being registered, the tree is not
  full. Then it verifies the proofs one at a time, stopping at the first failure, and appends the leaf to the depth-24
  tree (the last 64 roots are kept).
- `document_tree() -> {size, root, recent_roots}`, `leaves(from, limit)` (at most 8,192): the phone downloads the
  leaves and computes its own path, so the registry never learns which leaf it uses.

**Trust anchors** ([registry/PROPOSALS.md](registry/PROPOSALS.md))

- `propose_update(text) -> Result<nat64>` and `apply_update(id) -> Result<LogEntry>`: controllers only, through one
  `is_authorised(caller, action)` so a governance canister can take over later. Each proposal part (at most 150
  certificates) is its own logged change.
- `csca_root()`, `csca_entries(from, limit)` (index, leaf, country code, not_after, fingerprint, public key: the
  phone downloads them all to build its own path), `csca_leaves()`, `trust_anchors(from, limit)` (DER and provenance),
  `proposal(id)`.
- `change_log(from, limit)`: append-only `{seq, at, by, kind, summary, proposal_sha256}`; kinds `init`, `upgrade`,
  `propose`, `csca_update`, `requester_add`, `requester_remove`.

**Operations**: `status()` (version, environment, verifier, crypto implementation, counts), `metrics()` (instructions of
the registry's own part of each update method, from performance counter 1).

Install argument: `record { verifier : principal; test_mode : bool; requesters : vec principal }`. All state is in
stable structures, so upgrades keep it (tested). The verifier principal and test mode are fixed at install; the
installer's requesters are logged one by one like later additions. A registry upgraded from a version without the list
has none until a controller adds them.

## Verifier API ([verifier/verifier.did](verifier/verifier.did))

- `verify(circuit_id, proof, public_inputs) -> Result<(), text>`: UltraHonk, Barretenberg v5 format (bb 5.2.1,
  `circuits/TOOLCHAIN`), Keccak transcript, zkVerify's `ultrahonk-no-std` at `689f627`. Only the client canisters the
  controllers listed (the registry) and the controllers may call it, so nobody else can make it burn cycles.
- `set_vk(circuit_id, vk, flavour)`, `remove_vk(circuit_id)`, `set_clients(principals)`: controllers only, through one
  `is_authorised(caller, action)`, each appended to `change_log(from, limit)`.
- A key is registered for one flavour, `zk` or `plain`. The same key would verify both, but only ZK proofs hide the
  witness, so a phone that sent plain proofs by mistake is refused rather than publishing passport data in a proof.
- Queries: `vkeys()`, `vk(circuit_id)` (to compare with a key built from the published circuits), `clients()`,
  `change_log(from, limit)`, `metrics()`. Keys, clients and the log are in stable memory.

## Build, test and deploy locally

```
export IPP_BUILD=$HOME/dev/ic-passport-proof-build/canister   # build folder: cargo home, target, pinned tools
canisters/sandbox.sh bash scripts/fetch-tools.sh   # PocketIC 16.1.0, Basilisk 0.17.0 + template, Hypothesis,
                                                   # nargo + bb (circuits/TOOLCHAIN), Noir deps; all checksummed
canisters/sandbox.sh bash scripts/build.sh         # wasm files into $IPP_BUILD; fails if a .did file is stale
canisters/sandbox.sh bash scripts/test.sh          # host unit + property tests, then PocketIC tests incl. end-to-end
canisters/sandbox.sh bash scripts/deploy-local.sh  # a local IC with both canisters, for the app (below)
```

`sandbox.sh` runs third-party code (cargo, pip, the build, the tests, the prover) under `bwrap` with the home directory
hidden; in CI ([.github/workflows/canisters.yml](../.github/workflows/canisters.yml)) it runs the command directly. Set
`IPP_MEASUREMENTS=file.jsonl` to collect the measured instructions and cycles, `IPP_NO_PROVER=1` to skip the proving
toolchain (the end-to-end test then skips its request half).

**End to end** (`pocketic_tests/tests/e2e.rs`): the real verifier with the circuits' keys, the synthetic passports of
`circuits/fixtures` (profiles `rsa_aa` and `ecdsa_noaa`), a test-mode registry. It applies the shared CSCA proposal
and checks the root, registers both documents, each for a request of the listed requester (a tampered proof and a
second registration are refused), then
answers fresh requests with proofs made during the test by `circuits/scripts/prove-request` (nationality and age 18;
the same proof replayed and rebound to another request are refused; `rsa_aa` answers first without Active
Authentication, `aa_skipped`, then with it, `aa_fresh`, which takes the identifier over).

### A local IC for the app: `scripts/deploy-local.sh`

Starts PocketIC 16.1.0 in live mode (it follows the real clock and has an HTTP gateway), installs the verifier and a
**test-mode** registry, calls `set_clients`, loads every key of `circuits/fixtures/vk` (`IPP_VK_DIR` to change)
and applies `circuits/fixtures/csca_proposal.json` (`IPP_CSCA_PROPOSAL`). It prints, and writes to
`$IPP_BUILD/deploy-local/canisters.json`:

```
{ "gateway": "http://127.0.0.1:<port>/", "registry": "<id>", "verifier": "<id>", "controller": "<principal>",
  "root_key": "<hex: the instance's root key, for certified calls>", "csca_root": "<hex>", ... }
```

The app talks to the `gateway` URL (an Android emulator reaches it as `10.0.2.2:<port>`) and must use that
`root_key` instead of the mainnet one. `IPP_LOCAL_PORT` fixes the port, `IPP_LOCAL_BIND=0.0.0.0` lets a phone on the
LAN in. The controller is a throwaway Ed25519 key made in `$IPP_BUILD/deploy-local/identity.pem`; no user identity
is used. The local IC lives as long as the script (Ctrl-C ends it; `IPP_LOCAL_FOREVER=1` keeps it running without a
terminal). Everything on it is test data: results say `environment = "test"`.

**With a real passport**, the local registry needs the real CSCAs. Make a proposal with `tools/csca-update propose
--out-dir <dir>`, place the directory under `$IPP_BUILD` so the sandbox can see it, and set `IPP_CSCA_PROPOSAL=<dir>`:
a directory applies every part (`proposal-*.json`) in name order. The registry checks each certificate's expiry
against today, and wants the official `http(s)` source URLs of `sources.json`. A phone on USB reaches the gateway with
`adb reverse tcp:<port> tcp:<port>`, then a debug build of the app opens the request with the `ic_host` and
`ic_root_key` extras ([app/README.md](../app/README.md)).

`IPP_REQUESTERS` lists the principals (comma or space separated) that may create requests, installed as the registry's
`requesters`. With none set nobody can: call `add_requester` as the controller (the identity is in `deploy-local/`)
or restart with the variable. The requester principals go in `canisters.json` too.

A real deployment does the same steps with `test_mode = false` and real trust anchors; only the maintainer decides
on one.

### What a deployer needs, in order

Nothing in the canisters names a principal or canister id of this project: the installer chooses every one. The
reference for the calls is `pocketic_tests/src/bin/deploy_local.rs`; there is no script for a network yet.

1. **Install the verifier** (no argument), then **the registry** with
   `record { verifier = principal "<verifier id>"; test_mode = false; requesters = vec { principal "<requester>"; ... } }`.
   `test_mode = false` refuses synthetic trust anchors and marks results `production`. An empty `requesters` makes a
   closed registry (the step 5 list can come later). The canisters' controllers are whoever created them; they are
   the only principals that can make the calls below.
2. **`set_clients(vec { <registry id> })`** on the verifier, so only the registry can make it verify.
3. **`set_vk(circuit_id, vk, variant { zk })`** on the verifier for every key in `circuits/fixtures/vk/` (the file
   name without `.vk` is the `circuit_id`). The verifier must hold all of them, also those of circuits no one uses
   yet. Compare with `vk(circuit_id)`, or rebuild the keys from `circuits/` (`circuits/README.md`).
4. **The trust anchors**: run `tools/csca-update propose --out-dir <dir>` and, for each `proposal-*.json` in name
   order, `propose_update(text)` and then `apply_update(id)` on the registry. Each part is a logged change.
5. **The requester allowlist**: `add_requester(principal)` for each service that may ask (and `remove_requester`
   to stop one). Check `requesters()` and the `requester_*` entries of `change_log`.
6. Then give the registry canister id to the app build (`app/core/.../KnownRegistries.kt`, [app/README.md](../app/README.md))
   and to the requesters.

Cycles: the operator pays for everything a requester's requests cause, bounded as in "Limits" below. The registry
and the verifier each need cycles; `status()` and `metrics()` show use.

## Cost

PocketIC 16.1.0, 13-node application subnet, 29 Nov 2026. Instructions are the registry's own part (performance
counter 1, all callbacks of the call) or, for the verifier, counted from method entry. Cycles are the drop in the
canister's balance, including the 5M update fee and ingress fees. 1T cycles ≈ $1.37.

**Our circuits** (`circuits/fixtures`, bb 5.2.1, ZK flavour), one `verify` each:

| Circuit | Proof | Instructions | Cycles |
|---|---:|---:|---:|
| `reg_dsc_rsa4096_sha256` | 9,536 B | 216M | 243M |
| `reg_dsc_p384_sha384` | 9,920 B | 211M | 239M |
| `reg_sod_rsa2048_sha256` | 9,152 B | 215M | 241M |
| `reg_sod_p256_sha256` | 9,536 B | 216M | 243M |
| `reg_dg_sha256` | 9,536 B | 216M | 243M |
| `request_aa_rsa` | 9,152 B | 214M | 241M |
| `request_noaa` | 7,616 B | 206M | 229M |

**Whole calls**, end to end with real proofs (`tests/e2e.rs`) and, for the instructions, the registry's own part:

| Call | Registry instructions | Cycles: registry + verifier | ≈ USD |
|---|---:|---:|---:|
| `register_document` (3 proofs) | 0.21B (0.70B the first time, once) | 0.33–0.48B + 0.66B ≈ **1.0–1.15B** | $0.0015 |
| `submit_proof`, `request_noaa` | 31M | 70M + 212M ≈ **0.28B** | $0.0004 |
| `submit_proof`, `request_aa_rsa` | 31M | 75M + 221M ≈ **0.30B** | $0.0004 |
| `create_request` (incl. `raw_rand`) | 35M | 48M | $0.00007 |
| `request_info` as a replicated call | – | 16M | $0.00002 |
| `propose_update`, 150 real CSCA certificates (326 KB) | 12.0B | 12.7B | $0.017 |
| `apply_update` of those, tree of 150 leaves | 1.5B | 1.5B | $0.002 |
| `apply_update` with 706 leaves (model: 11M per leaf) | ≈ 7.9B | | ≈ $0.011 |

The registry's cycles include the ingress bytes of the proofs and its inter-canister calls; the first registration
of a fresh registry also builds the empty tree.

- One Poseidon2 permutation costs about **8M instructions** in CPython on Wasm (ipp_crypto, pure Python). It is most
  of every registry cost: a registration appends a leaf and recomputes the root (≈ 26 hashes), a CSCA leaf of an
  RSA-4096 key is 8 permutations, a tree rebuild about one per leaf.
- The full bootstrap (706 certificates, 1.52 MB) is refused as one proposal (it would exceed the budget) and goes in
  5 parts of at most 150: about 5 × 12B to propose and 5–8B per apply, ≈ $0.12 once.
- Raw numbers: `IPP_MEASUREMENTS`, and the `canister-measurements` artifact of each CI run.

## Limits and their residual risks

- **Garbage proofs against a request.** All cheap checks run before the verifier, so garbage costs a verification
  only if it carries the request's exact public inputs. Then at most 5 verifications (≈ 1.3B cycles) per request, after
  which the request is `Failed`. Anyone who sees a request's id (it is in the QR code) can fail it this way; ids are
  random, so requests cannot be enumerated, but a requester facing this has to create a new request.
- **Who spends the operator's cycles.** Creating requests, and so everything on a request, needs a listed requester
  (120 requests a minute each). A registration needs an open request of a listed requester, and each request allows
  3 of them (≈ 3.5B cycles) and 5 proofs (≈ 1.4B): at the rate limit one requester can cause at most about 0.6T cycles a
  minute, so list only services you trust. The anonymous callers of `register_document` and `submit_proof` can use
  only the requests whose ids they know. Removing a requester stops that spending at once.
- **Garbage registrations.** The caller is anonymous, so the limit is global: a token bucket of 30 failed
  verifications, refilled at 5 per minute; a registration reserves a token while it is verified, a success returns it,
  a failure keeps one token per proof verified. At most 5 garbage verifications a minute get through: ≈ 7,200 a day, ≈ 1.8T cycles
  (≈ $2.5) a day with the registry's part. An attacker who keeps the bucket empty blocks registrations, but has to keep sending, and
  requests (which need no registration) are unaffected. A proof-of-work stamp would raise the attacker's cost; not done.
- **Valid registrations** are limited by the requests, not by passports: one passport can register many leaves (each
  salted, so they look unrelated), each ≈ 3 verifications and 32 bytes of tree, but only 3 per request. Anyone who
  sees a request's id can use up its registrations with garbage, as with its 5 proofs; the requester then creates a
  new request.
- **Request creation** costs the registry ≈ 49M cycles and is limited per requester (120 a minute).
- **Results** stay readable for 30 days after a request expires; then the request and its result are deleted (a few
  per `create_request`). Nullifiers are kept for ever.
- **A failure after the verifier answered**: an exception reopens the request at once. A trap would leave it
  `Verifying`; after 5 minutes the next submission takes the request over (the stuck attempt stays counted, and its
  late answer, if any, is refused). Nullifier and leaf locks older than 5 minutes are ignored the same way.
