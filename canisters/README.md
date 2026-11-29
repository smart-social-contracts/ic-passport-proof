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

**Requests** (requester = any non-anonymous principal; the app calls as anonymous)

- `create_request({scope, mask, min_age, expires_at_ns}) -> Result<nat64>`: the caller becomes the requester. The
  registry draws a 32-byte nonce from `raw_rand`, computes `scope_id`, `query_hash`, `binding` and `aa_challenge`
  (protocol section 3) and returns a random 63-bit request id. `mask` bits: 1 nationality, 2 age ≥ `min_age`
  (then `min_age` is 1–150, otherwise 0), 4 not expired, 8 require `aa_fresh`. The expiry is at most 24 hours ahead.
  At most 120 requests per requester per minute.
- `request_info(id) -> opt RequestInfo` (query; also works as a replicated call, for a certified answer): what the
  phone needs to prove: requester, scope, mask, min_age, expiry, nonce, scope_id, binding, aa_challenge, status,
  attempts.
- `submit_proof(id, Proof) -> Result<Verified>`: anyone. Runs every check of protocol section 5 that needs no
  verifier (request open and unexpired; tree root among the last 64; scope_id, binding, mask and min_age equal the
  request's; current_date within a day of the registry's UTC date; chip_auth valid and `aa_fresh` if required;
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

- `register_document(vec Proof) -> Result<{index, root}>`: anyone. The `reg_dsc_*`, `reg_sod_*`, `reg_dg_*` proofs in
  this order. Checks first, without the verifier: `csca_root` is current or recent, `comm_1` and `comm_2` chain, the
  leaf is not zero, not in the tree and not being registered, the tree is not full. Then it verifies the proofs one at
  a time, stopping at the first failure, and appends the leaf to the depth-24 tree (the last 64 roots are kept).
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
  `propose`, `csca_update`.

**Operations**: `status()` (version, environment, verifier, crypto implementation, counts), `metrics()` (instructions of
the registry's own part of each update method, from performance counter 1).

Install argument: `record { verifier : principal; test_mode : bool }`. All state is in stable structures, so upgrades
keep it (tested). The verifier principal and test mode are fixed at install.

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
canisters/sandbox.sh bash scripts/fetch-tools.sh   # PocketIC 16.1.0, Basilisk 0.17.0 + template, Hypothesis (sha256)
canisters/sandbox.sh bash scripts/build.sh         # wasm files into $IPP_BUILD; fails if a .did file is stale
canisters/sandbox.sh bash scripts/test.sh          # host unit + property tests, then PocketIC tests
```

`sandbox.sh` runs third-party code (cargo, pip, the build, the tests) under `bwrap` with the home directory hidden; in
CI ([.github/workflows/canisters.yml](../.github/workflows/canisters.yml)) it runs the command directly. Set
`IPP_MEASUREMENTS=file.jsonl` to collect the measured instructions and cycles.

A local deployment is what the PocketIC tests do: install the verifier, install the registry with
`(record { verifier = <verifier id>; test_mode = true })`, call `verifier.set_clients(vec { <registry id> })` and
`verifier.set_vk(...)` for each circuit, then `propose_update`/`apply_update` the trust anchors. Do not install with
`test_mode = false` anywhere but a reviewed production deployment, which the maintainer decides on.

## Cost

PocketIC 16.1.0, 13-node application subnet, 29 Nov 2026. Instructions are the registry's own part (performance
counter 1, all callbacks of the call) or, for the verifier, counted from method entry. Cycles are the drop in the
canister's balance, including the 5M update fee and ingress fees. 1T cycles ≈ $1.37.

| Call | Instructions | Cycles | ≈ USD |
|---|---:|---:|---:|
| `create_request` (incl. `raw_rand`) | 36M | 49M | $0.00007 |
| `request_info` as a replicated call | – | 17M | $0.00002 |
| `submit_proof`, registry part | 31M | 46M | $0.00006 |
| `verify`, one request proof (log n 12–20) | 175–225M | 195–253M | $0.0003 |
| **`submit_proof` in total** | | **≈ 0.25–0.3B** | **≈ $0.0004** |
| `register_document`, registry part (24 Poseidon2 hashes) | 0.21B (0.69B for the first, once) | 0.24B | $0.0003 |
| `verify`, three registration proofs | ≈ 0.6–0.7B | ≈ 0.7B | $0.001 |
| **`register_document` in total** | | **≈ 0.95B** | **≈ $0.0013** |
| `propose_update`, 150 real CSCA certificates (326 KB) | 12.0B | 12.7B | $0.017 |
| `apply_update` of those, tree of 150 leaves | 1.5B | 1.5B | $0.002 |
| `apply_update` with 706 leaves (model: 11M per leaf) | ≈ 7.9B | | ≈ $0.011 |

- One Poseidon2 permutation costs about **8M instructions** in CPython on Wasm (ipp_crypto, pure Python). It is most
  of every registry cost: a registration appends a leaf and recomputes the root (≈ 26 hashes), a CSCA leaf of an
  RSA-4096 key is 8 permutations, a tree rebuild about one per leaf.
- The full bootstrap (706 certificates, 1.52 MB) is refused as one proposal (it would exceed the budget) and goes in
  5 parts of at most 150: about 5 × 12B to propose and 5–8B per apply, ≈ $0.12 once.
- The verifier figures are zkVerify's bb v5 fixtures (verifier tests); `tests/e2e.rs` measures our own circuits once
  `circuits/fixtures` exists.
- Raw numbers: `IPP_MEASUREMENTS`, and the `canister-measurements` artifact of each CI run.

## Limits and their residual risks

- **Garbage proofs against a request.** All cheap checks run before the verifier, so garbage costs a verification
  only if it carries the request's exact public inputs. Then at most 5 verifications (≈ 1.3B cycles) per request, after
  which the request is `Failed`. Anyone who sees a request's id (it is in the QR code) can fail it this way; ids are
  random, so requests cannot be enumerated, but a requester facing this has to create a new request.
- **Garbage registrations.** The caller is anonymous, so the limit is global: a token bucket of 30 failed
  verifications, refilled at 5 per minute; a registration reserves a token while it is verified, a success returns it,
  a failure keeps one token per proof verified. At most 5 garbage verifications a minute get through: ≈ 7,200 a day, ≈ 1.8T cycles
  (≈ $2.5) a day with the registry's part. An attacker who keeps the bucket empty blocks registrations, but has to keep sending, and
  requests (which need no registration) are unaffected. A proof-of-work stamp would raise the attacker's cost; not done.
- **Valid registrations are not limited.** One passport can register many leaves (each salted, so they look
  unrelated). Each costs a registration (≈ 3 verifications) and 32 bytes of tree.
- **Request creation** costs the registry ≈ 49M cycles and is limited per requester (120 a minute); many
  principals can still spend cycles.
- **Results** stay readable for 30 days after a request expires; then the request and its result are deleted (a few
  per `create_request`). Nullifiers are kept for ever.
- **A failure after the verifier answered** (an exception in the registry) reopens the request; a trap would leave it
  `Verifying` until it expires.
