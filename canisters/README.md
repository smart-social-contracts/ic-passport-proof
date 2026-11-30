# The canister

One canister, written in Rust, tested on a local PocketIC. Nothing here deploys to the IC mainnet by itself.

`registry/` is the registry: the public API for requests, the document tree, nullifiers, trust anchors and the change
log, and the verifier of the UltraHonk proofs against the keys it stores by `circuit_id`. Until 29 Nov 2026 these were
two canisters, a registry in Basilisk (Python) and a verifier in Rust;
[decision 0002](../docs/decisions/0002-one-rust-canister.md) says why they are one now.

| In `registry/src` | What |
|---|---|
| `lib.rs` | the Candid interface and the glue to the IC |
| `rules.rs`, `anchors.rs` | the rules: requests, proofs, registrations, who may ask; trust anchors |
| `door.rs` | which ingress calls are let in at all (`inspect_message`) |
| `files.rs`, `files.manifest.json` | the files the canister holds and serves to the app: the manifest compiled into the wasm, uploads, `http_request` |
| `return_url.rs` | the rules for a request's return link |
| `state.rs` | all state, in stable memory, with the memory layout |
| `verifier.rs` | verification keys and proof verification (zkVerify's `ultrahonk-no-std`) |
| `crypto/` | the encodings shared with the circuits: Poseidon2, the trees, the CSCA leaf, the request identifiers |
| `proposals.rs`, `der.rs`, `dates.rs` | reading a trust-anchor proposal and its certificates |

**crypto-py stays the reference implementation.** The Rust code is tested against values that crypto-py and the
circuits computed, never against its own: `registry/tests/vectors/crypto-py.json` (written by `generate.py` there; the
tests fail if it is out of date), `crypto-py/tests/vectors/noir.json` (the Noir functions, by `nargo execute`), and
`registry/tests/vectors/registry-python.json` (what the Python registry read from 163 certificates, 4,383 damaged
ones and 68 proposals, recorded before it was removed). The Poseidon2 permutation is Noir's own code, copied
(`crypto/noir_poseidon2`) because Noir's crate cannot be linked into a canister; a test holds the copy to the crate.

`pocketic_tests/` holds the PocketIC tests. The tests of the rules need proofs for any public inputs, so they run
against a second build of the same code, `ipp_registry_mock_verifier.wasm` (cargo feature `mock-verifier`): a test
double that accepts a sha256 commitment instead of a proof. It is never deployed, and it cannot run as a production
registry: outside test mode it traps at install and at upgrade. Its `status` says what it is, and
`scripts/deploy.sh` refuses it.

## API ([registry/registry.did](registry/registry.did), protocol section 8)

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
- **The door** (`inspect_message`, [registry/src/door.rs](registry/src/door.rs)). The IC charges a canister for
  every ingress message it accepts, by the byte, whatever the method then answers. So an ingress call is let in only
  if its method would act on it:
  - the controllers' methods (`propose_update`, `apply_update`, `add_requester`, `remove_requester`, `set_vk`,
    `remove_vk`, `verify`, `prune_chunks`) only from a controller;
  - `create_request` only from a listed requester;
  - `submit_proof` and `register_document` only if they pass every check that needs no verification, and are no
    larger than the largest proofs. A proof for an unknown, answered, failed or expired request, with other values
    than the request's, or a registration for a request whose three are used, does not get in;
  - `upload_chunk` only for a chunk that the manifest names, of the right length and sha256, and that is not stored
    yet (see "Files");
  - not `http_request`, its streaming callback and `files`, which read the files (up to 1 MiB, or the listing) and are
    read as queries, by the HTTP gateway and by `deploy.sh`: sent as replicated calls they would only cost the canister
    cycles;
  - a query sent as a replicated call, for a certified answer (the app reads `request_info` that way), with at most
    1 KiB of arguments;
  - no other method name.

  A call that is turned away costs the registry no cycles, and the caller gets the reason as a reject of the call
  instead of an `Err`. This is an optimisation, not the check: the IC does not run it for calls from other canisters,
  and the methods check everything again.

**Requests** (the app calls as anonymous)

- `create_request({scope, mask, min_age, expires_at_ns, return_url}) -> Result<nat64>`: the caller, which must be a listed
  requester, becomes the requester. The registry draws a 32-byte nonce from `raw_rand`, computes `scope_id`,
  `query_hash`, `binding` and `aa_challenge` (protocol section 3) and returns a random 63-bit request id. `mask` bits:
  1 nationality, 2 age ≥ `min_age`
  (then `min_age` is 1–150, otherwise 0), 4 not expired, 8 require `aa_fresh`. The expiry is at most 24 hours ahead.
  At most 120 requests per requester per minute. `return_url` is optional (`opt text`; clients written before it
  neither send nor need it): where the app may offer to send the user after a verified answer. The registry accepts
  an `https://` link of at most 512 bytes, in printable ASCII, with a DNS host name (not an IP address) and an optional port, without a
  user name, a backslash or a fragment, and refuses any other with the reason (`return_url.rs`). It is not part of the
  binding: no proof depends on it, and nothing vouches for it, so the app shows its host
  ([protocol.md](../docs/design/protocol.md), "The return link").
- `request_info(id) -> opt RequestInfo` (query; also works as a replicated call, for a certified answer): what the
  phone needs to prove: requester, scope, mask, min_age, expiry, nonce, scope_id, binding, aa_challenge, status,
  attempts, and the return link if there is one.
- `submit_proof(id, Proof) -> Result<Verified>`: anyone. Runs every check of protocol section 5 that needs no
  verification (request open and unexpired, its requester still listed; tree root among the last 64; scope_id, binding,
  mask and min_age equal the request's; current_date is the registry's UTC date (yesterday's until 00:10, tomorrow's
  from 23:50: age and expiry are judged on that date); chip_auth valid and `aa_fresh` if required; nationality a
  3-letter code when asked, else 0; nullifier unused in the scope, or a takeover). Only then it verifies the proof,
  inside the same call, and counts the attempt. A rejected proof leaves the request open; after 5 rejected proofs it
  is `Failed`. A request is answered once.
- `result(id) -> opt RequestResult` (query, **requester only**: it holds the disclosed facts): status, the
  `Verified` record, `superseded_by`, `environment`.
- Statuses: `Open`, `Verified`, `Superseded` (a later `aa_fresh` proof took the nullifier over, protocol section 4),
  `Expired`, `Failed`. The type also has `Verifying`, from the two-canister registry; no request is ever in it now.
- `Verified = {request_id, nullifier, nationality, age_over, expiry_checked, chip_auth, verified_at_ns, environment}`.
  `environment` is `"test"` on a registry installed in test mode: such a result is never a real verification.

**Documents**

- `register_document(request_id, vec Proof) -> Result<{index, root}>`: anyone, **for an open request of a listed
  requester**. The `reg_dsc_*`, `reg_sod_*`, `reg_dg_*` proofs in this order. A request allows **3 registrations**,
  successful or not (one that reaches the verifier counts; a refusal before it does not). One document needs one; the
  other two cover a retry after a lost reply (the phone then makes a new leaf). A registration costs about 0.75B
  cycles, so a request costs the operator at most about 2.3B for registrations and 1.2B for proofs. Checks first,
  without verification: the request, `csca_root` is current or recent, `comm_1` and `comm_2` chain, the leaf is not
  zero and not in the tree, the tree is not full. Then it verifies the proofs one at a time, stopping at the first
  failure, and appends the leaf to the depth-24 tree (the last 64 roots are kept).
- `document_tree() -> {size, root, recent_roots}`, `leaves(from, limit)` (at most 8,192): the phone downloads the
  leaves and computes its own path, so the registry never learns which leaf it uses.

**Trust anchors** ([registry/PROPOSALS.md](registry/PROPOSALS.md))

- `propose_update(text) -> Result<nat64>` and `apply_update(id) -> Result<LogEntry>`: controllers only, through one
  `is_authorised(caller, action)` so a governance canister can take over later. Each proposal part (at most 150
  certificates) is its own logged change.
- `csca_root()`, `csca_entries(from, limit)` (index, leaf, country code, not_after, fingerprint, public key: the
  phone downloads them all to build its own path), `csca_leaves()`, `trust_anchors(from, limit)` (DER and provenance),
  `proposal(id)`.

**Verification keys**

- `set_vk(circuit_id, vk, flavour) -> Result<blob>` (the key's sha256) and `remove_vk(circuit_id)`: controllers only,
  through the same `is_authorised`. The proofs are UltraHonk in Barretenberg's v5 format (bb 5.2.1,
  `circuits/TOOLCHAIN`) with the Keccak transcript, verified by zkVerify's `ultrahonk-no-std` at `689f627`.
- A key is registered for one flavour, `zk` or `plain`. The same key would verify both, but only ZK proofs hide the
  witness, so a phone that sent plain proofs by mistake is refused rather than publishing passport data in a proof.
- `vkeys()` and `vk(circuit_id)` (queries): what is stored, to compare with a key built from the published circuits.
- `verify(circuit_id, proof, public_inputs) -> Result<null>`: controllers only. Checks one proof against a stored
  key and changes nothing: for checking a deployment, and for measuring. Apps never call it.

**Files** (the circuits and the SRS for the app)

The app needs 48 compiled circuits (109 MiB) and the 2^20 SRS (64 MiB). The SRS is in its APK; the circuits are not:
the canister holds and serves them (and their verification keys, and the SRS), and the app downloads the circuits a
document needs ([app/README.md](../app/README.md), "Circuit files").

- **The manifest** (`registry/files.manifest.json`) is compiled into the wasm. For each of the 98 files it has the id
  (the file's name: `reg_dsc_rsa4096_sha256.json`, `.vk`, `bn254_g1.dat`), content type, size, sha256, and the sha256 of
  every chunk of 1 MiB (247 chunks, 173 MiB in all; four chunks occur in two files, so 243 are different, 169 MiB). `scripts/files-manifest write <circuit dir> <srs dir>` writes it
  from the files, after checking each against what the repository pins (`circuits/app-assets.manifest.json`, the sha256
  in `app/prover-native/srs.sh`), so it cannot name a file the app would refuse; a host test checks the same without
  the files, and CI (`android.yml`, where the circuits are built) checks that it is what the built files give.
- **`upload_chunk(file_id, index, bytes) -> Result<FileStatus>`: anyone.** Accepted only if `bytes` has the length and
  the sha256 that the manifest gives for that chunk, and it is not stored yet. Chunks are stored under their sha256, so
  a stored chunk is always the right one, and what an uploader can do is fill the canister with the files its operator
  wants in it, in any order, from any number of hands. The door runs the same check: a wrong, repeated, misplaced or
  oversized chunk is turned away before it costs anything (it was measured: 0 cycles). The reply is the file's
  `FileStatus {file_id, bytes, sha256, chunks, missing, complete}`.
- **`files() -> vec FileStatus`** (query): every file of the manifest, which chunks are missing, and whether it is
  complete. The app can ask this, or just ask for the file (404 until it is complete).
- **Serving: `http_request`**, a query, for the HTTP gateway (`https://<canister id>.raw.icp0.io/files/<file id>`).
  A message of the IC carries at most 2 MiB, so a file is not one response: the first answer holds chunk 0, and a
  `streaming_strategy` points the gateway at `http_request_streaming_callback(token)`, a query that answers the next
  chunk and the token for the one after, until there is none; the gateway joins them into one HTTP response (this is
  the gateway protocol's own mechanism, and what the asset canister does for a large file). Every message is one chunk of
  at most 1 MiB. `GET /files/<file id>?chunk=<n>` answers chunk n alone: for a client that downloads piece by piece and
  resumes after a break, or whose gateway does not stream. `Range` requests are not supported: the header is ignored
  and the answer is a full 200. Headers: the content type of the file, `content-length` (the file's size), a one-hour
  `cache-control`, and `x-content-type-options: nosniff`. 404 for an unknown file or one that is not complete; 405 for
  anything but GET. A chunk is read from stable memory in one piece.
- **Not certified.** The answers carry no `ic-certificate`, so use the `raw` domain (on `icp0.io` a gateway verifies
  and would refuse them). The integrity of a file comes from the app, which checks its sha256 against the manifest it
  was built with, as it does for the files in its APK: this canister is a place to download from, not a source of
  trust. Certifying would take a certification tree of the complete files, `ic-certification` and the header to go with
  it, and would give the app nothing it does not already have.
- **Storage** is in two more stable memories (17, 18 in state.rs): the chunks written one after the other, exactly the
  bytes of the files, and a map from the chunk's sha256 to its place. Keyed by hash, the data survives an upgrade,
  also one with a different manifest: a chunk that the new manifest still names is still there, and one it does not
  name stays until a controller calls **`prune_chunks() -> Result<LogEntry>`**, which removes the stored chunks the
  manifest of the build no longer names, moves the others down over the gaps so that the next uploads use the room,
  and logs it (kind `prune_chunks`, the numbers in the summary). It is refused, and not logged, if there is nothing to
  remove. Stable memory itself never shrinks, so what was grown stays allocated and paid for: pruning stops it
  from growing again, and the storage is bounded by the largest manifest the canister has had (169 MiB now,
  0.165 GiB of stable memory). Moving the survivors costs instructions in proportion to what moves ("Cost" below).
- **For the app that downloads them** (what the Android app does, [app/README.md](../app/README.md), "Circuit files"):
  - *The files are the app's pins, not the canister's.* The app takes the canister id from its own list
    (`KnownRegistries`), never from a link or a reply, and asks that canister. It downloads by pieces
    (`/files/<file id>?chunk=<n>`): a piece is taken only if the answer is a 200 with exactly the pinned number of bytes
    that hash to the chunk hash the app was built with (the ones of `files.manifest.json`), so a break costs a piece; the
    pieces go into a temporary file, the whole file's sha256 is checked against the pin, and only then is it moved into
    place with an atomic rename.
  - *By a query, not through the gateway's raw domain.* The app does not open
    `https://<id>.raw.icp0.io/files/<file id>`. It sends the query the gateway would send, `http_request` with
    `GET /files/<file id>?chunk=<n>`, itself, through the API endpoint it uses for everything else (`icp-api.io`). Why:
    the raw address has the canister id in the host name, so DNS and the TLS server name tell every network on the way
    which canister the phone is talking to, while a query keeps the id inside TLS and names no new host; a local IC's
    gateway refuses uncertified answers on `localhost` (503) and serves them only for `<id>.raw.localhost`, which a phone
    does not resolve; and the raw domain is then no dependency of the app. Integrity is the same either way: it rests on
    the pins, not on a certificate. The answer to one query is one chunk of at most 1 MiB in an `HttpResponse`, under the
    2 MiB a message carries. The raw domain stays what a browser or `curl` uses.
  - *Fall back.* A 404 (the files are not all uploaded yet or the manifest changed) or a reject (a registry that has no
    files) is told to the user in a plain sentence, with "Try again", which goes on with the pieces that arrived. The
    app ships no circuit to go on with, so a registry without its files answers no new document: upload them with the
    deployment (`IPP_FILES_DIR`).
  - *Versions.* The file ids are names. When the circuits change (a new bb or nargo), the new files get **new ids** (say a
    prefix with the toolchain) and the old entries **stay in the manifest**, so that older apps keep finding the files they
    pin. A generation costs about 110 MiB, about $1.4 a year to keep; `prune_chunks` removes one when no supported app pins
    it any more.
  - *What a download tells.* Fetching only the circuits a document needs tells the gateway (and what sits between it and
    the user, with the user's IP address) which circuits that is, and so which signature and hash algorithms the document
    uses, which narrows its country. The app blurs it (with each registration circuit two others of its step, always all
    four request circuits, an order that does not depend on what is needed) and offers "Download everything now", after
    which a download says nothing about a document (docs/THREAT_MODEL.md, T16).
  - *The return link.* The app shows the host exactly as stored (ASCII, punycode: no decoding to Unicode), checks the link
    again itself (the same rules as `return_url.rs`), and opens it only after the answer is `Verified`, on a tap.
- **`deploy.sh`** uploads the files, if `IPP_FILES_DIR` names a folder with them (below).
- **The cost** is in "Cost" below, and the threat in docs/THREAT_MODEL.md, T8.

**Operations**

- `change_log(from, limit)`: append-only `{seq, at, by, kind, summary, proposal_sha256}`; kinds `init`, `upgrade`,
  `propose`, `csca_update`, `requester_add`, `requester_remove`, `set_vk`, `remove_vk`, `prune_chunks`. `proposal_sha256` is the
  sha256 of the proposal text for `propose` and `csca_update`, of the key for `set_vk` and `remove_vk` (the circuit is
  in the summary), and empty otherwise.
- `status()`: version, environment, crypto implementation, counts. `verifier` is the registry's own id.
- `metrics()`: instructions of each update method (performance counter 1), and of each verification (`verify`).

Install argument: `record { test_mode : bool; requesters : vec principal }`. Test mode is fixed at install; the
installer's requesters are logged one by one like later additions. **All state is in stable memory**
([registry/src/state.rs](registry/src/state.rs) has the layout: 19 memories of `ic-stable-structures`), so an upgrade
keeps everything; `pocketic_tests/tests/upgrade.rs` fills every memory, upgrades, and reads and uses each again.
There is no upgrade path from the Basilisk registry: it was never deployed, and this canister starts empty.

## Build, test and deploy locally

```
export IPP_BUILD=$HOME/dev/ic-passport-proof-build/canister   # build folder: cargo home, target, pinned tools
canisters/sandbox.sh bash scripts/fetch-tools.sh   # PocketIC 16.1.0, nargo + bb (circuits/TOOLCHAIN), Noir deps; all checksummed
canisters/sandbox.sh bash scripts/build.sh         # $IPP_BUILD/wasm/ipp_registry.wasm (and the test double), reproducible
canisters/sandbox.sh bash scripts/test.sh          # host tests against the vectors, then PocketIC tests incl. end-to-end
IPP_LOCAL_PORT=<port> canisters/sandbox.sh bash scripts/deploy-local.sh   # a local IC with the canister, for the app (below)
```

`sandbox.sh` runs third-party code (cargo, the build, the tests, the prover, dfx) under `bwrap` with the home directory
hidden; in CI ([.github/workflows/canisters.yml](../.github/workflows/canisters.yml)) it runs the command directly. Set
`IPP_MEASUREMENTS=file.jsonl` to collect the measured instructions and cycles, `IPP_NO_PROVER=1` to skip the proving
toolchain (the end-to-end test then skips its request half).

The sandbox has a network of its own, empty, so that nothing in it reaches this machine's X11 or session bus; it
downloads through a proxy that tunnels to the hosts of `tools/sandbox-net/hosts/canisters.txt` only (crates, GitHub
releases, the SRS, and `icp0.io`, the one host that dfx 0.31 uses for `IPP_NETWORK=ic`), see [tools/sandbox-net/README.md](../tools/sandbox-net/README.md). A local
IC at `IPP_NETWORK=http://127.0.0.1:<port>` is reached at that port, and `IPP_LOCAL_PORT` (which `deploy-local.sh` needs
in the sandbox) is opened on this machine, on `IPP_LOCAL_BIND`.

**End to end** (`pocketic_tests/tests/e2e.rs`): the canister as it is deployed, with the circuits' keys, the
synthetic passports of `circuits/fixtures` (profiles `rsa_aa` and `ecdsa_noaa`), in test mode. It applies the shared
CSCA proposal and checks the root, registers both documents, each for a request of the listed requester (a tampered
proof and a second registration are refused), then answers fresh requests with proofs made during the test by
`circuits/scripts/prove-request` (nationality and age 18; the same proof replayed and rebound to another request are
refused; `rsa_aa` answers first without Active Authentication, `aa_skipped`, then with it, `aa_fresh`, which takes the
identifier over).

**Files** (`pocketic_tests/tests/files.rs`): the test double carries a manifest of three synthetic files
(`registry/tests/fixtures/files-test.manifest.json`, which `scripts/files-manifest write-fixture` writes and
`scripts/test.sh` checks), so that the tests upload and serve whole files, one of them larger than a response; the real
wasm carries the app's. With `IPP_FILES_DIR` set to a folder with the app's 98 files (the output of
`circuits/scripts/build-app-assets` and the two files of `app/prover-native/srs.sh`), one more test uploads all of them
to the real canister and reads each back as the gateway does. Without it that test is ignored, and `scripts/test.sh`
runs it, with `--ignored`, when the variable is set.

### A local IC for the app: `scripts/deploy-local.sh`

Starts PocketIC 16.1.0 in live mode (it follows the real clock and has an HTTP gateway), installs the canister in
**test mode**, loads every key of `circuits/fixtures/vk` (`IPP_VK_DIR` to change) and applies
`circuits/fixtures/csca_proposal.json` (`IPP_CSCA_PROPOSAL`). It prints, and writes to
`$IPP_BUILD/deploy-local/canisters.json`:

```
{ "gateway": "http://127.0.0.1:<port>/", "registry": "<id>", "controller": "<principal>",
  "root_key": "<hex: the instance's root key, for certified calls>", "csca_root": "<hex>", ... }
```

(`verifier` is in the file too, for tools written for two canisters: it is the registry's id.) The app talks to the
`gateway` URL (an Android emulator reaches it as `10.0.2.2:<port>`) and must use that `root_key` instead of the
mainnet one. `IPP_LOCAL_PORT` fixes the port (in the sandbox it is required), `IPP_LOCAL_BIND=0.0.0.0` lets a phone on the LAN in. The controller is a
throwaway Ed25519 key made in `$IPP_BUILD/deploy-local/identity.pem`; no user identity is used. The local IC lives as
long as the script (Ctrl-C ends it; `IPP_LOCAL_FOREVER=1` keeps it running without a terminal). Everything on it is
test data: results say `environment = "test"`.

**With a real passport**, the local registry needs the real CSCAs. Make a proposal with `tools/csca-update propose
--out-dir <dir>`, place the directory under `$IPP_BUILD` so the sandbox can see it, and set `IPP_CSCA_PROPOSAL=<dir>`:
a directory applies every part (`proposal-*.json`) in name order. The registry checks each certificate's expiry
against today, and wants the official `http(s)` source URLs of `sources.json`. A phone on USB reaches the gateway with
`adb reverse tcp:<port> tcp:<port>`, then a debug build of the app opens the request with the `ic_host` and
`ic_root_key` extras ([app/README.md](../app/README.md)).

`IPP_FILES_DIR` names a folder with the files the canister serves (below, "The files"): the 98 files, each named by its
id, under `$IPP_BUILD` so that the sandbox sees it. They are uploaded as anyone could (`upload_chunk`, anonymously),
`canisters.json` then says `"files_complete": 98`, and an app can download its circuits from this registry. **Without
them a phone cannot prove against a local IC**: the app's APK has no circuits of its own.

`IPP_REQUESTERS` lists the principals (comma or space separated) that may create requests, installed as the registry's
`requesters`. With none set nobody can: call `add_requester` as the controller (the identity is in `deploy-local/`)
or restart with the variable. The requester principals go in `canisters.json` too.

### What a deployer needs, in order: `scripts/deploy.sh`

Nothing in the canister names a principal or canister id of this project: the installer chooses every one. Only the
maintainer decides on a deployment to the IC; `deploy.sh` is the same procedure for a local IC and for the IC, and it
has only ever been run against a local one.

It is built for a **final controller whose key should sign as little as possible** (a hardware key, later a
governance canister). The canister is created with two controllers: the final one, given as a principal, and a
**setup identity** that the script makes for this one deployment. The setup identity does the work; at the end the
final controller removes it with one command.

```
IPP_WITH_DFX=1 canisters/sandbox.sh bash scripts/fetch-tools.sh    # dfx 0.31.0, checksummed (once)
canisters/sandbox.sh bash scripts/build.sh
export IPP_NETWORK=ic                                   # or http://127.0.0.1:<port> for a local IC
export IPP_FINAL_CONTROLLER=<principal>                 # the hardware key's principal
export IPP_CSCA_PROPOSAL=$IPP_BUILD/csca                # tools/csca-update's proposal-*.json, under $IPP_BUILD
export IPP_REQUESTERS=<principal>,<principal>           # the services that may ask; none: a closed registry
export IPP_FILES_DIR=$IPP_BUILD/files                   # optional: the 98 files for the app (step 6b)
canisters/sandbox.sh bash scripts/deploy.sh setup
```

1. **The setup identity** is made in the deployment folder (`$IPP_BUILD/deploy/<network>`, or `IPP_DEPLOY_DIR`). dfx
   runs with its configuration in that folder, so it never reads or writes the identities of whoever runs the script.
2. **The canister** is created with exactly the two controllers. On the IC the setup identity pays for it
   (`IPP_CYCLES`): the first run shows the setup principal and stops at the creation; send that principal the cycles
   and run `setup` again. Or create an empty canister with both controllers yourself and name it in `IPP_CANISTER_ID`.
3. **The wasm** is installed with `record { test_mode = false; requesters = vec { ... } }` (`IPP_TEST_MODE=1` for a
   test-mode registry, which accepts synthetic trust anchors and marks its results `test`). Only a plain `.wasm` is
   taken. Right after the install, before anything is loaded, `status` is read: the module hash is the file's, it is
   not the test double, and the mode is the one asked for.
4. **Every key** of `circuits/fixtures/vk/` is stored with `set_vk(circuit_id, vk, variant { zk })` (the file name
   without `.vk` is the `circuit_id`), also those of circuits no one uses yet.
5. **The trust anchors**: for each `proposal-*.json` in name order, `propose_update(text)` and `apply_update(id)`.
   Each part is a logged change, and the sha256 in its log entry must be the file's.
6. **The requester list**: `add_requester` for every principal of `IPP_REQUESTERS` that is not listed yet.
   6b. **The files**, if `IPP_FILES_DIR` is set: a folder with the 98 files, each named by its id (the circuits that
   `circuits/scripts/build-app-assets` writes, `bn254_g1.dat` and `bn254_g2.dat` of `app/prover-native/srs.sh`). Each is
   checked against the canister's own manifest (size and sha256, from `files`, read as a query: it is not certified, which matters little, as the reply to each upload is) before anything is sent; then every chunk
   that is missing goes in as one `upload_chunk` call of 1 MiB, **by the anonymous principal** (the method is open to
   anyone and the canister pays for the ingress, so no key signs an upload, neither the setup identity nor a hardware
   key), and the reply must say that the chunk is no longer missing. What the canister already has is skipped, so an interrupted run goes on where it
   stopped. The canister pays for the ingress: about 0.37T cycles for everything (give `IPP_CYCLES` for that too), and
   later anyone can upload what is missing, so the files do not have to go in before the hand-over; doing it here only
   means that nobody else has to. `check` then wants every file complete.
7. **Reading back**, as certified update calls: the module hash is the wasm's; version, environment and that it is not
   the test double; every key's sha256 and their number; `csca_root` (compared with `IPP_EXPECT_CSCA_ROOT` if you
   know it from elsewhere) and the number of trust anchors; the requesters; the two controllers. Anything else stops
   the script.
8. **The one command** is printed for the final controller, to run with its own dfx and identity:
   `dfx canister --network <network> update-settings <canister> --set-controller <final principal>`.
   That is **one signature**: dfx sends one signed call (measured against a local IC: one unsigned status request and
   one call). `--remove-controller` would be two, because dfx first asks for the current controllers. If the network
   does not answer the call within a few seconds, dfx asks again for its result, and each of those requests is signed
   too.
9. `deploy.sh check`, with the same variables: the final controller is the only controller, everything of step 7
   still holds, and `csca_root` and the number of change-log entries are what `setup` saw last, so nothing was changed
   in between. Then delete the deployment folder, which holds the setup identity's key (if cycles are left on that
   identity, `check` says how to look: they go with the key).

**With a hardware key as the only key** (`scripts/deploy-hardware-key.sh`): set `IPP_HSM_KEY_ID` (a YubiKey's PIV
slot 9a is `01`) and the key itself pays, creates and sets up the canister as its only controller: no setup identity,
no hand-over, nothing to delete afterwards. `IPP_CONVERT_ICP` first converts that much of the key's own ICP into
cycles, once (an interrupted conversion is never repeated by itself). The script asks for the PIN once; the key signs
every change (about 70 calls for the 48 keys, 5 proposals and the requesters; a YubiKey with a cached touch policy
wants a touch per 15 seconds), and every read-back is an anonymous call. **The key signs none of the 243 file uploads**
(`IPP_FILES_DIR`): they are anonymous calls too. It runs the sandbox with `/run/pcscd` only.
Rehearsed on a local IC with a plain key standing in (`IPP_HSM_KEY_ID=plaintext-stand-in`): 697 real CSCAs, 48 keys,
one requester, the key the only controller, `check` green.

`setup` can be run again after an interruption: it finds its canister and does only what is missing. It never
reinstalls or upgrades. Afterwards give the canister id to the app build
(`app/core/.../KnownRegistries.kt`, [app/README.md](../app/README.md)) and to the requesters.

Cycles: the operator pays for everything a requester's requests cause, bounded as in "Limits" below. `status()` and
`metrics()` show use.

## Check the deployed canister

`scripts/build.sh` is reproducible: whoever builds a commit, wherever, gets the same `ipp_registry.wasm`, byte for byte,
and so the same sha256. The IC reports the sha256 of the installed module as the canister's *module hash*, which anyone
can read without an identity. So anyone can check that a canister runs the code of a commit, by building it and
comparing the two. What fixes the build is the Rust toolchain of `rust-toolchain.toml` (1.99.1), `Cargo.lock`, and the
flags in `build.sh` (the paths of the checkout, cargo's home and the build folder are renamed, so the wasm names none
of them). CI builds the wasm on two runner images, from two paths, with another locale, time zone, umask and number
of CPUs, and fails unless the two are identical (`canisters.yml`, "the two wasm builds are identical").

One command, which only reads (the anonymous principal asks the IC, so no key signs and no cycles are spent):

```
git clone https://github.com/smart-social-contracts/ic-passport-proof && cd ic-passport-proof
(cd canisters && rustup toolchain install)         # the pinned Rust, once; needs rustup
export IPP_BUILD=$HOME/ipp-build
IPP_NO_PROVER=1 IPP_WITH_DFX=1 canisters/sandbox.sh bash scripts/fetch-tools.sh    # dfx, checksummed (once)
canisters/sandbox.sh bash scripts/verify-module.sh <canister id> <tag or commit>   # default: HEAD
```

It builds the commit from a clean copy (under `$IPP_BUILD/verify/`, so a wasm you have built for a deployment is not
touched), runs `dfx canister info --network ic --identity anonymous <canister id>` with a configuration of its own, and
prints both hashes: `MATCH` (exit 0), or `DIFFERENT` (exit 1). By hand it is the same two steps:

```
canisters/sandbox.sh bash scripts/build.sh         # prints the sha256 of $IPP_BUILD/wasm/ipp_registry.wasm
dfx canister --network ic info <canister id>       # "Module hash: 0x...": the same 64 hex digits
```

- **Which commit?** The one the operator says the canister was deployed from (a tag, ideally). A canister that was
  upgraded runs the module of its last upgrade; its `change_log` (`kind: upgrade`) says when.
- **A match says what code runs, not what state it holds.** The trust anchors, keys and requesters are read from the
  canister itself (`csca_root`, `vkeys`, `requesters`, `change_log`), or by `deploy.sh check` for a deployment you made.
- **A difference** means another commit, another toolchain (`rustc --version` in `canisters/` must say 1.99.1), a
  module that was compressed before it was installed (the IC hashes the bytes it was given: `deploy.sh` installs the
  plain `.wasm`, and refuses another), or a canister that does not run this project's code.

## Cost

PocketIC 16.1.0, 13-node application subnet, 29 Nov 2026. Instructions are those of the whole call (performance
counter 1) or of one verification. Cycles are the drop in the canister's balance, including the ingress fees.
1T cycles ≈ $1.37.

**Our circuits** (`circuits/fixtures`, bb 5.2.1, ZK flavour), one verification each:

| Circuit | Proof | Instructions | Cycles (as a `verify` call) |
|---|---:|---:|---:|
| `reg_dsc_rsa4096_sha256` | 9,536 B | 216M | 243M |
| `reg_dsc_p384_sha384` | 9,920 B | 211M | 238M |
| `reg_sod_rsa2048_sha256` | 9,152 B | 216M | 243M |
| `reg_sod_p256_sha256` | 9,536 B | 216M | 243M |
| `reg_dg_sha256` | 9,536 B | 216M | 243M |
| `request_aa_rsa` | 9,152 B | 214M | 241M |
| `request_noaa` | 7,616 B | 206M | 229M |

**Whole calls**, end to end with real proofs (`tests/e2e.rs`), and what they cost as two canisters:

| Call | Instructions | Cycles | ≈ USD | Two canisters |
|---|---:|---:|---:|---:|
| `register_document` (3 proofs) | 0.69B | **0.75B** | $0.0010 | 1.0–1.15B |
| `submit_proof`, `request_noaa` | 208M | **0.23B** | $0.0003 | 0.28B |
| `submit_proof`, `request_aa_rsa` | 217M | **0.24B** | $0.0003 | 0.30B |
| `create_request` (incl. `raw_rand`) | 2.1M | 14M | $0.00002 | 48M |
| `request_info` as a replicated call | – | 7.5M | $0.00001 | 16M |
| an update call that its method refuses at once | – | 7.2M | $0.00001 | |
| a call that is turned away at the door, of any size | – | 0 | | 0.21B per 100 KB |
| `propose_update`, 150 real CSCA certificates (326 KB) | 0.88B | 1.53B | $0.0021 | 12.7B |
| `apply_update` of those, tree of 150 leaves | 0.20B | 0.21B | $0.0003 | 1.5B |
| `upload_chunk`, 1 MiB | 93M | **2.20B** | $0.0030 | |
| `upload_chunk` that is wrong, repeated, misplaced or oversized | – | 0 | | |
| all 98 files: 243 different chunks, 169 MiB | | **0.37T** | $0.51, once | |
| `files` as a replicated call, 98 files (the door does not let it in) | – | 12M | $0.00002 | |
| `prune_chunks` that removes 1 MiB and moves 4.5 MiB down over it | 31M | 38M | $0.00005 | |
| a 1 MiB chunk read by the gateway (a query) | – | 0 (queries are not charged) | | |
| the same chunk as a replicated call (the door does not let it in) | – | 69M | $0.0001 | |

- The three verifications are 94% of a registration, and one is nearly all of a request. What is left of a
  registration is about 40M instructions: the 50 or so Poseidon2 hashes of appending a leaf and computing the root,
  about 0.9M each (8M in CPython on Wasm).
- A large argument costs by itself: 0.65B of the 1.53B of that `propose_update` is the ingress fee for its 326 KB.
  That fee is charged for every ingress message the canister accepts, which is why the door turns away what no method
  would act on: a stranger's 100 KB `propose_update` cost 0.21B cycles while only the method refused it, and costs
  nothing now. A replayed proof and a second registration of the same leaf cost nothing either.
- The full bootstrap (697 certificates, 1.5 MB) goes in 5 parts of at most 150. By the numbers above that is about
  10B cycles, ≈ $0.014, once (the whole was applied to a local IC with `deploy.sh`, but its cycles were not measured).
- **Files.** An upload is 95% ingress: the IC charges 2,000 cycles for each byte of an ingress message the canister
  accepts (2.10B for a MiB), plus 1.2M for the message; hashing the chunk and writing it is 93M instructions, about 0.04B
  cycles. The door turns away a wrong, repeated or oversized chunk before it is charged, so only the chunks of the manifest
  cost anything, and each only once, with one exception below: **all 98 files cost the canister 0.37T cycles (≈ $0.51) to take in, once.** Keeping
  them costs by the time: the idle burn that `canister_status` reports rose from 4.96B to 9.73B cycles a day when they
  were all in (176 MiB of stable memory, which is allocated in buckets of 8 MiB), 4.8B a day, **1.7T cycles (≈ $2.4) a year.**
  That is PocketIC's price schedule for a 13-node subnet, as every figure here; the IC's own price list is the one to
  read before a deployment. The new map of chunks takes a first bucket of 8 MiB at install, about 0.08T cycles (≈ $0.11)
  a year for every registry, with or without files. Serving is a query: the IC does not charge for queries today, and the
  gateway sends the file reads as queries. A replicated `http_request` would cost the canister 69M cycles for a chunk
  of 1 MiB (measured with the door opened for the measurement), ten times what the cheapest replicated call costs, so
  the door does not let it in (above).
- **`prune_chunks`** moves what it keeps at about 7M instructions for a MiB (31M for 4.5 MiB, measured with a test double
  whose manifest had lost a file): everything of the present manifest, 169 MiB, would be about 1.2B instructions, a
  thirtieth of what one message may use (40B).
- **Copies of a chunk in the ingress pool.** The door looks at the canister's state when a node accepts a message, and an
  accepted message waits in the ingress pool, up to its expiry of 5 minutes, until a block includes it; the canister is
  charged then, and the method refuses what the first copy made stored. Copies of a chunk that were accepted before the first
  ran are all charged 2.2B. What bounds this is what the subnet can include while they wait: some 1,000 messages of this size
  in 5 minutes (blocks of about 4 MiB, about one a second: an estimate from the IC's limits, not a measurement), about
  2.2T cycles (≈ $3) for one chunk. The next chunk can be treated the same, so the worst case for all 243 is about
  535T cycles (≈ $730), at the rate at which the subnet takes ingress (hours), and none of it for a chunk that is stored.
  So the files should go in right after the install, by the deployment itself, before anyone can know the canister:
  `deploy.sh` does, in the same run.
- The wasm is 3.56 MB (3,555,517 bytes; on main it is 3,335,519, so the files, `prune_chunks`, the HTTP types and the
  return link add 220 KB, 38 KB of it the manifest). Two canisters were 6.0 MB and 2.6 MB.
- Raw numbers: `IPP_MEASUREMENTS`, and the `canister-measurements` artifact of each CI run.

## Limits and their residual risks

- **Garbage proofs against a request.** All cheap checks run before the verifier, so garbage costs a verification
  only if it carries the request's exact public inputs. Then at most 5 verifications (≈ 1.2B cycles) per request, after
  which the request is `Failed`. Anyone who sees a request's id (it is in the QR code) can fail it this way; ids are
  random, so requests cannot be enumerated, but a requester facing this has to create a new request.
- **Who spends the operator's cycles.** Creating requests, and so everything on a request, needs a listed requester
  (120 requests a minute each). A registration needs an open request of a listed requester, and each request allows
  3 of them (≈ 2.3B cycles) and 5 proofs (≈ 1.2B): at the rate limit one requester can cause at most about 0.4T cycles a
  minute, so list only services you trust. The anonymous callers of `register_document` and `submit_proof` can use
  only the requests whose ids they know. Removing a requester stops that spending at once.
- **Garbage registrations.** The caller is anonymous, so the limit is global: a token bucket of 30 failed
  verifications, refilled at 5 per minute; a rejected registration takes one token per proof that was verified. At
  most 5 garbage verifications a minute get through: ≈ 7,200 a day, ≈ 1.8T cycles (≈ $2.5) a day. An attacker who
  keeps the bucket empty blocks registrations, but has to keep sending, and requests (which need no registration) are
  unaffected. A proof-of-work stamp would raise the attacker's cost; not done.
- **Valid registrations** are limited by the requests, not by passports: one passport can register many leaves (each
  salted, so they look unrelated), each ≈ 3 verifications and 32 bytes of tree, but only 3 per request. Anyone who
  sees a request's id can use up its registrations with garbage, as with its 5 proofs; the requester then creates a
  new request.
- **Request creation** costs the registry ≈ 14M cycles and is limited per requester (120 a minute).
- **Results** stay readable for 30 days after a request expires; then the request and its result are deleted (a few
  per `create_request`). Nullifiers are kept for ever.
- **A trap during verification.** `submit_proof` and `register_document` are one message each, so a trap undoes the
  whole call: the attempt is not counted, nor the registration, and the bucket is not charged, while the canister
  pays the instructions up to the trap (at most a verification, about 0.25B cycles). **If a proof existed that makes
  the verifier trap, sending it would be free and unlimited**: anyone who sees the id of an open request (it is in
  the QR code) could send it again and again until the request expires, up to 24 hours later, and none of the limits
  above would count it. We believe there is no such proof: the verifier crate reads a proof as fixed-size words after
  checking its length and returns an error for whatever is malformed (its remaining `expect`s follow those checks or
  are on its own constants), and a test changes every word of a valid proof in five ways and cuts and extends it: all
  are rejected, none traps. That is evidence, not a proof. With two canisters a trap of the verifier counted as an
  attempt.
- **What anyone can still make the canister pay.** A call that the door lets in costs about 7M cycles even if it does
  nothing: a query sent as a replicated call, which the app needs for `request_info`. Nothing limits those but the
  network.
