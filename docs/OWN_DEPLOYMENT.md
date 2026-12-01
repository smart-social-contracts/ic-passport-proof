# Running your own deployment

This project is built so that another project can run its own copy: its own registry canister, paid with its own
cycles, its own build of the app, and its own services asking for proofs. The code names this project's registry
(`p7rgz-myaaa-aaaac-qhraa-cai`) in two places only: the app's `KnownRegistries.kt`, where you put yours instead (step 5),
and the SDK's `MAINNET_REGISTRY` constant, which your services simply do not use (step 6). No key of this project is in
the code. This page is the path from a clone to a working deployment; each step links to where the details live.

**What you will run**

| Part | What it is | Where |
|---|---|---|
| The registry canister | One Rust canister: requests, the document tree, nullifiers, trust anchors, proof verification, the circuit files | [canisters/](../canisters/README.md) |
| Your app | A build of the Android app that knows your registry, with your own app id and signing key | [app/](../app/README.md) |
| Your services | The backends (canisters or servers) that create requests and read results | [docs/INTEGRATING.md](INTEGRATING.md), [sdk/](../sdk/README.md) |

**What you need**

- A controller key for the canister. A hardware key (a YubiKey's PIV key on P-256, or any PKCS#11 key) is recommended:
  `deploy-hardware-key.sh` makes it the only key that ever controls the canister or holds the money.
- ICP for cycles. About 4 ICP converts to about 5.5T cycles: 0.5T to create the canister, about 0.4T to upload the
  circuit files once, and the rest as balance (a registration costs about 0.75B cycles, a request about 0.23B; storing
  the files about 1.7T a year: see [canisters/README.md, "Cost"](../canisters/README.md#cost)).
- A Linux machine with `bwrap`, `jq` and about 15 GB free. Every third-party build tool runs in the repository's
  sandboxes.
- For the app release: your own signing key and the build container ([docs/REBUILDING.md](REBUILDING.md)).

## 1. Build the canister

```
export IPP_BUILD=$HOME/ipp-build
IPP_NO_PROVER=1 IPP_WITH_DFX=1 canisters/sandbox.sh bash scripts/fetch-tools.sh   # pinned tools and dfx, checksummed
canisters/sandbox.sh bash scripts/build.sh                                          # $IPP_BUILD/wasm/ipp_registry.wasm
```

Deploy `ipp_registry.wasm`, never `ipp_registry_mock_verifier.wasm` (the test double; it cannot start outside test mode,
and `deploy.sh` refuses it). Note the wasm's sha256: `deploy.sh` checks that the canister runs exactly that module.
The build is reproducible, so your users can check it too: tag the commit you deploy from and tell them the tag;
`canisters/scripts/verify-module.sh <canister id> <tag>` rebuilds it and compares with the module hash the IC reports
(no identity, no cycles: [canisters/README.md, "Check the deployed canister"](../canisters/README.md#check-the-deployed-canister)).

## 2. Prepare what goes into it

- **Trust anchors** (the countries' CSCA certificates): `tools/csca-update propose --out-dir <dir>` reads the official
  master lists, verifies their signatures and writes proposals of at most 150 certificates each
  ([tools/csca-update/README.md](../tools/csca-update/README.md)). Mind each list's terms: the Dutch list may be fetched
  once a day, and the German list's terms forbid advertising with it.
- **Verification keys**: `circuits/fixtures/vk/*.vk`, one per circuit, in the repository.
- **The circuit files the canister serves to the app**: the compiled circuits (`circuits/scripts/build-app-assets`) and
  the SRS (`app/prover-native/srs.sh <dir>`), in one folder; `canisters/scripts/files-manifest check <circuit-dir>
  <srs-dir>` confirms they are exactly what the canister's manifest names.

## 3. Deploy

With a hardware key as the only key (it converts its own ICP, creates the canister as its only controller, installs
it and loads everything; uploads are anonymous calls, so the key signs only changes):

```
IPP_BUILD=$HOME/ipp-build IPP_NETWORK=ic IPP_HSM_KEY_ID=<pkcs11 id, e.g. 01 for slot 9a> \
IPP_FINAL_CONTROLLER=<the key's principal, as a check> IPP_CONVERT_ICP=4 IPP_CYCLES=5300000000000 \
IPP_CSCA_PROPOSAL=<dir of proposal-*.json> IPP_FILES_DIR=<folder with the files> IPP_REQUESTERS=<p1,p2> \
canisters/scripts/deploy-hardware-key.sh
```

It asks for the PIN once; the key blinks for each signature. Without a hardware key, `deploy.sh setup` uses a temporary
setup identity and the final controller removes it with one signature; then `deploy.sh check`. Both are described,
step by step, in [canisters/README.md, "What a deployer needs, in order"](../canisters/README.md). Rehearse on a local IC
first (`IPP_NETWORK=http://127.0.0.1:<port>`, `IPP_HSM_KEY_ID=plaintext-stand-in`).

## 4. Allow your services

A new registry takes requests from nobody but the principals in its allowlist: your services' canisters or keys.
Set them at install (`IPP_REQUESTERS`) or later with `add_requester` (controllers only; every change is in the public
change log). A removed requester's open requests can no longer be answered.

## 5. Build your app

Three things are yours to change ([app/README.md, "Your own registry (a fork)"](../app/README.md)):

1. your registry's canister id in `KnownRegistries.kt`, **in place of** this project's `p7rgz-myaaa-aaaac-qhraa-cai`
   (keep that one too only if your app should also answer this project's requests). After step 3 the id is in
   `$IPP_BUILD/deploy/ic/canister_id`, and the deploy script prints it. A build with an empty list answers nothing;
2. the `applicationId`, chosen once (two apps with one id replace each other);
3. your own signing key (never this project's).

If you want your own request links, change the `ipp://` scheme in the manifest and `RequestRef` together. Build with the
release workflow or `build/build-release.sh`; anyone can then check your APK with `build/rebuild.sh` and GitHub's
attestations ([docs/RELEASING.md](RELEASING.md)).

## 6. Integrate your services

[docs/INTEGRATING.md](INTEGRATING.md): create a request, show its QR code (the widget in `sdk/widget`), read the result
and check it (`environment`, the chip level you need, one count per passport). With `sdk/js`, pass your registry's id
as `registry` to `new RegistryClient(...)`, not `MAINNET_REGISTRY` (this project's); the request links, the QR codes
and the widget then carry it by themselves. Keep the user-to-request record on your
side, and put no secret in a return link.

## 7. Operate

- **Trust anchors**: run `tools/csca-update` regularly (this repository's CI does it weekly) and apply its proposals
  with `propose_update` and `apply_update` (controller signatures). Removing a CSCA does not yet revoke documents already
  registered under it (docs/THREAT_MODEL.md, T9b).
- **Cycles**: `status()` and `metrics()` show use; top the canister up before it runs low (anyone can send it cycles).
- **Upgrades**: `deploy.sh` never upgrades. An upgrade is `dfx canister install --mode upgrade` by the controller; all
  state is in stable memory and kept. New circuits come with new verification keys (`set_vk`) and new files; old files
  can be pruned with `prune_chunks` once no app needs them.
- **What you take on**: you operate a service that stores per-requester identifiers and the facts users disclose to
  your requesters. Read [docs/THREAT_MODEL.md](THREAT_MODEL.md), give your users a privacy notice, and check the data
  protection and identity-document rules where you operate.
