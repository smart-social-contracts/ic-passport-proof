# Local demo: a test-mode registry and a stand-in phone

Two scripts for trying a requester without a phone, on a local IC (PocketIC, for example the one `deploy-local.sh` or a
local network of your own gives you):

| Script | |
|---|---|
| [`deploy-test-registry`](deploy-test-registry) | Deploys the registry canister in **test mode** onto a local network you name, and prints its canister id. |
| [`answer`](answer) | Answers an open request as the phone would, with a **made-up passport**, and exits 0 once the registry has accepted the proof. |

For demos and for integrators: your requester (an off-chain backend with [`sdk/js`](../../sdk/js), or a canister that calls
`create_request`, `result` and `request_info` between canisters, as in [INTEGRATING.md](../../docs/INTEGRATING.md)) creates
a request on the registry that `deploy-test-registry` made, and `answer` plays the holder. Nothing is on the IC mainnet.

## Deploy the registry

```
ID=$(examples/local-demo/deploy-test-registry --network http://127.0.0.1:<port> --requesters <p1,p2> [--build <dir>] [--fresh])
```

The **last line of stdout is the canister id** (nothing else goes to stdout: the steps and the read-back checks of
[`deploy.sh`](../../canisters/scripts/deploy.sh) go to stderr). `--requesters` are the principals that may create requests:
your requester's (for a canister, its canister id). `--network` must be `http://127.0.0.1:<port>` or `http://localhost:<port>`:
it is the one port that [`canisters/sandbox.sh`](../../canisters/sandbox.sh) opens to the sandbox, and the script never
takes `ic`.

It is `canisters/scripts/deploy.sh setup` and `check` in hardware-key mode with `IPP_HSM_KEY_ID=plaintext-stand-in` (allowed
on a local IC only), so it brings its **own throwaway key**: a dfx identity made in the deployment folder
(`<build>/deploy/<network>`), which is the canister's only controller. No identity of yours is used. What it installs:
`test_mode = true`, the verification keys of `circuits/fixtures/vk`, the synthetic trust anchors of
`circuits/fixtures/csca_proposal.json`, and no files for the app. About 30 seconds.

- **`--build <dir>`** is the build folder (default `$IPP_BUILD`, else `~/dev/ic-passport-proof-build/local-demo`): the pinned
  tools (dfx, nargo, bb, PocketIC), the registry's wasm and the deployment folder. The first run in a folder fetches the
  tools and builds the wasm, in `canisters/sandbox.sh` (minutes; wrap it in your queue if you limit heavy builds).
- **Run again** against the same network and build folder, it **resumes** as `deploy.sh` does, and prints the same id.
- **`--fresh`** makes a new canister (a new registry id): the earlier deployment folder of this network is moved aside, not
  deleted. Use it for a clean retake (see the notes), and after the local IC was restarted on the same port: its canisters
  are gone and the folder still names the old one.

## Answer a request

```
examples/local-demo/answer <registry id> <request id> --network http://127.0.0.1:<port> [--profile rsa_aa|ecdsa_noaa] [--noaa] [--build <dir>]
```

It registers the document of the passport for that request if the registry's document tree lacks it, makes the request
proof with [`circuits/scripts/prove-request`](../../circuits/scripts/prove-request) (it binds this request's nonce, so it
cannot be made beforehand), and calls `submit_proof`, all as the **anonymous principal**, like the phone, through dfx.
Exit 0 and one line on stdout once `submit_proof` answered `Ok`; otherwise exit 1 and the reason on stderr (the registry's
own words when it turned the proof away: `this document has already answered a request in this scope (nullifier used)`, `the
registry ... has no request <id>`, `request <id> is not open: Verified`, ...).

**Only `rsa_aa` and `ecdsa_noaa` can be used**: they are the two synthetic passports with prebuilt registration proofs
(`FIXTURE_PROFILES` in [`circuits/scripts/scenario.py`](../../circuits/scripts/scenario.py), proofs in
[`circuits/fixtures`](../../circuits/fixtures)). `answer --help` says so too.

| Command | chip level in the result | Takes (this machine) |
|---|---|---|
| `answer ... --profile ecdsa_noaa` | `none_unsupported` (the document has no Active Authentication) | 2.4 s |
| `answer ... --profile rsa_aa --noaa` | `aa_skipped` (the document has it; the proof leaves it out) | 10.7 s |
| `answer ... --profile rsa_aa` (the default) | `aa_fresh` (the proof shows the chip signed this request's challenge) | 14 to 26 s |

Nearly all of it is the proof (`bb`); the calls to the registry take about a second together. The default is the strongest
answer, and the only one a request with `requireFreshAa` accepts.

## Notes

- **One identifier per profile, registry, requester and scope.** A made-up passport has one identifier for each
  (registry, requester, scope), so each profile can answer once for them. A second answer of the same profile to the same
  requester and scope is **refused** (`nullifier used`; the request stays open), unless it shows the chip at a higher level
  (`rsa_aa` without `--noaa` after `rsa_aa --noaa`): then the registry takes the identifier over, and the earlier request
  turns `Superseded`. So for clean retakes **take a fresh deploy** (`deploy-test-registry --fresh`: a new registry id gives
  every passport a new identifier), or use another scope.
- **Results say environment `"test"`.** The registry is in test mode with synthetic trust anchors, so `result`,
  `request_info` and `submit_proof` answer `"test"`, and a requester must accept that (`checkResult` with environment
  `"test"` in `sdk/js`) and nothing is a real verification.
- **The scope is the requester's label.** It is what the app shows the holder as who asks, and it is part of the
  identifier. Pick the text you want on screen when you create the request.

## Test

```
examples/local-demo/test.sh
```

starts a local IC of its own on `IPP_LOCAL_PORT` (default 4960; it stops and says so if something else holds the port),
makes a requester key, deploys with `deploy-test-registry`, creates requests as the requester with dfx and answers them. It
checks that a request answered by `ecdsa_noaa` turns `Verified` with environment `test` (read back by the requester), that
a second run of the deploy resumes with the same id, that a request id that does not exist or is answered already makes
`answer` fail, that the same passport is refused in the same scope and leaves the request open, and that `rsa_aa` with the
chip's proof supersedes `rsa_aa --noaa`. About 80 seconds once the tools are built. CI runs it in the `canisters` job
([`canisters.yml`](../../.github/workflows/canisters.yml)), which has built what it needs.

## Sandboxes

Third-party code runs in [`canisters/sandbox.sh`](../../canisters/sandbox.sh) ([BRIEF.md](../../BRIEF.md) section 3): the
scripts call it themselves, so `--network` is the one local port it reaches. dfx runs with a configuration of its own
(`<build>/deploy/<network>/dfx` for the deploy, `<build>/answer/dfx` for `answer`), never the identities of whoever runs it,
and `answer.py` runs as `python3 -I`.
