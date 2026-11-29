# Canisters

Two canisters, tested on a local PocketIC. Nothing here deploys to the IC mainnet.

| Canister | Language | Job |
|---|---|---|
| `verifier/` | Rust | Verifies UltraHonk proofs against the keys it stores by `circuit_id` |
| `registry/` | Basilisk (Python) | Public API: requests, document tree, nullifiers, trust anchors, change log (next PR) |

`mock_verifier/` is a test double with the verifier's `verify` interface; it checks no proof and is never deployed.
`pocketic_tests/` holds the PocketIC tests.

## Verifier API ([verifier/verifier.did](verifier/verifier.did))

- `verify(circuit_id, proof, public_inputs) -> Result<(), text>`: checks an UltraHonk proof (Barretenberg v5.0.0
  format, Keccak transcript, zkVerify's `ultrahonk-no-std` at `689f627`). `public_inputs` is the concatenation of
  32-byte big-endian field elements. Only the client canisters the controllers listed (the registry) and the
  controllers may call it, so nobody else can make it burn cycles on garbage proofs.
- `set_vk(circuit_id, vk, flavour)`, `remove_vk(circuit_id)`, `set_clients(principals)`: controllers only. All three go
  through one function, `is_authorised(caller, action)`, so a governance canister can take over later by becoming the
  controller or by changing that function. Each change is appended to the change log.
- A key is registered for one flavour, `zk` or `plain`. The same key would verify both, but only ZK proofs hide the
  witness, so a phone that sent plain proofs by mistake is refused rather than publishing passport data in a proof.
- Queries: `vkeys()` (circuit id, sha256, flavour, log n, number of public inputs), `vk(circuit_id)` (the key bytes,
  to compare with a key built from the published circuits), `clients()`, `change_log(from, limit)`, `metrics()`.
- Keys, clients and the log are in stable memory (`ic-stable-structures`), so upgrades keep them; a test checks it.

## Build and test locally

```
B=$HOME/dev/ic-passport-proof-build/canister         # build folder (cargo home, target, tools)
canisters/sandbox.sh bash scripts/fetch-tools.sh      # pinned PocketIC 16.1.0, Basilisk 0.17.0, Hypothesis (checksums)
canisters/sandbox.sh bash scripts/build.sh            # wasm files into $B
canisters/sandbox.sh bash scripts/test.sh             # unit, property and PocketIC tests
```

`sandbox.sh` runs third-party code (cargo, pip, the build) under `bwrap` with the home directory hidden; in CI
(`.github/workflows/canisters.yml`) it runs the command directly. Set `IPP_BUILD` to use another build folder and
`IPP_MEASUREMENTS=file.jsonl` to collect the measured instructions and cycles.

## Cost

Measured on PocketIC 16.1.0 (13-node application subnet), zkVerify's bb v5.0.0 fixtures. Instructions are counted inside
the canister from method entry; cycles are the drop in the canister's balance and include the ingress fees.

| Call | Proof | Instructions | Cycles | ≈ USD |
|---|---|---:|---:|---:|
| `verify` | ZK, log n 12, 7.2 KB | 188.3M | 210.6M | $0.0003 |
| `verify` | plain, log n 12, 6.4 KB | 174.9M | 195.4M | $0.0003 |
| `verify` | ZK, log n 20, 10.3 KB | 224.6M | 253.3M | $0.00035 |

At 1T cycles = 1 XDR ≈ $1.37. The registry adds its own work and a same-subnet inter-canister call on top.
