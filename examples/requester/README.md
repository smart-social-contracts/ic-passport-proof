# Requester example

A small Python command line for an IC app that wants passport proofs: it creates a request on the registry canister,
prints the link (and a QR code) that the holder opens with the app, and reads the verified facts afterwards. The host
end-to-end test ([`e2e/`](../../e2e)) uses it as its requester. **The registry is not deployed on the IC mainnet;
everything here has been run against a local, test-mode registry with synthetic passports only.**

```
python3 -m venv venv
venv/bin/pip install --require-hashes --no-deps --only-binary :all: -r requirements.txt
canisters/scripts/deploy-local.sh       # in another terminal: a local IC (canisters/README.md); it writes canisters.json
venv/bin/python requester.py --local $IPP_BUILD/deploy-local/canisters.json \
    create-request --scope club-membership --nationality --min-age 18 --not-expired --require-aa --qr
venv/bin/python requester.py --local $IPP_BUILD/deploy-local/canisters.json result <request id>
```

`--local` takes the gateway, registry id and root key from deploy-local's `canisters.json`. Elsewhere give
`--host`, `--registry` and, for anything but the IC mainnet, `--root-key`. `--identity` is the requester's key
(default `requester-identity.pem`, made if missing, mode 600). `--json` prints machine-readable output.

## The registry from a requester's side

The registry's interface is [`canisters/registry/registry.did`](../../canisters/registry/registry.did); the protocol
is [`docs/design/protocol.md`](../../docs/design/protocol.md). A requester uses three methods.

**`create_request(record { scope : text; mask : nat8; min_age : nat8; expires_at_ns : nat64 }) -> variant { Ok : nat64; Err : text }`**

- The caller becomes the request's requester, so call it with your app's own identity (a canister, or a key like
  this tool's). The anonymous principal is refused. At most 120 requests per requester per minute.
- `scope` is your label for what the proof is for (at most 256 bytes), shown to the holder as yours. The identifier
  a document gets is per requester and scope: the same passport gives the same identifier every time it answers
  your requests with this scope, and identifiers for different scopes or requesters cannot be linked.
- `mask` says what to prove: `1` disclose the nationality (the 3-letter code of DG1); `2` age at least `min_age`
  (1–150; otherwise `min_age` is 0); `4` the document has not expired; `8` refuse any proof without fresh Active
  Authentication (see below). Age and expiry are proven, never disclosed: if they do not hold, no proof exists.
- `expires_at_ns` is when the request closes, at most 24 hours ahead (this tool: `--expires-in`, default 15 minutes).
- The answer is a random 63-bit request id. The registry draws a 32-byte nonce for it and binds any proof to the
  registry, the request id, the nonce, the scope, the requester, the expiry and the query, so a proof cannot be
  replayed against another request (protocol section 3).

**The link.** The holder's app needs the registry id and the request id: `ipp://request?c=<registry>&r=<request id>`
(protocol section 9), as a QR code or a link. It reads the request from the registry itself, with a certified call,
and shows it to the holder in plain words before anything is proven.

**`result(nat64) -> opt RequestResult`** (declared as a query; only the requester may read it)

- `status`: `Open` (no answer yet), `Verifying`, `Verified`, `Superseded`, `Expired`, `Failed` (five proofs were
  rejected; make a new request). A request is answered once; later proofs are refused.
- `verified`, once answered: `nullifier` (the document's identifier for your scope), `nationality` (if asked),
  `age_over` (the `min_age` proven, if asked), `expiry_checked`, `chip_auth`, `verified_at_ns`, `environment`.
- `chip_auth` says how much the proof shows about the chip: `aa_fresh` (the chip signed this request's challenge:
  someone held the passport now), `aa_skipped` (the document can do it, this proof did not), `none_unsupported` (the
  document has no Active Authentication: anyone with a copy of its chip data could have made the proof). Ask with
  mask bit 8 if only `aa_fresh` will do.
- `superseded_by`: a later `aa_fresh` proof of the same document in the same scope took the identifier over from this
  one, which was made at a lower level. Count the document once, under the newer request.
- `environment` is `"test"` on a registry installed in test mode, with synthetic trust anchors: **such a result is
  never a real verification**. This tool says so on every result. Only `"production"` is real.
- Results stay readable for 30 days after the request expires, then the registry deletes them.

This tool calls `result` as a replicated update call and checks its certificate, as it does for every call: a
query's answer is signed by one node only, and a requester acts on this one.

**What to check yourself:** the `environment`, the `chip_auth` level your use needs, and that you have not already
counted the `nullifier` for this scope (the registry refuses a second proof of one document in one scope, except a
takeover by `aa_fresh`, which marks the earlier result `Superseded`).

## The IC client

[`ipp_requester/`](ipp_requester), small on purpose, because no maintained Python agent fits: `ic-py` (last release
2022) neither uses the v3 call endpoint nor checks certificates.

| File | What |
|---|---|
| `agent.py` | Ed25519 identity (PKCS#8 PEM, as `openssl genpkey -algorithm ed25519` and dfx write it), its self-authenticating principal, request ids, signed envelopes, `POST /api/v3/canister/<id>/call` (polling `read_state` after a 202), and the certificate check: hash tree, delegation from the root key, the subnet's canister ranges, the BLS signature, and a certificate time within 5 minutes of the local clock |
| `bls.py` | The IC's BLS12-381 check (signature in G1, key in G2, hash to G1 by RFC 9380), on py_ecc's curve and pairing |
| `cbor.py`, `candid.py`, `principal.py` | Just the encodings these calls need |
| `registry.py` | `create_request`, `result`, `status`, typed |

The mainnet root key is built in; a local IC's comes from `canisters.json`, never from the network being checked.
Dependencies (`requirements.txt`, pinned with hashes): `cryptography` for Ed25519, `py-ecc` for the pairing,
`segno` for `--qr`.

Tests: `python -m unittest discover -s tests` (the interface specification's request id example, the RFC 9380
hash-to-curve vector, a real 2022 mainnet certificate with a delegation, and changed copies of it).
