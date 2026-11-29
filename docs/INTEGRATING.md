# Integrating: asking for a passport proof

This is for an app, a **requester**, that wants to know facts about a person from their passport: "older than 18",
"nationality is X", "document not expired", "one passport, one account". You create a request on the registry
canister, show the holder a QR code, and read what the holder's proof showed. You never see the passport.

> **Pre-release.** The registry is not deployed on the IC mainnet; everything here has been run against a local registry
> in test mode with synthetic passports. See [STATUS.md](STATUS.md). The registry is moving to a single Rust canister
> (today: a Basilisk registry and a Rust verifier) **with the same Candid API**, so nothing below changes for you,
> except the registry's canister id: keep it in your configuration, never in code.

The registry's interface is [`canisters/registry/registry.did`](../canisters/registry/registry.did), the protocol
[design/protocol.md](design/protocol.md). A requester uses four methods: `create_request`, `result`, and for
diagnosis `request_info` and `status`.

## Step by step

1. **Get an identity.** The registry knows you by your principal. Off the chain that is an Ed25519 key; on the chain it
   is your canister's id. The key is a secret: whoever holds it can read your results and ask in your name.
   ```
   openssl genpkey -algorithm ed25519 -out requester.pem && chmod 600 requester.pem
   ```
   `sdk/js` reads that file (`identityFromPem`) and gives you the principal (`client.requester`) to pass on.
2. **Ask the registry's operator to allow your principal.** Give them the principal text. A registry with the requester
   allowlist refuses `create_request` from any other principal. Only the operator can add you.
3. **Create a request.** Your own identity makes the call, so you become the request's requester.
   - `scope`: your label for what the proof is for (1 to 256 bytes). The holder sees it, and the identifier a passport
     gets is **per requester and scope**: the same passport gives the same identifier in the same scope, and
     identifiers of different scopes or requesters cannot be linked.
   - what to prove: `nationality` (the 3-letter code of DG1 is disclosed), `minAge` (1 to 150; the birth date stays
     hidden), `notExpired`, `requireFreshAa` (see the checks below). Age and expiry are proven, never disclosed: if they
     do not hold there is no proof.
   - an expiry, at most 24 hours ahead (default 15 minutes).
4. **Show it to the holder** as a QR code and a link: `ipp://request?c=<registry>&r=<request id>`. The holder's own
   camera app scans it and opens our app; a typed or pasted link works too. The [widget](#the-widget) does this.
5. **Wait for the answer**, by asking for the `result` now and then. It is `Open` until the holder's phone submits a
   proof the registry accepts, then `Verified`.
6. **Check the result** before you act on it. [What to check](#what-to-check-in-a-result-and-why) lists it, and
   `checkResult` in `sdk/js` does it.
7. **Act on it**, and keep what you need: the registry deletes the result 30 days after the request expired.

## Two setups

### An off-chain backend, with `sdk/js`

[`sdk/js`](../sdk/js) is a TypeScript client on `@icp-sdk/core` (the maintained successor of `@dfinity/agent`, same
code, the same repository). It runs in Node 20 or later, and in browsers. Every call is signed by your identity,
**replicated, and its certificate is checked against the network's root key**: `result` and `request_info` are declared
as queries, but a query answer is signed by one node only, and you act on this one. The IC mainnet's root key is built
in; for any other network pass `rootKey` from your own records, never from the network being asked.

```ts
import { readFileSync } from "node:fs";
import { RegistryClient, checkResult, identityFromPem, qrSvg } from "ic-passport-proof-requester";

const client = new RegistryClient({
  registry: process.env.IPP_REGISTRY!, // the registry canister id
  identity: identityFromPem(readFileSync("requester.pem", "utf8")),
  // host and rootKey: only for a network other than the IC mainnet
});

// The holder pressed "Prove I am an adult member".
const request = await client.createRequest({ scope: "club-membership", minAge: 18, notExpired: true, requireFreshAa: true, expiresInSeconds: 600 });
await db.saveRequest(userId, request); // requestId, scope and query: you need them again for the check
const page = { link: request.link, qr: qrSvg(request.link), expiresAtMs: Number(request.expiresAtNs / 1_000_000n) };

// Your status endpoint, which the widget (or your own page) asks every few seconds.
const result = await client.result(request.requestId);
const verdict = await checkResult(result, request, { environment: "production", chipAuth: "aa_fresh" }, nullifierStore);
if (verdict.ok) await db.makeMember(userId, verdict.facts.nullifier); // the nullifier is the passport's id in this scope
```

A script that can wait calls `client.waitForResult(request.requestId, { timeoutMs, pollMs, signal })` instead: it asks
until the request is answered, expired or failed. Tell your database nothing until `checkResult` says `ok`.

`checkResult` needs a place to remember which passports you already counted, your own:

```ts
class SqlNullifierStore implements NullifierStore {
  // CREATE TABLE nullifiers (scope TEXT, nullifier TEXT, request_id TEXT, PRIMARY KEY (scope, nullifier))
  async claim(scope: string, nullifier: string, requestId: bigint): Promise<bigint> {
    await db.run("INSERT INTO nullifiers VALUES (?, ?, ?) ON CONFLICT DO NOTHING", scope, nullifier, String(requestId));
    return BigInt((await db.get("SELECT request_id FROM nullifiers WHERE scope = ? AND nullifier = ?", scope, nullifier)).request_id);
  }
}
```

`MemoryNullifierStore` does it in memory, for tests. The request ids are 63-bit numbers: store them as text or `BIGINT`,
not as a JavaScript number.

**A browser app with its own identity.** `generateIdentity()` makes a key in the page; keep it with
`identity.toJSON()` (`Ed25519KeyIdentity.fromJSON` reads it back) in storage you trust. That key is then in the page
for everyone who can run it: fine for an app whose user is the requester (their own scope, their own results), wrong
for anything that decides about other people. That needs a backend.

### An IC canister backend

A canister is its own requester: its principal is its canister id, and the calls are ordinary inter-canister calls,
which are replicated, so there is no certificate to check. Ask the operator to allow the canister's id. The canister
takes the current time from the IC, so there is no clock to be wrong. Take the types from `registry.did`.

```rust
#[derive(CandidType, Deserialize)]
struct RequestSpec { scope: String, mask: u8, min_age: u8, expires_at_ns: u64 }

// mask: 1 nationality, 2 age (then min_age is 1..150, else 0), 4 not expired, 8 fresh Active Authentication.
async fn create_request(registry: Principal, scope: &str) -> Result<u64, String> {
    let spec = RequestSpec { scope: scope.into(), mask: 2 | 4 | 8, min_age: 18, expires_at_ns: ic_cdk::api::time() + 600_000_000_000 };
    let (answer,): (Result<u64, String>,) = ic_cdk::call(registry, "create_request", (spec,)).await.map_err(|e| format!("{e:?}"))?;
    answer
}
// result: ic_cdk::call(registry, "result", (request_id,)) answers (Option<RequestResult>,).
```

This sketch is not compiled in CI (the call API of `ic-cdk` differs between versions); the Candid types are what
counts. The canister does the same [checks](#what-to-check-in-a-result-and-why) in its own code. It pays the cycles of
its calls. Your frontend still shows the QR code: build the link with the registry's id and the request id, and render it
with the [widget](#the-widget), which reads its status from a query method of your canister.

## What to check in a result, and why

`checkResult` (`sdk/js`) does these in this order, and counts the passport only if all pass. If you do not use it, do all
of them:

| Check | Why |
|---|---|
| The result is for your request id, and its `status` is `Verified` | `Open` and `Verifying` have no answer yet; `Expired` and `Failed` (five proofs were rejected) never will: make a new request. |
| `status` is not `Superseded` | A later proof with `aa_fresh` of the same passport in the same scope took the identifier over from a proof made at a lower level. The older request is `Superseded` (`supersededBy` says which). Count the passport once, under the newer request: if you had counted the older, `checkResult` answers `already_counted` for the newer, and then you move your record. |
| `environment` is `"production"` (in the result and in `verified`) | A registry in test mode has synthetic trust anchors and answers `"test"`. **Such a result is never a real verification**; anyone can make one. Accept `"test"` only in a test. |
| `chip_auth` is `aa_fresh`, if it matters | `aa_fresh` means the chip signed a challenge made for this request: someone held the passport now. `aa_skipped` and `none_unsupported` mean a copy of the chip data (not a secret to whoever read the passport once) could have made the proof. Ask with `requireFreshAa` and check anyway. The price: a document without Active Authentication, or with an algorithm no circuit supports yet, can never answer `aa_fresh`. |
| What you asked for is in the answer: `nationality`, `age_over` at least your `minAge`, `expiry_checked` | The registry enforces it; a requester that acts on money or access checks anyway. |
| The `nullifier` is not already counted for this scope | The registry gives a passport one identifier per scope and refuses a second proof of it, except the takeover above. But you can have several requests in a scope, and you decide what "counted" means: one account per passport, one vote. Count it once, in your own store, and only after every other check passed. |

Two things the checks cannot do. **The decision is yours, on your backend**: the widget's status is for the holder's
eyes, never what grants anything. And the nullifier is an identifier of a person, even though it reveals nothing else:
treat it as personal data.

## Costs and limits

- **120 requests per minute per requester.** `create_request` answers `Err` beyond that.
- **Expiry at most 24 hours ahead**, measured on the registry's clock: with `expiresInSeconds` close to 86400, a client
  clock that runs ahead gets `Err`. Ten to fifteen minutes is plenty for a holder.
- **Results are deleted 30 days after the request expired.** `result` then answers nothing. Keep what you need.
- A scope is 1 to 256 bytes. A request takes five proof attempts, then it is `Failed`. Only the requester reads its result.
- **Your clock.** A signed call is valid for 5 minutes, and a certificate must be at most 5 minutes old: keep the
  server's clock synchronised.
- **Replicated calls are slower than queries** (seconds on the mainnet), and the registry spends cycles on every one.
  Poll every 3 seconds or less often, which is the SDK's default. The widget polls your backend, not the registry; if
  many holders wait at once, let the backend ask the registry once per request and answer the widgets from its own state.
- **Cycles.** The operator pays for verification: about 0.3 billion cycles (about US$0.0004) per answered request
  ([STATUS.md](STATUS.md)). An off-chain requester pays nothing; a canister requester pays the fee of its calls.

## The widget

[`sdk/widget`](../sdk/widget) is a web component without dependencies. It shows the QR code, the link as a button for
phones, the time left, and the status (waiting, verified, failed, expired), in black, white and gray, light and dark.
It works without the SDK: give it the link and somewhere to ask for the status.

```html
<script type="module" src="/passport-proof-request.js"></script> <!-- and qr.js next to it -->
<passport-proof-request link="ipp://request?c=<registry>&r=<id>" expires-at="2026-11-29T12:00:00Z"
                        status-url="/passport/status?r=<id>"></passport-proof-request>
```

`status-url` is a URL of **your own backend**: the widget GETs it every 3 seconds and expects
`{"status": "waiting" | "verified" | "failed" | "expired"}` (and optionally `"message"`, shown to the holder). Or give a
function: `el.source = async ({ signal }) => ({ status: "verified" })`; or set `el.status` yourself. It fires
`status-change` when the status changes. More in [sdk/widget/README.md](../sdk/widget/README.md).
