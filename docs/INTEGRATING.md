# Integrating: asking for a passport proof

This is for an app, a **requester**, that wants to know facts about a person from their passport: "older than 18",
"nationality is X", "document not expired", "one passport, one account". You create a request on the registry
canister, show the holder a QR code, and read what the holder's proof showed. You never see the passport.

> **Pre-release.** The registry runs on the IC mainnet as `p7rgz-myaaa-aaaac-qhraa-cai`, but it takes requests only
> from the requesters its controller has listed, and none is listed yet. Everything here has been run against a local
> registry with synthetic passports, and one real passport. See [STATUS.md](STATUS.md).
>
> The registry is a single Rust canister since 29 Nov 2026 (before: a Basilisk registry and a Rust verifier) **with
> the same Candid API**, so your calls do not change. **Your identifiers do, if the canister id changes**: a passport's
> identifier is derived from the registry's canister id, your principal and your scope (see
> [the scope](#step-by-step) below). Under a new registry id every passport gets a new identifier, so a passport you
> counted before can be counted again, and accounts made with the old identifiers cannot be matched with the new ones.
> Keep the registry's id in your configuration, keep your record of counted passports per registry, and ask the operator
> what the move does to the id.

The registry's interface is [`canisters/registry/registry.did`](../canisters/registry/registry.did), the protocol
[design/protocol.md](design/protocol.md). A requester uses four methods: `create_request`, `result`, and for
diagnosis `request_info` and `status`.

## Step by step

1. **Get an identity, and keep it.** The registry knows you by your principal. Off the chain that is an Ed25519 key; on
   the chain it is your canister's id. The key is a secret: whoever holds it can read your results and ask in your name.
   It is also a part of every identifier, so **replacing or losing it gives every passport a new identifier**: back it
   up before the first request, and know that a rotation means asking the holders to prove again and linking their
   accounts yourself.
   ```
   openssl genpkey -algorithm ed25519 -out requester.pem && chmod 600 requester.pem
   ```
   `sdk/js` reads that file (`identityFromPem`) and gives you the principal (`client.requester`) to pass on.
2. **Ask the registry's operator to allow your principal.** Give them the principal text. A registry with the requester
   allowlist refuses `create_request` from any other principal. Only the operator can add you, and if they remove you
   later, your open requests can no longer be answered (the registry refuses their proofs); the results already
   answered stay, and you can still read them.
3. **Create a request.** Your own identity makes the call, so you become the request's requester.
   - `scope`: your label for what the proof is for (1 to 256 bytes). The holder sees it. The identifier a passport gets
     is **per registry, requester and scope**: the same passport gives the same identifier with the same three, and
     identifiers of different registries, requesters or scopes cannot be linked.
   - what to prove: `nationality` (the 3-letter code of DG1 is disclosed), `minAge` (1 to 150; the birth date stays
     hidden), `notExpired`, `requireFreshAa` (see the checks below). Age and expiry are proven, never disclosed: if they
     do not hold there is no proof.
   - an expiry, at most 24 hours ahead (default 15 minutes).
   - optionally, a **return link** (`returnUrl`): where the app offers to send the holder after your request has been
     answered, so that someone who scanned the QR code on a screen, or opened the link from your mobile page, lands
     back on your service. It must be an `https://` link of at most 512 bytes in printable ASCII (a host in
     other scripts as punycode), with a host name (not an IP address), and **without a user name, a backslash or a `#fragment`**; the
     registry refuses anything else with the reason. The app shows its host on a button and opens it only after your
     answer has been verified, and only when the holder taps. **It proves nothing**: it is not part of what the proof
     binds, anyone can open a link, so arriving on it says nothing about the holder. Always ask the registry for the
     `result`, with your own records, as before (`returnUrl` also comes back in `request_info`). **Put no secret in it**: `request_info`
     shows the request, link included, to anyone who has the request id, and the request id is in the QR code. A link
     that carries a session token or a one-time code lets whoever scans the code, or reads it over the holder's shoulder,
     use it.
4. **Show it to the holder** as a QR code and a link: `ipp://request?c=<registry>&r=<request id>`. The holder's own
   camera app scans it and opens our app; a typed or pasted link works too. The [widget](#the-widget) does this. The
   app answers only the registries its build lists (`KnownRegistries.kt`): a link to any other canister is refused on the
   phone, before anything is sent. A debug build pointed at a local replica takes the registry from the link.
5. **Wait for the answer**, by asking for the `result` now and then. It is `Open` until the holder's phone submits a
   proof the registry accepts, then `Verified`.
6. **Check the result** before you act on it. [What to check](#what-to-check-in-a-result-and-why) lists it, and
   `checkResult` in `sdk/js` does it.
7. **Act on it**, and keep what you need: the registry deletes the result 30 days after the request expired.

## Two setups

### An off-chain backend, with `sdk/js`

[`sdk/js`](../sdk/js) is a TypeScript client on `@icp-sdk/core` (the maintained successor of `@dfinity/agent`, same
code, the same repository). It runs in Node 20.19 or later, and in browsers. Every call is signed by your identity,
**replicated, and its certificate is checked against the network's root key**: `result` and `request_info` are declared
as queries, but a query answer is signed by one node only, and you act on this one. The IC mainnet's root key is built
in; for any other network pass `rootKey` from your own records, never from the network being asked.

```ts
import { readFileSync } from "node:fs";
import { MAINNET_REGISTRY, RegistryClient, acceptTakeover, checkResult, identityFromPem, qrSvg } from "ic-passport-proof-requester";

const client = new RegistryClient({
  registry: MAINNET_REGISTRY, // or your own registry's canister id (OWN_DEPLOYMENT.md)
  identity: identityFromPem(readFileSync("requester.pem", "utf8")),
  // host and rootKey: only for a network other than the IC mainnet
});

// 1. The signed-in user pressed "Prove I am an adult member". Make the request, and tie it to their session.
app.post("/passport/start", async (req, res) => {
  const request = await client.createRequest({ scope: "club-membership", minAge: 18, notExpired: true, requireFreshAa: true, expiresInSeconds: 600, returnUrl: "https://club.example/membership" });
  await db.saveOpenRequest(req.session.userId, request); // registry, requestId, scope and query: you need them for the check
  res.json({ link: request.link, qr: qrSvg(request.link), expiresAtMs: Number(request.expiresAtNs / 1_000_000n) });
});

// 2. The widget asks this every few seconds. The request is the one in YOUR database for the signed-in user:
//    never an id that the browser sends, or one user could be credited with another's proof.
app.get("/passport/status", async (req, res) => {
  const request = await db.openRequestOf(req.session.userId);
  const result = await client.result(request.requestId);
  const verdict = await checkResult(result, request, { environment: "production", chipAuth: "aa_fresh" }, nullifierStore);
  // checkResult says ok for this request every time it is asked, so this runs on every poll: it must be safe to repeat.
  if (verdict.ok) await db.markMember(req.session.userId, verdict.facts.nullifier); // a flag, in an upsert; never a counter
  res.json({ status: verdict.ok ? "verified" : result?.status === "Open" || result?.status === "Verifying" ? "waiting" : result?.status === "Expired" ? "expired" : "failed" });
});
```

A script that can wait calls `client.waitForResult(request.requestId, { timeoutMs, pollMs, signal })` instead: it asks
until the request is answered, expired or failed. Tell your database nothing until `checkResult` says `ok`. Always keep
the record of which user each request was made for (`saveOpenRequest` above). `client.expectedRequest(requestId)` does
not replace it: for a request you already know is this user's, it rebuilds the registry, scope and query from the
registry's certified `request_info`, in the form `checkResult` takes. It is `undefined` for another requester's request,
but a request id from the browser is still some request of yours, and it proves nothing about this user.

`checkResult` needs a place to remember which passports you already counted, your own:

```ts
class SqlNullifierStore implements NullifierStore {
  // CREATE TABLE counted (registry TEXT, scope TEXT, nullifier TEXT, request_id TEXT, PRIMARY KEY (registry, scope, nullifier))
  async claim({ registry, scope, nullifier }: CountedIn, requestId: bigint): Promise<bigint> {
    await db.run("INSERT INTO counted VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", registry, scope, nullifier, String(requestId));
    const row = await db.get("SELECT request_id FROM counted WHERE registry = ? AND scope = ? AND nullifier = ?", registry, scope, nullifier);
    return BigInt(row.request_id);
  }
  // Only for a takeover (below): points the row at the newer request, if the older one still holds it.
  async reassign({ registry, scope, nullifier }: CountedIn, from: bigint, to: bigint): Promise<boolean> {
    await db.run("UPDATE counted SET request_id = ? WHERE registry = ? AND scope = ? AND nullifier = ? AND request_id = ?", String(to), registry, scope, nullifier, String(from));
    const row = await db.get("SELECT request_id FROM counted WHERE registry = ? AND scope = ? AND nullifier = ?", registry, scope, nullifier);
    return row !== undefined && BigInt(row.request_id) === to; // also true if it was moved already: a retry is safe
  }
}
```

`MemoryNullifierStore` does it in memory, for tests. The request ids are 63-bit numbers: store them as text or `BIGINT`,
not as a JavaScript number. `checkResult` takes the registry from the request you give it and throws if it is not a canister
id in its canonical text (as `createRequest` returns it): a request you built by hand, with the registry in capitals or
without its dashes, would otherwise be a second key for the same registry, and one passport could be counted twice.

**A takeover.** If you counted a passport under a request without fresh Active Authentication, and the holder later
proves it again with `aa_fresh` in the same scope, the registry takes the identifier over: the older request becomes
`Superseded`, and `checkResult` answers `already_counted` for the newer one, with `countedBy` the older. To count the
passport once, under the newer request, **check what the registry says before you move your record**, and move two
records, not one: your account record, and the row of your `NullifierStore`. `acceptTakeover` does the check and the
second; if you leave the store alone, the newer request keeps answering `already_counted`.

```ts
// Only for the same user: if your records say that the older request was made for another user, it is another account's
// passport and this is a second account for it: leave the verdict as it is.
if (!verdict.ok && verdict.reason === "already_counted" && (await db.isRequestOf(req.session.userId, verdict.countedBy!))) {
  const older = await client.result(verdict.countedBy!); // certified, like every call
  if (await acceptTakeover(verdict, older, request, nullifierStore)) {
    // The older request is Superseded, by this one, and the store counts the passport under this one now.
    // Move your own record of the user from the older request to this one (an upsert: it may run again), then ask checkResult again.
  }
}
```

`acceptTakeover` returns `false`, and changes nothing, unless `older` says `Superseded` by this request (`isTakeover`, which
you can also call alone).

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
struct RequestSpec { scope: String, mask: u8, min_age: u8, expires_at_ns: u64, return_url: Option<String> }

// mask: 1 nationality, 2 age (then min_age is 1..150, else 0), 4 not expired, 8 fresh Active Authentication.
async fn create_request(registry: Principal, scope: &str) -> Result<u64, String> {
    let spec = RequestSpec { scope: scope.into(), mask: 2 | 4 | 8, min_age: 18, expires_at_ns: ic_cdk::api::time() + 600_000_000_000, return_url: None };
    let (answer,): (Result<u64, String>,) = ic_cdk::call(registry, "create_request", (spec,)).await.map_err(|e| format!("{e:?}"))?;
    answer
}
// result: ic_cdk::call(registry, "result", (request_id,)) answers (Option<RequestResult>,).
```

This sketch is not compiled in CI (the call API of `ic-cdk` differs between versions); the Candid types are what
counts. The canister does the same [checks](#what-to-check-in-a-result-and-why) in its own code, and finds the request
from its own state for the caller (the user's principal), as the Node example does from the session. It pays the cycles of
its calls. Your frontend still shows the QR code: build the link with the registry's id and the request id, and render it
with the [widget](#the-widget), which reads its status from a query method of your canister that takes no request id
from the caller either.

## What to check in a result, and why

`checkResult` (`sdk/js`) does these in this order, and counts the passport only if all pass. If you do not use it, do all
of them:

| Check | Why |
|---|---|
| The result is for your request id, and its `status` is `Verified` | `Open` and `Verifying` have no answer yet; `Expired` and `Failed` (five proofs were rejected) never will: make a new request. |
| `status` is not `Superseded`, and a `Verified` result has no `supersededBy` | A later proof with `aa_fresh` of the same passport in the same scope took the identifier over from a proof made at a lower level. The older request is `Superseded` (`supersededBy` says which). Count the passport once, under the newer request (see the takeover above). |
| `environment` is `"production"` (in the result and in `verified`) | A registry in test mode has synthetic trust anchors and answers `"test"`. **Such a result is never a real verification**; anyone can make one. Accept `"test"` only in a test. `checkResult` takes the environment and the chip level as exact values and throws on anything else, so a typo cannot loosen the check. |
| `chip_auth` is `aa_fresh`, if it matters | `aa_fresh` means the chip signed a challenge made for this request: someone held the passport now. `aa_skipped` and `none_unsupported` mean a copy of the chip data (not a secret to whoever read the passport once) could have made the proof. Ask with `requireFreshAa` and check anyway. The price: a document without Active Authentication, or with an algorithm no circuit supports yet, can never answer `aa_fresh`. |
| What you asked for is in the answer: `nationality`, `age_over` at least your `minAge`, `expiry_checked` | The registry enforces it; a requester that acts on money or access checks anyway. |
| The `nullifier` is not already counted for this registry and scope | The registry gives a passport one identifier per scope and refuses a second proof of it, except the takeover above. But you can have several requests in a scope, and you decide what "counted" means: one account per passport, one vote. Count it once, in your own store, and only after every other check passed. Two different requests with one passport cannot both pass; the same request passes every time it is asked. |

Three things the checks cannot do. **The decision is yours, on your backend**: the widget's status is for the holder's
eyes, never what grants anything. **Take the request from your own records of who asked** (their session), never from an
id the browser sends: `checkResult` says `ok` for the same request every time, so an endpoint that takes the id from a
URL credits whoever polls it with that request's proof, and one that adds a vote on every `ok` counts it on every poll.
What you do on `ok` must be safe to repeat. And the nullifier is an identifier of a person, even though it reveals
nothing else: treat it as personal data.

## Costs and limits

- **120 requests per minute per requester.** `create_request` answers `Err` beyond that.
- **Expiry at most 24 hours ahead**, measured on the network's clock. The SDK learns that clock before its first call
  and uses it, so the machine's clock does not matter to it; any other client must keep its clock synchronised, or
  an expiry close to 86400 seconds gets `Err`. Ten to fifteen minutes is plenty for a holder.
- **Results are deleted 30 days after the request expired.** `result` then answers nothing. Keep what you need.
- A scope is 1 to 256 bytes, a return link at most 512: a request with a full-length link takes about twice the room in
  the registry's memory (it is kept until 30 days after the request expired). A request takes five proof attempts, then it is `Failed`. Only the requester reads its result.
- **Replicated calls are slower than queries** (seconds on the mainnet), and the registry spends cycles on every one.
  Poll every 3 seconds or less often, which is the SDK's default. The widget polls your backend, not the registry; if
  many holders wait at once, let the backend ask the registry once per request and answer the widgets from its own state.
- **Cycles.** The operator pays for verification: about 0.3 billion cycles (about US$0.0004) per answered request
  ([STATUS.md](STATUS.md)). An off-chain requester pays nothing; a canister requester pays the fee of its calls.

## The widget

[`sdk/widget`](../sdk/widget) is a web component without dependencies. It shows the QR code, the link as a button for
phones, the time left, and the status (waiting, verified, failed, expired), in the black, white and gray of the phone
app, light and dark. It works without the SDK: give it the link and somewhere to ask for the status.

```html
<script type="module" src="/passport-proof-request.js"></script> <!-- and qr.js next to it -->
<passport-proof-request link="ipp://request?c=<registry>&r=<id>" expires-at="2026-11-29T12:00:00Z"
                        status-url="/passport/status"></passport-proof-request>
```

`status-url` is a URL of **your own backend**, which knows the signed-in user's request (the example above): the widget
GETs it every 3 seconds and expects `{"status": "waiting" | "verified" | "failed" | "expired"}` (and optionally
`"message"`, shown to the holder as text). Do not put the request id in it for the backend to trust. Or give a function:
`el.source = async ({ signal }) => ({ status: "verified" })`; or set `el.status` yourself. It fires `status-change` when
the status changes. More in [sdk/widget/README.md](../sdk/widget/README.md).

To try a requester without a phone, on a local IC: `deploy-test-registry` deploys the registry in test mode and `answer`
answers a request with a made-up passport ([examples/local-demo](../examples/local-demo/README.md)).
