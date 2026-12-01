# Requester demo: the whole flow, without a phone

A complete requester, small enough to read: a page for a made-up realm, **València**, that asks a passport holder for a
proof ("at least 18 years old", and "counts once"), and a **phone stand-in** that answers it with a made-up passport.

It is for **demos and screen recordings**, and for **integrators** who want to see the whole flow (create a request, show
the QR code, wait, check the result) running before they build their own: the server is [`sdk/js`](../../sdk/js) and the
page is [`sdk/widget`](../../sdk/widget), used as [INTEGRATING.md](../../docs/INTEGRATING.md) describes.

**It runs on a registry in test mode, with made-up passports.** The registry (a local IC from
[`canisters/scripts/deploy-local.sh`](../../canisters/scripts/deploy-local.sh)) trusts synthetic certificate authorities,
so its results say environment `"test"` and verify nothing about a real document; the demo's check accepts exactly that.
Nothing here leaves your machine, and nothing is on the IC mainnet.

## Run it

```
examples/requester-demo/demo.sh start
```

starts the local IC (default port 4960), deploys the registry on it, and starts the server on a free port. It prints:

```
Local IC (registry in test mode): http://127.0.0.1:4960/
Page:                             http://127.0.0.1:<port>/
Phone stand-in:  curl -X POST http://127.0.0.1:<port>/demo/answer
Stop:            examples/requester-demo/demo.sh stop
```

Open the page: the QR code is up. Then answer it as the phone would, on screen or off:

```
curl -X POST http://127.0.0.1:<port>/demo/answer       # the same: examples/requester-demo/demo.sh answer
```

The page turns to "Verified", and after a moment goes on to `VALENCIA_URL`. Press "Start again" (or reload) for a new
request. `demo.sh stop` ends both; `demo.sh restart` starts a new IC, on which the made-up passports have not answered
yet ([a passport counts once](#a-passport-counts-once)). The first start in a build folder fetches the pinned tools and
builds the canister (minutes, through the sandbox proxy, [`fetch-tools.sh`](../../canisters/scripts/fetch-tools.sh) and
[`build.sh`](../../canisters/scripts/build.sh)); a later start takes seconds. Wrap `demo.sh start` in your own queue if
you limit heavy builds.

| Setting (environment) | Default | |
|---|---|---|
| `IPP_BUILD` | `~/dev/ic-passport-proof-build/requester-demo` | The build folder: tools, wasm, the requester's key (`requester/requester.pem`, made here), logs. |
| `IPP_LOCAL_PORT` | `4960` | The local IC's gateway. If something else holds the port, `demo.sh` stops and says so; it never kills what it did not start. |
| `DEMO_PORT` | a free port | The server, on 127.0.0.1 only. |
| `VALENCIA_URL` | `http://localhost:8002/` | Where the page goes once verified. |
| `DEMO_SCOPE` | `valencia-membership` | The request's scope. |

Logs, in the build folder: `start.log` (what `start` printed), `deploy-local.log` (the IC), `server.log` (the server).

## The page

`http://127.0.0.1:<port>/`, in the monochrome of the phone app ([`docs/ui/`](../../docs/ui)), light or dark with the system.
It fills a 1477x831 window without a scrollbar (also 1280x720, and a 600 px side panel or a phone, where it shrinks to the
code and a headline). Loading it makes a new request, so a reload is "Start again". Query parameters:

| Parameter | |
|---|---|
| `?return=<url>` | Where to go once verified, instead of `VALENCIA_URL`. Only `http:` and `https:` addresses are taken; anything else is ignored. |
| `?hold=<seconds>` | How long "Verified" stays before the page goes on. Default 2.5; `0` goes at once. |
| `?theme=light` or `dark` | Instead of the system's. |

Example: `http://127.0.0.1:<port>/?return=http://37c7s-il777-77775-aaata-cai.localhost:8001/&hold=3`

## Hooks for a capture tool

| What | How |
|---|---|
| The QR code is up | `[data-demo-state="waiting"]` is on the page's root element (`<main class="page">`). |
| Verified | `[data-demo-state="verified"]` is there. The page goes on to the landing address `hold` seconds later. |
| Other states | `loading` (before the request exists), `expired`, `failed`, `error` (the server cannot be reached). |
| Answer the request | `POST /demo/answer`. It returns **after** the registry has accepted the proof (`submit_proof` answered `Ok`), with `{"ok": true, "requestId": "...", "status": "verified", "profile": "...", "chipAuth": "..."}` and the seconds each step took. Otherwise it returns HTTP 409 (or 500) and `{"ok": false, "error": "..."}`: no request is open, the registry refused the proof, or every made-up passport has answered already. |
| How fast the page follows | The server has the answer when the call returns, and the widget asks the server every second: `data-demo-state="verified"` is there within one second after `curl` returns. |

`POST /demo/answer?profile=ecdsa_noaa` (or `rsa_aa`) picks the made-up passport; without it the first one that has not
answered in this scope answers. `GET /demo/status` is what the widget polls: `{"status": "waiting" | "verified" |
"failed" | "expired", "requestId": "..."}`. Measured on a developer laptop, with a headless browser on the page: from the
`curl` call to `data-demo-state="verified"`, 4.2 s for the first passport (the call itself takes 3.4 s: 0.5 s to register
the document the first time, 1.7 s to prove, 0.3 s to submit) and 12.3 s for the second (its proof takes 10 s).

## A passport counts once

The registry gives each document one identifier per scope and refuses a second proof of it in that scope
([INTEGRATING.md](../../docs/INTEGRATING.md), "What to check"). The demo has **two** made-up passports (the two of
[`circuits/fixtures`](../../circuits/fixtures), the ones with registration proofs), so a scope takes two answers. The third
is refused, and the stand-in says why. To go on: `demo.sh restart` (a new IC), or start with another `DEMO_SCOPE`.

## How it works

Three parts: the page in the browser, `server.mjs` (the requester), and `phone.mjs` (the phone stand-in).

- **`server.mjs`** is the requester. On load the page asks it for a new request (`RegistryClient.createRequest`: scope,
  age 18, no nationality); the page hands the link to `<passport-proof-request>`, which polls `/demo/status`. The server
  asks the registry (a signed, certified call) and runs `checkResult` with environment `"test"` and chip level `"any"`
  (the made-up passports cannot show the chip), never taking the request from the browser.
- **`phone.mjs`** is the app's side, as the anonymous principal like the app: it reads the request, registers the made-up
  document with the committed registration proofs if the document tree lacks it, makes the request proof with
  [`circuits/scripts/prove-request`](../../circuits/scripts/prove-request) (the proof binds this request's nonce, so it
  cannot be committed), and calls `submit_proof`.
- The requester's key is an Ed25519 key made in the build folder, allowed on the registry through `IPP_REQUESTERS`; it is
  not an identity of yours.
- The server is bound to 127.0.0.1 and sets a restrictive content security policy. The endpoints can be called by any
  page the browser opens, which is harmless here (they make requests and answer them with made-up passports).

Files: `demo.sh` (start, stop, answer, test), `sandbox.sh`, `server.mjs`, `phone.mjs`, `index.html`, `demo.css`,
`demo.js`, `requester-principal.mjs` (the key's principal, for `IPP_REQUESTERS`), `test/e2e.test.mjs`.

## Sandboxes

Third-party code runs in the repository's sandboxes ([BRIEF.md](../../BRIEF.md) section 3), which `demo.sh` calls for you:

| What | In |
|---|---|
| The local IC and its build | [`canisters/sandbox.sh`](../../canisters/sandbox.sh) |
| `npm ci` and the SDK build | [`sdk/sandbox.sh`](../../sdk/sandbox.sh) |
| The server, the stand-in (nargo, bb, Python) and the test | [`sandbox.sh`](sandbox.sh) here: no network but the IC's port and the server's own |

The demo uses the packages `sdk/js` installed: `demo.sh` links `node_modules` here to `sdk/js/node_modules`. It needs
Node 20.19 or later, like the SDK.

## Test

```
examples/requester-demo/demo.sh test
```

starts a local IC of its own (port 4962, `IPP_TEST_PORT`), runs [`test/e2e.test.mjs`](test/e2e.test.mjs) against the server, and stops the IC.
It takes under a minute once the tools are built. The test IC writes the same `deploy-local/canisters.json` as the demo's; a
running demo has read it already and does not notice, and `demo.sh start` writes it again. The tests: the stand-in has nothing to answer before the page has a
request; the page's request turns verified when the stand-in answers it; a proof for another open request leaves the page's
waiting, and the third answer in a scope is refused. CI runs it in the `canisters` job
([`canisters.yml`](../../.github/workflows/canisters.yml)), after the canister tests, which built what it needs.
