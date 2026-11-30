# sdk: the requester side

What an app needs to ask a passport holder for a proof and to read the answer. How to integrate it, step by step:
[docs/INTEGRATING.md](../docs/INTEGRATING.md).

| Path | What |
|---|---|
| [js/](js) | `ic-passport-proof-requester` (a working name, not published): a TypeScript client on `@icp-sdk/core`. Create a request, build the link, render it as a QR code, wait for the result in a certified call, and check the result. |
| [widget/](widget/README.md) | `<passport-proof-request>`: a web component without dependencies that shows the QR code, the link, the countdown and the status. |
| [sandbox.sh](sandbox.sh) | Runs npm, and any third-party JavaScript, in a bubblewrap sandbox without the machine's secrets. |

## Build and test

npm and every package it installs run in the sandbox (`sandbox.sh`): home, SSH keys, tokens and `/run` hidden; only this
checkout's `sdk/` and the build folder `$IPP_SDK_BUILD` (default `~/dev/ic-passport-proof-build/sdk`) writable, and even
in `sdk/` not the sandbox script, `package.json`, `package-lock.json`, `.npmrc` and `scripts/`, which later run outside it.
**No network** unless you pass `--net`, which only the install and the integration test need; build and test run the
packages' code and get a loopback at most. With `--net` the sandbox still has a network of its own, empty (not the
machine's, which would give it X11 and the session bus): it reaches the npm registry through a proxy that refuses every
other host, and the integration test's local IC at `IPP_LOCAL_PORT`
([tools/sandbox-net/README.md](../tools/sandbox-net/README.md)). To update a dependency: `IPP_SDK_EDIT_MANIFEST=1 ../sandbox.sh --net npm install
--ignore-scripts --save-exact <package>@<version>`, and nothing else in that sandbox.

```
cd sdk/js
../sandbox.sh --net npm ci --ignore-scripts   # the lockfile is the source of truth; no install scripts
../sandbox.sh npm test                        # the unit tests, offline: registry.did, jsQR, a hostile node on 127.0.0.1
cd ../widget
CHROME_HOME=/opt/google/chrome CHROME=/opt/google/chrome/chrome ../sandbox.sh npm test   # headless Chrome, if you have one
```

The integration test needs a local IC with the registry in test mode (`canisters/scripts/deploy-local.sh` writes the
file it reads). It creates requests and reads them back; answering one takes a phone, so it stops at `Open`. The
sandbox reaches the gateway's port on this machine only if you name it, the `IPP_LOCAL_PORT` that `deploy-local.sh` was
started with (not the port in the file, which the canisters sandbox wrote):

```
cd sdk/js
IPP_LOCAL_PORT=<port> IPP_LOCAL_JSON=<build>/canister/deploy-local/canisters.json \
  IPP_SDK_IDENTITY=$IPP_SDK_BUILD/requester-test.pem ../sandbox.sh --net npm run test:integration
```

`IPP_SDK_IDENTITY` is a PEM key for the test requester, made if it does not exist; keep it in the build folder.

## Supply chain

`@icp-sdk/core` is the only runtime dependency, pinned to an exact version with its dependencies in `package-lock.json`
(sha512 integrity for every package). `scripts/check-lockfile.mjs` fails CI if a dependency is not pinned or a package in
the lockfile has no integrity hash or comes from anywhere but registry.npmjs.org. `.npmrc` turns install scripts off.
The QR encoder is our own (`js/src/qr.ts`), so it adds no dependency. The tests decode its output with an independent
decoder for every version and error correction level; `jsqr` is a development dependency, used only for that.

The packages are not published: `"private": true` keeps `npm publish` from working by accident. The maintainer picks the
final name and removes it. **Once it is published, none of this reaches an integrator's install**: `overrides`, the
lockfile and `.npmrc` apply to this checkout only, and npm resolves the dependencies of `@icp-sdk/core` again, within
their ranges, in the integrator's project (so the exact pin of `@icp-sdk/core` holds, and its dependencies do not). An
integrator who wants the same bytes pins them in their own lockfile; the maintainer can ship an `npm-shrinkwrap.json`,
which does travel with a package. `engines` asks for Node 20.19 or later, as `@noble/curves` does.
