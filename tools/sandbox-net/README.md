# Sandboxes

Third-party build code (Gradle, AGP and their plugins, cargo, npm, pip, nargo, bb, and everything they download) runs on
a developer's machine inside `bwrap` (bubblewrap), so that it cannot reach that machine's secrets (BRIEF.md section 3).
This folder is the network part of it. CI does not use the sandboxes: the runner is a throwaway machine.

| Sandbox | For | Build folder | Allow-list ([hosts/](hosts)) |
|---|---|---|---|
| [`app/tools/sandbox.sh`](../../app/tools/sandbox.sh) | Gradle, the app's build and tests | `B` | `app.txt` |
| [`app/prover-native/sandbox.sh`](../../app/prover-native/sandbox.sh) | the native prover: C++ sources, cargo | `B` | `prover-native.txt` |
| [`canisters/sandbox.sh`](../../canisters/sandbox.sh) | cargo, the canister's tests, the prover, dfx | `IPP_BUILD` | `canisters.txt` |
| [`circuits/sandbox.sh`](../../circuits/sandbox.sh) | nargo, bb, cargo, pip | `B` | `circuits.txt` |
| [`sdk/sandbox.sh`](../../sdk/sandbox.sh) | npm and the SDK's tests; no network without `--net` | `IPP_SDK_BUILD` | `sdk.txt` |
| [`tools/csca-update/sandbox.sh`](../csca-update/sandbox.sh) | pip, the tests, the master-list downloads | `CSCA_BUILD` | `csca-update.txt` |

## What is hidden

- The home directory (SSH keys, the GitHub token, identities, `~/.config`), `/run` (SSH and GPG agents, pcscd), `/tmp`
  and the devices: the sandbox sees system directories read-only, the toolchains read-only, its build folder, and
  (read-write or read-only, per script) the checkout. `IPP_WITH_PCSCD=1` shows `/run/pcscd` and nothing else of `/run`,
  for the hardware-key deployment.
- The environment: `--clearenv`, then only what the script sets.
- **This machine's network.** The sandbox has a network namespace of its own, with a loopback and nothing else
  (`--unshare-net`). With the machine's namespace (`--share-net`) the sandbox would also see its *abstract* unix sockets,
  which no file permission covers: the X server (keyboard and screen; `xhost` often lets the local user in) and the
  session bus (keyring, same-user authentication). A reviewer connected to both from a sandbox that shared the network.
  Now neither is there, and there is no route out.

## How the sandbox reaches the internet

Only through a proxy that refuses every host that is not on its allow-list. No download goes any other way.

```
 sandbox (own network)                       a private folder of unix sockets                  this machine
 tool --HTTPS_PROXY=127.0.0.1:3128--> bridge ----------- proxy.sock ----------------> proxy --> the allow-listed host
                                      (sandbox_net.py bridge)                         (sandbox_net.py proxy)
```

- `sandbox_net.py proxy` runs on this machine, started by the sandbox script, and ends with the sandbox (it is a child of
  the script's process, which becomes `bwrap`; it notices when that process ends, and removes the folder). It listens on a
  unix socket in a private temporary folder (mode 700) that the script binds into the sandbox as `/run/ipp-net`.
  It is Python 3's standard library only, about 300 lines, and no third-party code.
- `sandbox_net.py bridge` runs in the sandbox, in front of the command, and listens on `127.0.0.1:3128`, which it
  forwards to that socket. The tools find it through `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy`,
  `CARGO_HTTP_PROXY`, `npm_config_proxy`, `npm_config_https_proxy` and `PIP_PROXY` (`NO_PROXY` keeps `127.0.0.1` direct,
  for the servers that tests start). Gradle gets `systemProp.https.proxyHost` from `$GRADLE_USER_HOME/gradle.properties`,
  which `app/tools/sandbox.sh` writes at every start.
- The proxy accepts two kinds of request and refuses the rest. `CONNECT host:443`: it tunnels the bytes and never looks
  inside (no MITM, no certificate of ours; TLS runs between the tool and the server). `GET http://host/...` on port 80:
  forwarded, with `Connection: close`, so that one connection is one request to one host. Both only for a host of the
  allow-list, and only on 443 or 80 respectively. A refusal answers 403 and logs one line naming the host:
  `sandbox-net: REFUSED https://example.com:443: it is not on this sandbox's allow-list`.
- The proxy connects only to public addresses. A name on the list that resolves to this machine or to a private network
  (an attacker's DNS, a rebinding) is refused, so the allow-list cannot be used to reach `127.0.0.1` or the LAN.
- No DNS in the sandbox: tools that use a proxy send the host name in the CONNECT, and the proxy resolves it here.

**A local IC and published ports.** A local IC on this machine's `127.0.0.1` is not reachable from the sandbox's own
network, so the script bridges the ports it is told about, in both directions:

- `--reach PORT`: the sandbox's `127.0.0.1:PORT` leads to this machine's `127.0.0.1:PORT`. `canisters/sandbox.sh` reaches
  the port of `IPP_NETWORK=http://127.0.0.1:<port>` (or `localhost`) and `sdk/sandbox.sh --net` the one of the gateway
  in `$IPP_LOCAL_JSON`. Nothing else on this machine is reachable.
- `--publish [BIND:]PORT`: a port opens on this machine (on `BIND`, default `127.0.0.1`), which leads to the sandbox's
  `127.0.0.1:PORT`. `canisters/sandbox.sh` publishes `IPP_LOCAL_PORT` on `IPP_LOCAL_BIND`, so a phone (`adb reverse`), an
  emulator or the browser reaches `deploy-local.sh`'s gateway as before. Inside, the gateway always binds `127.0.0.1`.
  Because the sandbox cannot open a port on this machine by itself, **`deploy-local.sh` needs `IPP_LOCAL_PORT` in the
  sandbox**; without the sandbox it still defaults to any free port.

**bb and its SRS.** bb downloads the SRS it proves with from `http://crs.aztec-labs.com`, with a client of its own that
ignores proxies. In a sandbox it must find the pinned SRS in `~/.bb-crs` before it runs: `canisters/scripts/fetch-tools.sh`
puts it there in the canisters sandbox (it runs `app/prover-native/srs.sh`, which checks the sha256), and in the circuits
sandbox you run `circuits/sandbox.sh bash -c 'app/prover-native/srs.sh $HOME/.bb-crs'` once (see `circuits/README.md`).

## Adding a host

A build that needs a host the list lacks fails with a refusal in its output. Decide whether the build should need it
(a dependency from a new registry is a supply-chain decision, not a firewall detail), then add one line to the sandbox's
file in [hosts/](hosts):

```
github.com                       # https (CONNECT, port 443), this host only
*.icp0.io                        # every subdomain, not icp0.io itself
http://cert.polisen.se           # plain http, port 80 (a source that offers nothing else)
```

To find everything a new step needs at once, run it once with `IPP_NET_DISCOVER=1` (every host is allowed) and
`IPP_NET_LOG=/path/to/file` (every decision is appended there, on this machine; refusals also go to the terminal), and
read the hosts of the `allowed` lines. Never leave `IPP_NET_DISCOVER=1` set: the script says so on every run. Then
write the hosts into the list, run without it, and keep the list as small as the step allows. `test_sandbox_net.py`
checks that the lists parse, that each sandbox names one, and that `csca-update.txt` covers every URL of
`tools/csca-update/sources.json`.

## Checking a sandbox

```
tools/sandbox-net/check.sh github.com canisters/sandbox.sh            # <allowed host> <sandbox command>
tools/sandbox-net/check.sh registry.npmjs.org sdk/sandbox.sh --net
tools/sandbox-net/check.sh - sdk/sandbox.sh                           # no network at all
python3 -m unittest discover -s tools/sandbox-net                    # the proxy, the allow-lists
```

`check.sh` runs `selftest.py` inside the sandbox: it tries to connect to every X11 and dbus abstract socket that is open
on this machine (a connection only; nothing is sent), to an address on the internet, and asks the proxy to tunnel to the
allowed host and to refuse another. The unit tests run in CI (`.github/workflows/sandbox-net.yml`); the `bwrap` checks
need a machine that lets unprivileged users create namespaces, so they run on the developer's machine.

## Not covered

- An allowed host receives whatever the sandbox sends it. The sandbox holds no secret; its build folder and the checkout
  do not leave it for a host that is not on the list, but they can for one that is (GitHub, for example).
- `circuits/sandbox.sh`, `app/tools/sandbox.sh` and `canisters/sandbox.sh` bind the checkout (or `canisters/` and
  `circuits/`) read-write, so sandboxed code can rewrite a script there that you later run outside the sandbox. Only
  this folder and the sandbox script itself are mounted read-only on top, because the proxy and its allow-lists run on
  this machine. `sdk/sandbox.sh` protects its own scripts too.
