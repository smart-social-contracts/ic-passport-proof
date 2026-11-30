#!/usr/bin/env bash
# Run a command with third-party build code fenced off from this machine's secrets (BRIEF.md section 3).
# Derived from spikes/canister-verify/sandbox.sh.
#   Visible:   system dirs read-only; the repository read-only, except canisters/ and circuits/ (the end-to-end
#              test's prover writes circuits/target and Prover.toml files, both ignored by git); the build folder
#              $IPP_BUILD read-write; the Rust toolchains read-only.
#   Hidden:    the rest of /home (ssh keys, gh token, identities, ~/.config), /run (ssh/gpg agents, pcscd), /tmp, and the
#              host's network: the sandbox has its own, empty one (no abstract unix sockets of this machine: X11, the
#              session bus). IPP_WITH_PCSCD=1 (deploy-hardware-key.sh) shows /run/pcscd only, so dfx can reach a hardware key.
#   Network:   only through the allow-listing proxy of tools/sandbox-net (hosts/canisters.txt: crates, GitHub releases,
#              the SRS, the IC's boundary nodes). A local IC at IPP_NETWORK=http://127.0.0.1:<port> is reached at that
#              port; IPP_LOCAL_PORT (deploy-local.sh's gateway, which
#              binds 127.0.0.1 in here) is opened on this machine, on IPP_LOCAL_BIND.
#   IPP_BUILD=/path/to/build-dir canisters/sandbox.sh <command...>
# In CI (CI=true) the runner is already a throwaway machine, so this runs the command directly.
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"
R="$(cd "$S/.." && pwd)"
B="${IPP_BUILD:-$HOME/dev/ic-passport-proof-build/canister}"
if [ "${CI:-}" = "true" ] || [ "${IPP_NO_SANDBOX:-}" = "1" ]; then
  cd "$S" && exec "$@"
fi
U="${SANDBOX_USER_HOME:-$HOME}"
mkdir -p "$B/home"
net=()
if [[ "${IPP_NETWORK:-}" =~ ^http://(127\.0\.0\.1|localhost):([0-9]+)/?$ ]]; then net+=(--reach "${BASH_REMATCH[2]}"); fi
if [ -n "${IPP_LOCAL_PORT:-}" ]; then net+=(--publish "${IPP_LOCAL_BIND:-127.0.0.1}:$IPP_LOCAL_PORT"); fi
. "$R/tools/sandbox-net/net.sh"
net_start canisters "${net[@]}"
exec bwrap \
  --ro-bind /usr /usr --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/sbin /sbin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --ro-bind /sys /sys \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  --tmpfs /home \
  --bind "$B" "$B" --ro-bind "$R" "$R" --bind "$S" "$S" --bind "$R/circuits" "$R/circuits" \
  --ro-bind "$U/.rustup" "$U/.rustup" --ro-bind "$U/.cargo/bin" "$U/.cargo/bin" \
  --unshare-all --hostname ipp-build --die-with-parent --new-session \
  --clearenv \
  "${NET_BWRAP[@]}" \
  --setenv HOME "$B/home" --setenv USER builder --setenv LANG C.UTF-8 --setenv TERM dumb \
  --setenv PATH "$B/home/bin:$U/.cargo/bin:/usr/bin:/bin" \
  --setenv RUSTUP_HOME "$U/.rustup" --setenv CARGO_HOME "$B/home/.cargo" \
  --setenv CARGO_TARGET_DIR "$B/target" --setenv IPP_BUILD "$B" --setenv CI_SANDBOX 1 \
  ${IPP_MEASUREMENTS:+--setenv IPP_MEASUREMENTS "$IPP_MEASUREMENTS"} \
  ${IPP_NO_PROVER:+--setenv IPP_NO_PROVER "$IPP_NO_PROVER"} \
  ${IPP_FILES_DIR:+--setenv IPP_FILES_DIR "$IPP_FILES_DIR"} \
  ${IPP_LOCAL_PORT:+--setenv IPP_LOCAL_PORT "$IPP_LOCAL_PORT"} \
  --setenv IPP_LOCAL_BIND 127.0.0.1 \
  ${IPP_LOCAL_FOREVER:+--setenv IPP_LOCAL_FOREVER "$IPP_LOCAL_FOREVER"} \
  ${IPP_CSCA_PROPOSAL:+--setenv IPP_CSCA_PROPOSAL "$IPP_CSCA_PROPOSAL"} \
  ${IPP_VK_DIR:+--setenv IPP_VK_DIR "$IPP_VK_DIR"} \
  ${IPP_REQUESTERS:+--setenv IPP_REQUESTERS "$IPP_REQUESTERS"} \
  ${IPP_WITH_DFX:+--setenv IPP_WITH_DFX "$IPP_WITH_DFX"} \
  ${IPP_NETWORK:+--setenv IPP_NETWORK "$IPP_NETWORK"} \
  ${IPP_FINAL_CONTROLLER:+--setenv IPP_FINAL_CONTROLLER "$IPP_FINAL_CONTROLLER"} \
  ${IPP_DEPLOY_DIR:+--setenv IPP_DEPLOY_DIR "$IPP_DEPLOY_DIR"} \
  ${IPP_WASM:+--setenv IPP_WASM "$IPP_WASM"} \
  ${IPP_TEST_MODE:+--setenv IPP_TEST_MODE "$IPP_TEST_MODE"} \
  ${IPP_CANISTER_ID:+--setenv IPP_CANISTER_ID "$IPP_CANISTER_ID"} \
  ${IPP_CYCLES:+--setenv IPP_CYCLES "$IPP_CYCLES"} \
  ${IPP_EXPECT_CSCA_ROOT:+--setenv IPP_EXPECT_CSCA_ROOT "$IPP_EXPECT_CSCA_ROOT"} \
  ${IPP_HSM_KEY_ID:+--setenv IPP_HSM_KEY_ID "$IPP_HSM_KEY_ID"} \
  ${IPP_HSM_LIB:+--setenv IPP_HSM_LIB "$IPP_HSM_LIB"} \
  ${IPP_CONVERT_ICP:+--setenv IPP_CONVERT_ICP "$IPP_CONVERT_ICP"} \
  ${DFX_HSM_PIN:+--setenv DFX_HSM_PIN "$DFX_HSM_PIN"} \
  ${IPP_WITH_PCSCD:+--bind /run/pcscd /run/pcscd} \
  --chdir "$S" \
  "${NET_INIT[@]}" "$@"
