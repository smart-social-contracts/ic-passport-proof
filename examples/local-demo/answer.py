#!/usr/bin/env python3
"""Answers an open request of a registry the way the phone would, with a made-up passport.

It registers the passport's document for that request if the registry's document tree lacks it, makes the request proof
with circuits/scripts/prove-request (nargo and bb on PATH), and submits it. Every call to the registry is made by the
anonymous principal, like the phone's, through dfx (in a configuration of its own under $IPP_BUILD/answer). Exit 0 once the
registry has accepted the proof (submit_proof answered Ok), else exit 1 with the reason.

Run it through the `answer` script next to this file, which puts it in canisters/sandbox.sh.
"""
import argparse
import base64
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import zlib

REPO = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = REPO / "circuits" / "fixtures"
PROVER = REPO / "circuits" / "scripts" / "prove-request"
# The synthetic passports that have registration proofs in circuits/fixtures (scenario.FIXTURE_PROFILES): only these two
# can be registered here. The other profiles of tools/synthetic-passport have no committed proofs.
PROFILES = ("rsa_aa", "ecdsa_noaa")


class Refused(Exception):
    """The answer cannot be made, or the registry turned it away. The message is the reason."""


def principal_bytes(text):
    """The bytes of a principal in text form: base32 of a 4-byte CRC32 and the bytes."""
    digits = text.replace("-", "").upper()
    raw = base64.b32decode(digits + "=" * (-len(digits) % 8))
    if zlib.crc32(raw[4:]) != int.from_bytes(raw[:4], "big"):
        raise Refused(f"{text} is not a principal")
    return raw[4:]


def blob(data):
    """A Candid text literal of bytes."""
    return 'blob "' + "".join(f"\\{byte:02x}" for byte in data) + '"'


class Registry:
    """The registry's methods as the anonymous principal, with dfx: replicated calls, so that every answer is certified."""

    def __init__(self, network, canister, work):
        self.network, self.canister, self.work = network, canister, work
        config = work / "dfx" / ".config" / "dfx"
        config.mkdir(parents=True, exist_ok=True)
        if not (config / "config.json").exists():
            (config / "config.json").write_text('{"telemetry":"off"}')  # dfx's one write under the home otherwise
        # dfx keeps its own configuration here, so it never reads or writes the identities of whoever runs this
        self.env = dict(os.environ, DFX_CONFIG_ROOT=str(work / "dfx"), DFX_CACHE_ROOT=str(work / "dfx"))

    def call(self, method, argument):
        """The reply of `method(argument)` (Candid text for the argument) as JSON."""
        with tempfile.NamedTemporaryFile("w", dir=self.work, suffix=".did") as file:
            file.write(argument)
            file.flush()
            done = subprocess.run(
                ["dfx", "canister", "call", "--network", self.network, "--identity", "anonymous", "--update", "--output", "json",
                 "--argument-file", file.name, self.canister, method],
                cwd=self.work, env=self.env, capture_output=True, text=True,
            )
        if done.returncode != 0:
            raise Refused(f"{method}: {failure(done.stderr) or f'dfx exited with {done.returncode}'}")
        return json_value(done.stdout, method)


def failure(stderr):
    """Why a call failed, from dfx's message: the registry's own reason when it turned the call away."""
    lines = stderr.strip().splitlines()
    for line in lines:
        trapped = re.search(r"with message: '(.*)'\.?$", line)
        if trapped:
            return trapped.group(1)
        if "reject message" in line:
            return line.split("reject message", 1)[1].strip()
    return lines[-1] if lines else ""


def json_value(text, what):
    """The first JSON value that starts a line of dfx's output (dfx may print warnings around it)."""
    lines = text.splitlines(keepends=True)
    for number, line in enumerate(lines):
        if line.lstrip()[:1] in ("{", "["):
            try:
                return json.JSONDecoder().raw_decode("".join(lines[number:]).lstrip())[0]
            except ValueError:
                pass
    raise Refused(f"{what}: no JSON in dfx's output: {text.strip()[:300]}")


def hexed(numbers):
    return bytes(numbers).hex()


def register(registry, request_id, profile):
    """Adds the passport's document to the registry's document tree with the committed registration proofs, unless it is there."""
    manifest = json.loads((FIXTURES / f"{profile}.json").read_text())
    if manifest["leaf"] in [hexed(leaf) for leaf in registry.call("leaves", "(0 : nat64, 8192 : nat32)")]:
        return False
    proofs = "; ".join(
        f'record {{ circuit_id = "{p["circuit_id"]}"; proof = {blob((FIXTURES / p["proof"]).read_bytes())}; '
        f'public_inputs = {blob((FIXTURES / p["public_inputs"]).read_bytes())} }}'
        for p in manifest["registration"]
    )
    reply = registry.call("register_document", f"({request_id} : nat64, vec {{ {proofs} }})")
    if "Err" in reply and "already in the document tree" not in reply["Err"]:
        raise Refused(f"register_document: {reply['Err']}")
    return True


def prove(registry, request_id, info, profile, noaa):
    """The request proof, made by prove-request from the request as the registry holds it."""
    tree = registry.call("document_tree", "()")
    leaves = [hexed(leaf) for leaf in registry.call("leaves", "(0 : nat64, 8192 : nat32)")]
    asked = {
        "request_id": request_id,
        "registry": principal_bytes(registry.canister).hex(),
        "requester": principal_bytes(info["requester"]).hex(),
        "scope": info["scope"],
        "mask": info["mask"],
        "min_age": info["min_age"],
        "expires_at_ns": int(info["expires_at_ns"]),
        "nonce": hexed(info["nonce"]),
        "scope_id": hexed(info["scope_id"]),
        "binding": hexed(info["binding"]),
        "aa_challenge": hexed(info["aa_challenge"]),
        "tree_root": hexed(tree["root"]),
        "now_ns": time.time_ns(),  # the phone's own clock: the registry accepts its date within ten minutes of its own
        "leaves": leaves,
    }
    done = subprocess.run([str(PROVER), profile, *(["noaa"] if noaa else [])], input=json.dumps(asked), capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"prove-request {profile} failed: {done.stderr.strip()[-600:]}")
    return json.loads(done.stdout)


def answer(arguments, work):
    registry = Registry(arguments.network, arguments.registry, work)
    request_id = arguments.request
    started = time.monotonic()
    found = registry.call("request_info", f"({request_id} : nat64)")
    if not found:
        raise Refused(f"the registry {arguments.registry} has no request {request_id}")
    info = found[0]
    if "Open" not in info["status"]:
        raise Refused(f"request {request_id} is not open: {next(iter(info['status']))}")

    registered = register(registry, request_id, arguments.profile)
    registered_at = time.monotonic()
    proof = prove(registry, request_id, info, arguments.profile, arguments.noaa)
    proved_at = time.monotonic()
    submitted = registry.call(
        "submit_proof",
        f'({request_id} : nat64, record {{ circuit_id = "{proof["circuit_id"]}"; proof = {blob(bytes.fromhex(proof["proof"]))}; '
        f'public_inputs = {blob(bytes.fromhex(proof["public_inputs"]))} }})',
    )
    if "Err" in submitted:
        raise Refused(f"the registry refused the proof: {submitted['Err']}")
    chip = next(iter(submitted["Ok"]["chip_auth"]))
    done = time.monotonic()
    print(
        f"request {request_id} answered with {arguments.profile} ({proof['circuit_id']}, chip_auth {chip}, "
        f"environment {submitted['Ok']['environment']}): "
        f"{'registered the document ' if registered else ''}"
        f"{registered_at - started:.1f} s to look and register, {proved_at - registered_at:.1f} s to prove, {done - proved_at:.1f} s to submit"
    )


class Parser(argparse.ArgumentParser):
    def error(self, message):
        """A wrong command line fails like everything else here: exit 1, with the reason."""
        self.print_usage(sys.stderr)
        print(f"answer: {message}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = Parser(
        prog="answer",
        description="Answers an open request of a registry the way the phone would, with a made-up passport. "
        "Registers the passport's document for that request if the registry's document tree lacks it, makes the request "
        "proof, and submits it, all as the anonymous principal. Exit 0 once the registry has accepted the proof "
        "(submit_proof answered Ok); otherwise exit 1 with the reason.",
        epilog="Only rsa_aa and ecdsa_noaa can be registered: they are the two synthetic passports with prebuilt registration "
        "proofs in circuits/fixtures (the other profiles of tools/synthetic-passport have none). A passport gives one "
        "identifier per (registry, requester, scope): a second answer of the same profile to the same requester and scope "
        "is refused, unless it shows the chip at a higher level (rsa_aa without --noaa after rsa_aa --noaa).",
    )
    parser.add_argument("registry", help="the registry's canister id")
    parser.add_argument("request", type=int, help="the request id")
    parser.add_argument("--network", required=True, help="the local IC's gateway: http://127.0.0.1:<port>")
    parser.add_argument("--profile", choices=PROFILES, default="rsa_aa", help="the made-up passport (default rsa_aa)")
    parser.add_argument("--noaa", action="store_true", help="answer without the chip's Active Authentication (chip_auth aa_skipped for rsa_aa)")
    arguments = parser.parse_args()
    work = pathlib.Path(os.environ.get("IPP_BUILD", ".")) / "answer"
    work.mkdir(parents=True, exist_ok=True)
    try:
        answer(arguments, work)
    except Refused as why:
        print(f"answer: {why}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
