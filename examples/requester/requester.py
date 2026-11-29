#!/usr/bin/env python3
"""A requester for the ic-passport-proof registry: ask a passport holder for a proof, then read what it showed.

    requester.py [connection] whoami
    requester.py [connection] create-request --scope S [--nationality] [--min-age N] [--not-expired] [--require-aa]
                                             [--expires-in 15m] [--qr] [--json]
    requester.py [connection] result <request id> [--timeout 300] [--json]

connection: --local canisters.json (what canisters/scripts/deploy-local.sh writes), or --host URL --registry ID
[--root-key HEX] (default: the IC mainnet root key). --identity FILE is the requester's Ed25519 key, made if missing.

Every call is signed by the identity and its certified answer is checked against the root key. See README.md.
"""
import argparse
import datetime
import json
import sys

from ipp_requester import agent as ic
from ipp_requester import registry as reg
from ipp_requester.principal import Principal

TEST_WARNING = (
    'TEST REGISTRY: environment = "test". This registry runs in test mode with synthetic trust anchors. '
    "Nothing it records is a real verification of a real document."
)


def duration(text: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600}
    if text[-1:] in units:
        return int(text[:-1]) * units[text[-1]]
    return int(text)


def utc(ns: int) -> str:
    return datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def connect(args) -> reg.Registry:
    if args.local:
        with open(args.local) as f:
            local = json.load(f)
        host, registry, root_key = local["gateway"], local["registry"], local["root_key"]
    else:
        if not args.host or not args.registry:
            sys.exit("requester: give --local canisters.json, or --host and --registry")
        host, registry, root_key = args.host, args.registry, args.root_key
    root = bytes.fromhex(root_key) if root_key else ic.MAINNET_ROOT_KEY
    identity = ic.Identity.load_or_create(args.identity)
    return reg.Registry(ic.Agent(host, identity, root), Principal.from_text(registry))


def asks(mask: int, min_age: int) -> list:
    out = []
    if mask & reg.NATIONALITY:
        out.append("nationality")
    if mask & reg.AGE:
        out.append("age at least %d" % min_age)
    if mask & reg.NOT_EXPIRED:
        out.append("document not expired")
    if mask & reg.REQUIRE_AA:
        out.append("proof that the chip was present (Active Authentication)")
    out.append("one identifier per document for this requester and scope (always)")
    return out


def create_request(args):
    registry = connect(args)
    mask = (reg.NATIONALITY if args.nationality else 0) | (reg.AGE if args.min_age else 0)
    mask |= (reg.NOT_EXPIRED if args.not_expired else 0) | (reg.REQUIRE_AA if args.require_aa else 0)
    environment = registry.status()["environment"]
    request_id = registry.create_request(args.scope, mask, args.min_age or 0, duration(args.expires_in))
    link = reg.deep_link(registry.canister, request_id)
    if args.json:
        print(json.dumps({"request_id": str(request_id), "deep_link": link, "mask": mask, "min_age": args.min_age or 0,
                          "requester": str(registry.agent.identity.principal), "environment": environment}))
        return
    print("Request %d on registry %s" % (request_id, registry.canister))
    print("Requester: %s" % registry.agent.identity.principal)
    print("Asks for: %s" % "; ".join(asks(mask, args.min_age or 0)))
    print("Deep link: %s" % link)
    if environment != "production":
        print(TEST_WARNING)
    if args.qr:
        import segno  # optional: only for --qr

        segno.make(link, error="m").terminal(compact=True)


def show_result(args):
    registry = connect(args)
    request_id = int(args.request_id)
    answer = registry.wait_result(request_id, args.timeout)
    if answer is None:
        sys.exit("requester: the registry has no request %d (or it is not yours)" % request_id)
    status = answer["status"][0]
    verified = answer["verified"]
    if args.json:
        out = {"request_id": str(request_id), "status": status, "environment": answer["environment"],
               "superseded_by": None if answer["superseded_by"] is None else str(answer["superseded_by"])}
        if verified:
            out["verified"] = {"nationality": verified["nationality"], "age_over": verified["age_over"],
                               "expiry_checked": verified["expiry_checked"], "chip_auth": verified["chip_auth"][0],
                               "nullifier": verified["nullifier"].hex(), "verified_at_ns": str(verified["verified_at_ns"]),
                               "environment": verified["environment"]}
        print(json.dumps(out))
        return
    print("Request %d: %s" % (request_id, status))
    if verified:
        print("  verified at:   %s" % utc(verified["verified_at_ns"]))
        if verified["nationality"] is not None:
            print("  nationality:   %s" % verified["nationality"])
        if verified["age_over"] is not None:
            print("  age:           at least %d" % verified["age_over"])
        if verified["expiry_checked"]:
            print("  document:      not expired")
        print("  chip:          %s: %s" % (verified["chip_auth"][0], reg.CHIP_AUTH[verified["chip_auth"][0]]))
        print("  identifier:    %s (the same document gives the same one for this requester and scope)" % verified["nullifier"].hex())
    if answer["superseded_by"] is not None:
        print("  superseded by request %d: a later proof with Active Authentication took the identifier over" % answer["superseded_by"])
    if answer["environment"] != "production":
        print(TEST_WARNING)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--local", metavar="CANISTERS_JSON", help="the file canisters/scripts/deploy-local.sh writes")
    p.add_argument("--host", help="boundary node or gateway URL")
    p.add_argument("--registry", help="registry canister id")
    p.add_argument("--root-key", help="the network's root key, DER as hex (default: IC mainnet)")
    p.add_argument("--identity", default="requester-identity.pem", help="Ed25519 PEM file, made if missing")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("whoami", help="print the requester principal")
    c = sub.add_parser("create-request", help="ask for a proof")
    c.add_argument("--scope", required=True, help="your label for what the proof is for; identifiers are per scope")
    c.add_argument("--nationality", action="store_true", help="disclose the nationality (3-letter code)")
    c.add_argument("--min-age", type=int, metavar="N", help="prove an age of at least N (1-150); the birth date stays hidden")
    c.add_argument("--not-expired", action="store_true", help="prove that the document has not expired")
    c.add_argument("--require-aa", action="store_true", help="refuse documents that cannot prove their chip was present")
    c.add_argument("--expires-in", default="15m", help="how long the request stays open: 90s, 15m, 2h (at most 24h)")
    c.add_argument("--qr", action="store_true", help="also print the deep link as a QR code (needs segno)")
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("result", help="wait for the answer and print what the proof showed")
    r.add_argument("request_id")
    r.add_argument("--timeout", type=float, default=300, help="seconds to wait for an answer (0: ask once)")
    r.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.command == "whoami":
            print(ic.Identity.load_or_create(args.identity).principal)
        elif args.command == "create-request":
            create_request(args)
        else:
            show_result(args)
    except (ic.IcError, reg.RegistryRefused) as e:
        sys.exit("requester: %s" % e)


if __name__ == "__main__":
    main()
