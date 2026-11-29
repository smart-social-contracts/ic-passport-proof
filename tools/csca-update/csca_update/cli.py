"""Fetch and verify the national CSCA master lists and propose changes to the registry's trust anchors."""
import argparse
import glob
import json
import os
import sys

from . import snapshot
from .errors import CscaUpdateError
from .masterlist import verify_master_list
from .proposal import ListResult, build_plan, proposal_parts
from .report import render_markdown
from .sources import download_master_list, load_sources
from .times import parse_utc

TOOL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_MAX_ADD = 150  # about 350 kB of JSON, well under the limit on one part


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except CscaUpdateError as e:
        print(f"csca-update: {e}", file=sys.stderr)
        return 1


def _utc_argument(text):
    try:
        return parse_utc(text)
    except CscaUpdateError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _positive_int(text):
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"not a whole number of at least 1: {text!r}")
    return int(text)


def _parser():
    parser = argparse.ArgumentParser(prog="csca-update", description=__doc__)
    commands = parser.add_subparsers(required=True, metavar="command")

    propose = commands.add_parser(
        "propose", help="fetch and verify the master lists; write proposal-001.json, ... and diff.md")
    propose.add_argument("--sources", default=os.path.join(TOOL_DIR, "sources.json"))
    propose.add_argument("--current", default=os.path.join(TOOL_DIR, "current.json"),
                         help="snapshot of the current set")
    propose.add_argument("--out-dir", required=True,
                         help="where proposal-001.json, ... and diff.md are written (it must hold no proposal yet)")
    propose.add_argument("--max-add", type=_positive_int, default=DEFAULT_MAX_ADD, metavar="N",
                         help=f"most certificates to add in one proposal file (default: {DEFAULT_MAX_ADD}); "
                              "a larger set is split into numbered files to apply in order")
    propose.add_argument("--created-at", type=_utc_argument, metavar="2026-11-29T00:00:00Z",
                         help="creation time of the proposal, also the date certificates are checked against "
                              "(default: the latest signing date among the lists)")
    propose.set_defaults(run=_propose)

    record = commands.add_parser("record-applied",
                                 help="update the snapshot after a controller applied proposal files")
    record.add_argument("proposals", nargs="+", metavar="proposal",
                        help="the proposal files that were applied, in the order they were applied")
    record.add_argument("--current", default=os.path.join(TOOL_DIR, "current.json"))
    record.set_defaults(run=_record_applied)
    return parser


def _propose(args):
    sources = load_sources(args.sources)
    current = snapshot.load(args.current)
    stale = glob.glob(os.path.join(args.out_dir, "proposal*.json"))
    if stale:
        raise CscaUpdateError(f"{stale[0]} exists: use an empty --out-dir, so that no old part is mistaken for new")
    results, failures = [], []
    for source in sources:
        try:
            results.append(ListResult(source, verify_master_list(download_master_list(source), source.signer_ca)))
        except CscaUpdateError as e:
            failures.append(f"{source.id}: {e}")
    if failures:
        raise CscaUpdateError("refusing to propose, because of:\n  " + "\n  ".join(failures))

    created_at = args.created_at or max(r.verified.signed_at for r in results)
    plan = build_plan(results, current, created_at)
    parts = proposal_parts(plan, args.max_add)
    os.makedirs(args.out_dir, exist_ok=True)
    for part in parts:
        _write(os.path.join(args.out_dir, part.name), part.text)
    _write(os.path.join(args.out_dir, "diff.md"), render_markdown(plan, parts))
    print(f"{len(results)} lists verified; {len(plan.add)} to add, {len(plan.remove)} to remove "
          f"in {len(parts)} proposal file(s); {len(plan.expired)} expired and skipped; {len(plan.refused)} refused "
          f"(RSA exponent other than 65537); current set {len(current)}")
    return 0


def _record_applied(args):
    updated = snapshot.load(args.current)
    for path in args.proposals:  # all or nothing: the snapshot is written only if every file fits
        try:
            with open(path, encoding="utf8") as f:
                updated = snapshot.apply_proposal(updated, json.load(f))
        except (OSError, ValueError) as e:
            raise CscaUpdateError(f"cannot read {path}: {e}") from e
        except CscaUpdateError as e:
            raise CscaUpdateError(f"{path}: {e}") from e
    _write(args.current, snapshot.dumps(updated))
    print(f"{args.current}: {len(updated)} certificates")
    return 0


def _write(path, text):
    with open(path, "w", encoding="utf8", newline="\n") as f:
        f.write(text)
