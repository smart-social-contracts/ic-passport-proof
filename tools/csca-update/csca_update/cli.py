"""Fetch and verify the national CSCA master lists and propose changes to the registry's trust anchors."""
import argparse
import json
import os
import sys

from . import snapshot
from .errors import CscaUpdateError
from .masterlist import verify_master_list
from .proposal import ListResult, build_plan, proposal_text
from .report import render_markdown
from .sources import download_master_list, load_sources
from .times import parse_utc

TOOL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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


def _parser():
    parser = argparse.ArgumentParser(prog="csca-update", description=__doc__)
    commands = parser.add_subparsers(required=True, metavar="command")

    propose = commands.add_parser("propose", help="fetch and verify the master lists; write proposal.json and diff.md")
    propose.add_argument("--sources", default=os.path.join(TOOL_DIR, "sources.json"))
    propose.add_argument("--current", default=os.path.join(TOOL_DIR, "current.json"),
                         help="snapshot of the current set")
    propose.add_argument("--out-dir", required=True, help="where proposal.json and diff.md are written")
    propose.add_argument("--created-at", type=_utc_argument, metavar="2026-11-29T00:00:00Z",
                         help="creation time of the proposal, also the date certificates are checked against "
                              "(default: the latest signing date among the lists)")
    propose.set_defaults(run=_propose)

    record = commands.add_parser("record-applied", help="update the snapshot after a controller applied a proposal")
    record.add_argument("proposal")
    record.add_argument("--current", default=os.path.join(TOOL_DIR, "current.json"))
    record.set_defaults(run=_record_applied)
    return parser


def _propose(args):
    sources = load_sources(args.sources)
    current = snapshot.load(args.current)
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
    os.makedirs(args.out_dir, exist_ok=True)
    _write(os.path.join(args.out_dir, "proposal.json"), proposal_text(plan))
    _write(os.path.join(args.out_dir, "diff.md"), render_markdown(plan))
    print(f"{len(results)} lists verified; {len(plan.add)} to add, {len(plan.remove)} to remove, "
          f"{len(plan.expired)} expired and skipped; current set {len(current)}")
    return 0


def _record_applied(args):
    with open(args.proposal, encoding="utf8") as f:
        proposal = json.load(f)
    updated = snapshot.apply_proposal(snapshot.load(args.current), proposal)
    _write(args.current, snapshot.dumps(updated))
    print(f"{args.current}: {len(updated)} certificates")
    return 0


def _write(path, text):
    with open(path, "w", encoding="utf8", newline="\n") as f:
        f.write(text)
