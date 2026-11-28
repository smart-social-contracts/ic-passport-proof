"""Median wall time, peak RSS and load per (label, threads) from bench.sh TSV files, as a Markdown table.
   python3 -I summarize.py logs/*.tsv"""
import statistics
import sys
from collections import defaultdict

runs = defaultdict(list)
for path in sys.argv[1:]:
    with open(path) as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 10:
                continue
            label, threads, run, wall, rss, usr, sys_, lb, la, ec = p[:10]
            runs[(label, int(threads))].append(
                dict(wall=float(wall), rss=int(rss), cpu=float(usr) + float(sys_), lb=float(lb), la=float(la), ec=int(ec))
            )

print("| label | threads | runs | median wall s | min-max s | median peak RSS MB | median CPU s | load1 during (min-max) | failed |")
print("|---|---|---|---|---|---|---|---|---|")
for (label, threads), rs in sorted(runs.items()):
    ok = [r for r in rs if r["ec"] == 0]
    if not ok:
        print(f"| {label} | {threads} | {len(rs)} | - | - | - | - | - | {len(rs)} |")
        continue
    walls = [r["wall"] for r in ok]
    loads = [r["lb"] for r in ok] + [r["la"] for r in ok]
    print(
        f"| {label} | {threads} | {len(ok)} | {statistics.median(walls):.2f} | {min(walls):.2f}-{max(walls):.2f} | "
        f"{statistics.median(r['rss'] for r in ok) / 1024:.0f} | {statistics.median(r['cpu'] for r in ok):.1f} | "
        f"{min(loads):.1f}-{max(loads):.1f} | {len(rs) - len(ok)} |"
    )
