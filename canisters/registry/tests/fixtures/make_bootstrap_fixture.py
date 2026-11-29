"""Write csca-bootstrap-part1.json: the first 150 certificates of a real tools/csca-update bootstrap proposal.

    python3 -I make_bootstrap_fixture.py <proposal-001.json> <tools/csca-update/sources.json> <out.json>

The input was made by a local run (`file://` source URLs); each source is renamed to its official https URL from
sources.json, matched by file name. Certificates and list hashes are copied unchanged. These are public CSCA
certificates (NOTICE); the registry tests use them to measure what applying one part of a real update costs.
"""
import json
import sys

PART = 150


def main(proposal_path, sources_path, out_path):
    p = json.load(open(proposal_path))
    official = json.load(open(sources_path))["sources"]

    def https(url):
        name = url.rsplit("/", 1)[-1]
        hits = [s["url"] for s in official if name in s["url"]]
        if len(hits) != 1:
            raise SystemExit("no unique official URL for %s" % url)
        return hits[0]

    rename = {s["url"]: https(s["url"]) for s in p["sources"]}
    add = [dict(a, source=rename[a["source"]]) for a in p["add"][:PART]]
    used = {a["source"] for a in add}
    sources = sorted(({**s, "url": rename[s["url"]]} for s in p["sources"] if rename[s["url"]] in used),
                     key=lambda s: s["url"])
    out = {"format": p["format"], "created_at": p["created_at"], "sources": sources, "add": add, "remove": []}
    with open(out_path, "w") as f:
        f.write(json.dumps(out, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
