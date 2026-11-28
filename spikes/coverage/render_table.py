"""Render coverage-matrix.csv as a markdown table. Usage: python3 -I render_table.py coverage-matrix.csv > table.md"""
import csv
import re
import sys

SHORT = {"brainpoolP": "bp", "secp256r1 (P-256)": "P-256", "secp384r1 (P-384)": "P-384", "secp521r1 (P-521)": "P-521"}


def short_key(s):
    s = s.replace("secp256r1 (P-256)", "P-256").replace("secp384r1 (P-384)", "P-384").replace("secp521r1 (P-521)", "P-521")
    s = re.sub(r"brainpoolP(\d+)r1", r"bp\1", s)
    return s.replace("EC ", "").replace("RSA ", "RSA")


def short_dsc(s):
    out = []
    for part in s.split("; ")[:3]:
        m = re.match(r"(RSA|EC) (\S+(?: \(P-\d+\))?)(?: e=(\d+))? (\S+)/(\S+) x(\d+)$", part)
        if not m:
            out.append(part)
            continue
        kind, p, e, scheme, h, n = m.groups()
        p = short_key(f"{kind} {p}")
        out.append(f"{p}{'/e3' if e == '3' else ''}/{scheme + '-' + h if kind == 'RSA' else h} x{n}")
    more = " …" if len(s.split("; ")) >= 6 else ""
    return "; ".join(out) + more


rows = list(csv.DictReader(open(sys.argv[1], encoding="utf8")))
print("| Country | P / ID / RP chip (ZKP table) | CSCA keys valid on 2026-11-28 | DSC key classes (Self list, entries) | ZKP claim P / ID / RP | Stack 1 | Stack 2 | basis |")
print("|---|---|---|---|---|---|---|---|")
for r in rows:
    if r["special_issuer"]:
        continue
    docs = "/".join({"chip": "chip", "no-chip": "none", "-": "-", "?": "?"}[r[f]] for f in ("doc_passport", "doc_id_card", "doc_residence_permit"))
    keys = "; ".join(short_key(k) for k in r["csca_key_classes"].split("; ")) if r["csca_key_classes"] else "none valid"
    claim = "/".join(r[f] if r[f] != "" else "?" for f in ("zkp_claim_passport", "zkp_claim_id_card", "zkp_claim_residence_permit"))
    print(f"| {r['country']} {r['name'][:22]} | {docs} | {keys} | {short_dsc(r['dsc_key_classes']) if r['dsc_key_classes'] else '-'} | {claim} | {r['stack1_zkpassport']} | {r['stack2_rarimo']} | {r['basis']} |")
