"""Build the country-level coverage matrix and the headline numbers.

Run inside the sandbox:
  python3 -I build_matrix.py <csca.csv> <dl_dir> <out_dir>

Inputs (all untrusted data, parsed only):
  <csca.csv>                                        output of parse_masterlists.py (measured from official master lists)
  <dl_dir>/self/public_keys_parsed.json.gz          Self's DSC key list (third-party data, gzip of the raw file)
  <dl_dir>/zkp/certs.unz.json                       ZKPassport's packaged CSCA registry (their file, root in the snapshot)
  <dl_dir>/misc/wb_pop.json                         World Bank total population 2023 (country codes, weights)
  <repos>/zkpassport-packages/.../snapshot.json     ZKPassport's own coverage table (their claims)
  <repos>/zkpassport-packages/.../document-support-rules.json   ZKPassport's hand-set support levels (their claims)

Support tables for the two stacks live in stack_support.py and cite the code they were read from.
"""
import csv
import gzip
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script dir; this dir is ours
import stack_support as ss

csv_path, dl, out = sys.argv[1], sys.argv[2], sys.argv[3]
repos = sys.argv[4] if len(sys.argv) > 4 else os.path.join(dl, "..", "repos")
os.makedirs(out, exist_ok=True)

SPECIAL = {"UN", "EU", "XO"}  # not states: UN (ICAO master list signer), EU laissez-passer, Sovereign Order of Malta
A2_TO_A3_EXTRA = {"KS": "XKX", "TW": "TWN", "VA": "VAT", "XO": "XOM", "EU": "EUR", "UN": "UNO"}

# ---------------------------------------------------------------- CSCA (measured)
rows = list(csv.DictReader(open(csv_path, encoding="utf8")))
by_key = defaultdict(list)  # spki -> rows
for r in rows:
    by_key[r["spki_sha256"]].append(r)


def key_class(r):
    return (r["key_type"], r["rsa_bits_or_ec_curve"])


def sig_scheme_hash(r):
    sa = r["signature_algorithm"]
    if sa.startswith("RSASSA-PSS"):
        return "pss", r["hash"]
    if sa.startswith("RSA-PKCS"):
        return "pkcs", r["hash"]
    return "ecdsa", r["hash"]


csca_keys = {}  # spki -> dict(country, key_type, param, scheme, hash, valid)
for spki, rs in by_key.items():
    valid = any(x["expired_on_2026-11-28"] == "no" for x in rs)
    selfsigned = [x for x in rs if x["cert_kind"] == "self-signed"]
    rep = (selfsigned or rs)[0]
    scheme, h = sig_scheme_hash(rep)
    csca_keys[spki] = {"country": rep["country"], "key_type": rep["key_type"], "param": rep["rsa_bits_or_ec_curve"],
                       "scheme": scheme, "hash": h, "valid": valid, "exp": rep["rsa_exponent"]}

csca_by_country = defaultdict(list)
for spki, k in csca_keys.items():
    csca_by_country[k["country"]].append(k)

# ---------------------------------------------------------------- DSC (third-party data: Self's key list)
dsc = json.load(gzip.open(os.path.join(dl, "self", "public_keys_parsed.json.gz")))
EC_CLASSES = {  # (bits, truncated 'prime' string in Self's file) -> inferred curve. Inference, see coverage.md.
    ("224", "4376025399068955448575253578872273"): "brainpoolP224r1",
    ("256", "3447640682523525162558685084425603"): "brainpoolP256r1",
    ("256", "5192296857325901809197342131224576"): "secp256r1 (P-256)",
    ("384", "2854203997057810571990798350307558"): "brainpoolP384r1",
    ("384", "5192296858534827628530496329220095"): "secp384r1 (P-384)",
    ("512", "3465567869163839664548027327984585"): "brainpoolP512r1",
}
dsc_by_country = defaultdict(Counter)
dsc_total = Counter()
for e in dsc:
    m = re.search(r"C=([A-Za-z]{2})\b", e["issuer"])
    c = m.group(1).upper() if m else "??"
    sa = e["signatureAlgorithm"]
    if sa == "rsassaPss":
        scheme, h = "pss", "?"
    elif "RSA" in sa:
        scheme, h = "pkcs", {"sha256WithRSAEncryption": "sha256", "sha1WithRSAEncryption": "sha1",
                             "sha512WithRSAEncryption": "sha512"}.get(sa, "?")
    else:
        scheme, h = "ecdsa", {"ecdsa-with-SHA256": "sha256", "ecdsa-with-SHA384": "sha384",
                              "ecdsa-with-SHA512": "sha512", "ecdsa-with-SHA1": "sha1"}.get(sa, "?")
    if "modulus" in e:
        bits = int(e["modulus"]).bit_length()
        cls = ("RSA", str(bits), e["exponent"], scheme, h)
    else:
        curve = EC_CLASSES.get((e["publicKeyBit"], e["prime"]), f"unknown-{e['publicKeyBit']}")
        cls = ("EC", curve, "", scheme, h)
    dsc_by_country[c][cls] += 1
    dsc_total[cls] += 1

# ---------------------------------------------------------------- ZKPassport claims
snap = json.load(open(os.path.join(repos, "zkpassport-packages/packages/zkpassport-utils/src/document-coverage/snapshot.json")))
rules = {r["country"]: r for r in json.load(open(os.path.join(repos, "zkpassport-packages/packages/registry-sdk/src/document-support-rules.json")))}

# ---------------------------------------------------------------- population
wb = json.load(open(os.path.join(dl, "misc", "wb_pop.json")))[1]
pop, a2_to_a3, a3_name = {}, {}, {}
for x in wb:
    a3 = x["countryiso3code"]
    if x["value"] and re.fullmatch(r"[A-Z]{3}", a3 or "") and len(x["country"]["id"]) == 2:
        pop[a3] = x["value"]
        a2_to_a3[x["country"]["id"]] = a3
        a3_name[a3] = x["country"]["value"]
a2_to_a3.update(A2_TO_A3_EXTRA)
a2_to_a3["XK"] = "XKX"

# ---------------------------------------------------------------- ZKPassport registry cross-check (their CSCA registry)
zreg = json.load(open(os.path.join(dl, "zkp", "certs.unz.json")))
zk_keys = {}
for c in zreg["certificates"]:
    pk = c["public_key"]
    if pk["type"] == "RSA":
        mod = bytes.fromhex(pk["modulus"][2:] if pk["modulus"].startswith("0x") else pk["modulus"])
        mod = mod.lstrip(b"\x00")
        km = hashlib.sha256(mod).hexdigest()
    else:
        n = (pk["key_size"] + 7) // 8
        x = bytes.fromhex(pk["public_key_x"][2:].zfill(2 * n))
        y = bytes.fromhex(pk["public_key_y"][2:].zfill(2 * n))
        km = hashlib.sha256(x + y).hexdigest()
    zk_keys[km] = c

my_km = {}
for r in rows:
    my_km.setdefault(r["key_material_sha256"], []).append(r)
zk_overlap = {
    "zkpassport_registry_certs": len(zreg["certificates"]),
    "ours_distinct_keys": len(my_km),
    "in_both": len(set(zk_keys) & set(my_km)),
    "only_zkpassport": len(set(zk_keys) - set(my_km)),
    "only_ours": len(set(my_km) - set(zk_keys)),
    "only_zkpassport_by_country": Counter(zk_keys[k]["country"] for k in set(zk_keys) - set(my_km)),
    "only_ours_by_country": Counter(my_km[k][0]["country"] for k in set(my_km) - set(zk_keys)
                                    if any(x["expired_on_2026-11-28"] == "no" for x in my_km[k])),
}

# ---------------------------------------------------------------- per-country matrix
countries = sorted(set(csca_by_country) | set(dsc_by_country))
matrix = []
for c in countries:
    a3 = a2_to_a3.get(c, "")
    keys = [k for k in csca_by_country.get(c, []) if k["valid"]]
    special = c in SPECIAL
    # S1 CSCA->DSC verdict over current CSCA keys
    s1_csca_each = [ss.s1_supported(k["key_type"], k["param"], k["scheme"], k["hash"], "csca") for k in keys]
    s1_csca = "no_csca" if not keys else ("yes" if all(s1_csca_each) else ("partial" if any(s1_csca_each) else "no"))
    # S2 CSCA->DSC (off circuit, EVM contracts) verdict
    s2_csca_each = [ss.s2_csca_evm_supported(k["key_type"], k["param"], k["scheme"], k["hash"]) for k in keys]
    s2_csca_evm = "no_csca" if not keys else ("yes" if all(s2_csca_each) else ("partial" if any(s2_csca_each) else "no"))
    # DSC->SOD verdicts over observed DSC classes (weighted by entry count only inside the country)
    d = dsc_by_country.get(c, Counter())
    n = sum(d.values())
    s1d = sum(v for cls, v in d.items() if ss.s1_supported(cls[0], cls[1], cls[3], cls[4], "dsc", exponent=cls[2]))
    s2d_y = sum(v for cls, v in d.items() if ss.s2_dsc_supported(cls[0], cls[1], cls[2], cls[3], cls[4]) == "yes")
    s2d_p = sum(v for cls, v in d.items() if ss.s2_dsc_supported(cls[0], cls[1], cls[2], cls[3], cls[4]) == "maybe")

    def verdict(yes, maybe, total):
        if total == 0:
            return "unknown"
        if yes == total:
            return "yes"
        if yes + maybe == total and maybe:
            return "maybe"
        return "partial" if yes + maybe > 0 else "no"

    s2c_y = sum(v for cls, v in d.items() if ss.s2_dsc_supported_circom_only(cls[0], cls[1], cls[2], cls[3], cls[4]) == "yes")
    s2c_p = sum(v for cls, v in d.items() if ss.s2_dsc_supported_circom_only(cls[0], cls[1], cls[2], cls[3], cls[4]) == "maybe")
    s2_circom = verdict(s2c_y, s2c_p, n)
    s1_dsc = verdict(s1d, 0, n)
    s2_dsc = verdict(s2d_y, s2d_p, n)
    # Stack verdicts. With DSC data: both stages. Without: the CSCA key as proxy for the DSC key (labelled).
    basis = "csca+dsc" if n else "csca-only"
    if not keys:
        s1 = s2 = "unknown"
    else:
        if n:
            s1 = ("yes" if s1_csca == "yes" and s1_dsc == "yes" else
                  "no" if s1_csca == "no" or s1_dsc == "no" else "partial")
            s2 = s2_dsc  # DSC->SOD is the in-circuit stage; CSCA->DSC is done outside the circuit (see s2_csca_evm)
        else:
            # no DSC data: the CSCA key and its signature algorithm stand in for the DSC (inference; the DSC key can differ,
            # e.g. GB signs P-256 DSCs under a P-384 CSCA). Only a positive proxy answer is reported ("likely").
            s1 = "likely" if s1_csca == "yes" else "unknown"
            proxy = [ss.s2_dsc_supported(k["key_type"], k["param"], k["exp"], k["scheme"], k["hash"]) for k in keys]
            s2 = "likely" if all(p == "yes" for p in proxy) else "unknown"
    cs = snap["countries"].get(a3)
    docs = {}
    if cs:
        for t in ("passport", "id_card", "residence_permit"):
            ds = [x for x in cs["documents"] if x["type"] == t and not x.get("deprecated")]
            docs[t] = ("chip" if any(x["chip"] for x in ds) else "no-chip") if ds else "-"
    rule = rules.get(a3, {})
    matrix.append({
        "country": c, "alpha3": a3, "name": (cs or {}).get("name") or a3_name.get(a3, ""),
        "special_issuer": "yes" if special else "",
        "population_2023": pop.get(a3, ""),
        "csca_valid_keys": len(keys),
        "csca_key_classes": "; ".join(sorted({f'{k["key_type"]} {k["param"]}' for k in keys})),
        "csca_sig_proxy": "; ".join(sorted({f'{k["scheme"]}/{k["hash"]}' for k in keys})),
        "dsc_entries": n,
        "dsc_key_classes": "; ".join(f'{cls[0]} {cls[1]}' + (f' e={cls[2]}' if cls[2] else '') + f' {cls[3]}/{cls[4]} x{v}'
                                     for cls, v in sorted(d.items(), key=lambda kv: -kv[1])[:6]),
        "doc_passport": docs.get("passport", "?"), "doc_id_card": docs.get("id_card", "?"),
        "doc_residence_permit": docs.get("residence_permit", "?"),
        "zkp_claim_chip_certs_supported": (cs or {}).get("chipCertificates", {}).get("supported", ""),
        "zkp_claim_passport": rule.get("passport_support", ""), "zkp_claim_id_card": rule.get("id_card_support", ""),
        "zkp_claim_residence_permit": rule.get("residence_permit_support", ""),
        "s1_csca_to_dsc": s1_csca, "s1_dsc_to_sod": s1_dsc, "stack1_zkpassport": s1,
        "s2_dsc_to_sod": s2_dsc, "s2_dsc_to_sod_circom_only": s2_circom, "s2_csca_to_dsc_evm": s2_csca_evm, "stack2_rarimo": s2, "basis": basis,
    })

cols = list(matrix[0].keys())
with open(os.path.join(out, "coverage-matrix.csv"), "w", newline="", encoding="utf8") as f:
    w = csv.DictWriter(f, cols)
    w.writeheader()
    w.writerows(matrix)

# ---------------------------------------------------------------- headline numbers
states = [m for m in matrix if not m["special_issuer"] and m["csca_valid_keys"] > 0]


def share(rows_, field, ok=("yes",)):
    num = sum(1 for m in rows_ if m[field] in ok)
    den = len(rows_)
    pn = sum(m["population_2023"] for m in rows_ if m[field] in ok and m["population_2023"] != "")
    pd = sum(m["population_2023"] for m in rows_ if m["population_2023"] != "")
    return {"n": num, "of": den, "pct": round(100 * num / den, 1) if den else None,
            "pop_pct": round(100 * pn / pd, 1) if pd else None, "pop_known_for": sum(1 for m in rows_ if m["population_2023"] != "")}


with_dsc = [m for m in states if m["dsc_entries"] > 0]
head = {
    "states_with_valid_csca": len(states),
    "states_with_dsc_data": len(with_dsc),
    "stack1_all_states_any_basis": {v: share(states, "stack1_zkpassport", (v,)) for v in ("yes", "likely", "maybe", "partial", "no", "unknown")},
    "stack2_all_states_any_basis": {v: share(states, "stack2_rarimo", (v,)) for v in ("yes", "likely", "maybe", "partial", "no", "unknown")},
    "stack1_yes_or_likely_all": share(states, "stack1_zkpassport", ("yes", "likely")),
    "stack2_yes_or_likely_all": share(states, "stack2_rarimo", ("yes", "likely")),
    "stack2_not_no_all": share(states, "stack2_rarimo", ("yes", "likely", "maybe", "partial", "unknown")),
    "stack1_with_dsc": {v: share(with_dsc, "stack1_zkpassport", (v,)) for v in ("yes", "partial", "no")},
    "stack2_with_dsc": {v: share(with_dsc, "stack2_rarimo", (v,)) for v in ("yes", "maybe", "partial", "no")},
    "stack2_circom_only_with_dsc": {v: share(with_dsc, "s2_dsc_to_sod_circom_only", (v,)) for v in ("yes", "maybe", "partial", "no")},
    "s1_csca_only_all": {v: share(states, "s1_csca_to_dsc", (v,)) for v in ("yes", "partial", "no")},
    "s2_csca_evm_all": {v: share(states, "s2_csca_to_dsc_evm", (v,)) for v in ("yes", "partial", "no")},
    "zkp_claim_chip_certs_supported": share([dict(m, x=("yes" if m["zkp_claim_chip_certs_supported"] is True else "no")) for m in states], "x"),
    "zkp_claim_passport_ge_0.5": share([dict(m, x=("yes" if (m["zkp_claim_passport"] or 0) >= 0.5 else "no")) for m in states], "x"),
    "zkp_claim_id_card_ge_0.5": share([dict(m, x=("yes" if (m["zkp_claim_id_card"] or 0) >= 0.5 else "no")) for m in states], "x"),
    "zkp_overlap_with_our_master_lists": {k: (dict(v) if isinstance(v, Counter) else v) for k, v in zk_overlap.items()},
    "dsc_entries_total": len(dsc),
    "dsc_countries": len(dsc_by_country),
    "no_population": [m["country"] for m in states if m["population_2023"] == ""],
}
# distributions
valid_keys = [k for k in csca_keys.values() if k["valid"] and k["country"] not in SPECIAL]
head["csca_valid_distinct_keys"] = len(valid_keys)
head["csca_key_class_counts"] = Counter(f'{k["key_type"]} {k["param"]}' for k in valid_keys)
head["csca_key_class_countries"] = {cl: len({k["country"] for k in valid_keys if f'{k["key_type"]} {k["param"]}' == cl})
                                    for cl in head["csca_key_class_counts"]}
head["csca_sig_proxy_counts"] = Counter(f'{k["scheme"]}/{k["hash"]}' for k in valid_keys)
dsc_class = Counter()
dsc_class_countries = defaultdict(set)
for c, d in dsc_by_country.items():
    for cls, v in d.items():
        label = f'{cls[0]} {cls[1]}' + (f' {cls[3]}' if cls[0] == "RSA" else "")
        dsc_class[label] += v
        dsc_class_countries[label].add(c)
head["dsc_class_entries"] = dsc_class
head["dsc_class_countries"] = {k: len(v) for k, v in dsc_class_countries.items()}
head["dsc_rsa_exponents"] = Counter(cls[2] for cls in dsc_total if cls[0] == "RSA")
head["dsc_rsa_exponent_entries"] = Counter()
for cls, v in dsc_total.items():
    if cls[0] == "RSA":
        head["dsc_rsa_exponent_entries"][cls[2]] += v
head["dsc_cert_sig_scheme_entries"] = Counter()
for cls, v in dsc_total.items():
    head["dsc_cert_sig_scheme_entries"][f"{cls[3]}/{cls[4]}"] += v
# unsupported classes by stack (DSC level, entry counts)
head["dsc_unsupported_s1"] = {f"{c[0]} {c[1]} e={c[2]} {c[3]}/{c[4]}": v for c, v in dsc_total.items()
                              if not ss.s1_supported(c[0], c[1], c[3], c[4], "dsc", exponent=c[2])}
s2_no, s2_maybe = {}, {}
for c, v in dsc_total.items():
    r = ss.s2_dsc_supported(c[0], c[1], c[2], c[3], c[4])
    if r == "no":
        s2_no[f"{c[0]} {c[1]} e={c[2]} {c[3]}/{c[4]}"] = v
    if r == "maybe":
        s2_maybe[f"{c[0]} {c[1]} e={c[2]} {c[3]}/{c[4]}"] = v
head["dsc_unsupported_s2_entries"] = sum(s2_no.values())
head["dsc_unsupported_s2"] = dict(sorted(s2_no.items(), key=lambda kv: -kv[1])[:15])
head["dsc_maybe_s2_entries"] = sum(s2_maybe.values())
head["dsc_maybe_s2"] = dict(sorted(s2_maybe.items(), key=lambda kv: -kv[1])[:15])
head["s1_status_lists"] = {v: sorted(m["country"] for m in states if m["stack1_zkpassport"] == v) for v in ("partial", "no", "unknown", "likely")}
head["s2_status_lists"] = {v: sorted(m["country"] for m in states if m["stack2_rarimo"] == v) for v in ("yes", "likely", "maybe", "partial", "no", "unknown")}
json.dump(head, open(os.path.join(out, "headline.json"), "w"), indent=1, default=dict)
print(json.dumps(head, indent=1, default=dict))
