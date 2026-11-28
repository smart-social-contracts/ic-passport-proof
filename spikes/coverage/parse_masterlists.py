"""Parse ICAO-9303 CSCA master lists (CMS SignedData), verify them as far as possible, and write one row per CSCA cert.

Run inside the sandbox:  python3 -I parse_masterlists.py <sources.json> <download_dir> <out_dir> [known_curves.json]

Inputs are untrusted data: this script only parses them (asn1crypto) and verifies signatures (cryptography); it executes nothing.

Outputs in <out_dir>:
  coverage-csca.csv        one row per distinct CSCA certificate (sha256 of DER), with the list of sources
  ml_verification.json     per master list: CMS signer, digest/signature check, chain to the trust anchor, fingerprint check
  csca_summary.json        counts and algorithm distributions (all certs and "valid on the reference date")
"""
import csv
import datetime as dt
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict

from asn1crypto import cms, core, keys, x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

REF_DATE = dt.datetime(2026, 11, 28, tzinfo=dt.timezone.utc)

HASHES = {"sha1": hashes.SHA1, "sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384,
          "sha512": hashes.SHA512}


# ---- ASN.1 for the master list payload (ICAO 9303-12): CscaMasterList ::= SEQUENCE { version INTEGER, certList SET OF Certificate }
class CertSet(core.SetOf):
    _child_spec = x509.Certificate


class CscaMasterList(core.Sequence):
    _fields = [("version", core.Integer), ("cert_list", CertSet)]


# ---- curves ------------------------------------------------------------------------------------------------------
def load_known_curves(path):
    raw = json.load(open(path))
    table = {}
    for name, d in raw.items():
        key = tuple(int(d[k], 16) for k in ("p", "a", "b", "gx", "gy", "n")) + (d["h"],)
        table[key] = (name, d["friendly"], d["bits"])
    return table


# Name used in reports for each OpenSSL curve name
def curve_label(openssl_name):
    return {"prime192v1": "secp192r1", "prime256v1": "secp256r1 (P-256)", "secp384r1": "secp384r1 (P-384)",
            "secp521r1": "secp521r1 (P-521)", "secp224r1": "secp224r1 (P-224)"}.get(openssl_name, openssl_name)


NAMED_OIDS = {  # asn1crypto native name (lower case) -> label
    "secp192r1": "secp192r1", "secp224r1": "secp224r1 (P-224)", "secp256r1": "secp256r1 (P-256)",
    "secp384r1": "secp384r1 (P-384)", "secp521r1": "secp521r1 (P-521)", "secp256k1": "secp256k1",
    "brainpoolp160r1": "brainpoolP160r1", "brainpoolp192r1": "brainpoolP192r1", "brainpoolp224r1": "brainpoolP224r1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp320r1": "brainpoolP320r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
}
OPENSSL_TO_NAMED = {"prime192v1": "secp192r1", "prime256v1": "secp256r1"}


def describe_key(spki, curves):
    """Return dict(key_type, key_param, curve_encoding, named_curve_for_verify)."""
    alg = spki["algorithm"]["algorithm"].native
    if alg == "rsa":
        pub = spki["public_key"].parsed
        n, e = pub["modulus"].native, pub["public_exponent"].native
        return {"key_type": "RSA", "key_param": str(n.bit_length()), "rsa_e": str(e), "curve_enc": ""}
    if alg == "ec":
        params = spki["algorithm"]["parameters"]
        kind = params.name
        if kind == "named":
            nm = params.native
            return {"key_type": "EC", "key_param": NAMED_OIDS.get(nm, nm), "curve_enc": "named", "rsa_e": "",
                    "verify_curve": nm}
        if kind == "specified":
            sp = params.chosen
            try:
                p = sp["field_id"]["parameters"].native
                a = int.from_bytes(sp["curve"]["a"].native, "big")
                b = int.from_bytes(sp["curve"]["b"].native, "big")
                base = sp["base"].native
                n = (len(base) - 1) // 2
                gx, gy = int.from_bytes(base[1:1 + n], "big"), int.from_bytes(base[1 + n:], "big")
                order, cof = sp["order"].native, sp["cofactor"].native or 1
                hit = curves.get((p, a, b, gx, gy, order, cof))
            except Exception as ex:  # unparsable explicit params
                return {"key_type": "EC", "key_param": f"explicit-unparsed({type(ex).__name__})", "curve_enc": "explicit",
                        "rsa_e": ""}
            if hit:
                ossl = hit[0]
                nm = OPENSSL_TO_NAMED.get(ossl, ossl).lower()
                return {"key_type": "EC", "key_param": curve_label(ossl), "curve_enc": "explicit", "rsa_e": "",
                        "verify_curve": nm}
            return {"key_type": "EC", "key_param": f"explicit-unknown-{p.bit_length()}bit", "curve_enc": "explicit",
                    "rsa_e": ""}
        return {"key_type": "EC", "key_param": "implicitCA", "curve_enc": "implicit", "rsa_e": ""}
    return {"key_type": alg.upper(), "key_param": "", "curve_enc": "", "rsa_e": ""}


def key_material_sha256(spki, info):
    """sha256 over the raw key material: RSA modulus (minimal big-endian) or EC point x||y. Lets us match keys across datasets."""
    if info["key_type"] == "RSA":
        n = spki["public_key"].parsed["modulus"].native
        return hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).hexdigest()
    if info["key_type"] == "EC":
        return hashlib.sha256(spki["public_key"].native[1:]).hexdigest()
    return ""


def crypto_key(spki, info):
    """Load the SPKI with `cryptography`, rewriting explicit curve parameters to the named curve when we identified it."""
    if info["key_type"] == "RSA":
        return load_der_public_key(spki.dump())
    if info["key_type"] == "EC" and info.get("verify_curve"):
        if info["curve_enc"] == "explicit":
            new = keys.PublicKeyInfo({
                "algorithm": {"algorithm": "ec", "parameters": keys.ECDomainParameters(("named", info["verify_curve"]))},
                "public_key": keys.ECPointBitString(spki["public_key"].native)})
            return load_der_public_key(new.dump())
        return load_der_public_key(spki.dump())
    return None


# ---- signature verification -------------------------------------------------------------------------------------
def sig_parts(sigalgo):
    """sigalgo: asn1crypto SignedDigestAlgorithm -> (family, hash_name, pss_salt_len, mgf_hash)"""
    algo = sigalgo["algorithm"].native
    family, hname, salt, mgf = None, None, None, None
    if algo == "rsassa_pss":
        p = sigalgo["parameters"]
        hname = p["hash_algorithm"]["algorithm"].native
        mgf = p["mask_gen_algorithm"]["parameters"]["algorithm"].native
        salt = p["salt_length"].native
        family = "RSA-PSS"
    else:
        try:
            family = {"rsassa_pkcs1v15": "RSA-PKCS1v1.5", "ecdsa": "ECDSA", "dsa": "DSA"}[sigalgo.signature_algo]
        except Exception:
            family = algo
        try:
            hname = sigalgo.hash_algo
        except Exception:
            hname = None
    return family, hname, salt, mgf


def verify_sig(pub, family, hname, salt, mgf, signature, data):
    h = HASHES.get(hname)
    if pub is None or h is None:
        return None
    try:
        if family == "RSA-PKCS1v1.5" and isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, padding.PKCS1v15(), h())
        elif family == "RSA-PSS" and isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, padding.PSS(mgf=padding.MGF1(HASHES[mgf]()), salt_length=salt), h())
        elif family == "ECDSA" and isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(h()))
        else:
            return None
        return True
    except InvalidSignature:
        return False
    except Exception:
        return None


class Cert:
    def __init__(self, der, curves):
        self.der = der
        self.sha256 = hashlib.sha256(der).hexdigest()
        self.c = x509.Certificate.load(der)
        tbs = self.c["tbs_certificate"]
        self.tbs = tbs
        self.spki = tbs["subject_public_key_info"]
        self.info = describe_key(self.spki, curves)
        try:
            self.pub = crypto_key(self.spki, self.info)
        except Exception:
            self.pub = None
        self.fam, self.hash, self.salt, self.mgf = sig_parts(self.c["signature_algorithm"])
        self.not_before = tbs["validity"]["not_before"].native
        self.not_after = tbs["validity"]["not_after"].native

    def country(self):
        for rdn in self.tbs["subject"].chosen:
            for atv in rdn:
                if atv["type"].native == "country_name":
                    return str(atv["value"].native).strip().upper()  # a few CSCAs use lower-case C=
        return ""

    def verified_by(self, issuer):
        sig = self.c["signature_value"].native
        return verify_sig(issuer.pub, self.fam, self.hash, self.salt, self.mgf, sig, self.tbs.dump())

    def sig_label(self):
        if self.fam == "RSA-PSS":
            return f"RSASSA-PSS/{self.hash}/MGF1-{self.mgf}/salt{self.salt}"
        return f"{self.fam}/{self.hash}"

    def ca_flag(self):
        try:
            bc = self.c.basic_constraints_value
            return "yes" if (bc and bc["ca"].native) else "no"
        except Exception:
            return "?"


def sha(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def length_enc(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def verify_cms(data, anchors, curves):
    """Return (list of Cert in the master list, verification report dict)."""
    rep = {}
    ci = cms.ContentInfo.load(data)
    rep["content_type"] = ci["content_type"].native
    sd = ci["content"]
    rep["cms_version"] = sd["version"].native
    econtent_type = sd["encap_content_info"]["content_type"].dotted
    rep["econtent_type_oid"] = econtent_type  # 2.23.136.1.1.2 = id-icao-cscaMasterList
    payload = sd["encap_content_info"]["content"].native
    ml = CscaMasterList.load(payload)
    rep["ml_version"] = ml["version"].native
    certs = [Cert(c.dump(), curves) for c in ml["cert_list"]]
    rep["n_certs_in_payload"] = len(certs)
    cms_certs = [Cert(c.chosen.dump(), curves) for c in (sd["certificates"] or []) if c.name == "certificate"]
    rep["cms_embedded_certs"] = [{"subject": c.c.subject.human_friendly, "issuer": c.c.issuer.human_friendly,
                                  "serial": hex(c.c.serial_number), "sha256": c.sha256,
                                  "sig": c.sig_label(), "key": f'{c.info["key_type"]} {c.info["key_param"]}',
                                  "not_before": c.not_before.isoformat(), "not_after": c.not_after.isoformat()}
                                 for c in cms_certs]
    signers = []
    for si in sd["signer_infos"]:
        r = {}
        sid = si["sid"]
        cand = None
        if sid.name == "issuer_and_serial_number":
            for c in cms_certs:
                if c.c.serial_number == sid.chosen["serial_number"].native and c.c.issuer == sid.chosen["issuer"]:
                    cand = c
        else:
            for c in cms_certs:
                if c.c.key_identifier == sid.chosen.native:
                    cand = c
        if cand is None:
            r["error"] = "signer certificate not embedded in the CMS"
            signers.append(r)
            continue
        r["signer_subject"] = cand.c.subject.human_friendly
        r["signer_issuer"] = cand.c.issuer.human_friendly
        r["signer_sha256"] = cand.sha256
        r["signer_key"] = f'{cand.info["key_type"]} {cand.info["key_param"]}'
        r["signer_valid"] = [cand.not_before.isoformat(), cand.not_after.isoformat()]
        dalg = si["digest_algorithm"]["algorithm"].native
        r["digest_alg"] = dalg
        fam, hname, salt, mgf = sig_parts(si["signature_algorithm"])
        if fam in ("RSA-PKCS1v1.5",) and hname is None:
            hname = dalg
        if fam == "ECDSA" and hname is None:
            hname = dalg
        r["signature_alg"] = f"{fam}/{hname}" + (f"/MGF1-{mgf}/salt{salt}" if fam == "RSA-PSS" else "")
        attrs = si["signed_attrs"]
        if attrs.native is None:
            r["error"] = "no signed attributes"
            signers.append(r)
            continue
        md = None
        for a in attrs:
            if a["type"].native == "message_digest":
                md = a["values"][0].native
            if a["type"].native == "signing_time":
                r["signing_time"] = a["values"][0].native.isoformat()
        r["digest_matches_content"] = hashlib.new(dalg, payload).digest() == md
        body = attrs.contents
        signed = b"\x31" + length_enc(len(body)) + body
        r["cms_signature_valid"] = verify_sig(cand.pub, fam, hname, salt, mgf, si["signature"].native, signed)
        # chain: signer cert -> issuer (an anchor or a cert embedded in the CMS)
        pool = anchors + cms_certs + certs
        chain = []
        cur = cand
        seen = set()
        ok = None
        while cur.sha256 not in seen:
            seen.add(cur.sha256)
            issuers = [c for c in pool if c.c.subject == cur.c.issuer and c.sha256 != cur.sha256]
            hit = None
            for c in issuers:
                v = cur.verified_by(c)
                if v:
                    hit = c
                    break
            if hit is None:
                ok = False if issuers else None
                chain.append({"cert": cur.c.subject.human_friendly, "issuer_found": bool(issuers), "verified": False})
                break
            is_anchor = any(hit.sha256 == a.sha256 for a in anchors)
            chain.append({"cert": cur.c.subject.human_friendly, "verified_by": hit.c.subject.human_friendly,
                          "issuer_sha256": hit.sha256, "issuer_is_trust_anchor": is_anchor,
                          "issuer_valid": [hit.not_before.isoformat(), hit.not_after.isoformat()]})
            if is_anchor:
                ok = True
                break
            cur = hit
        r["chain"] = chain
        r["chain_to_trust_anchor"] = ok
        signers.append(r)
    rep["signers"] = signers
    return certs, rep


def main():
    sources_path, dl, out, curves_path = sys.argv[1], sys.argv[2], sys.argv[3], (
        sys.argv[4] if len(sys.argv) > 4 else os.path.join(os.path.dirname(sys.argv[1]), "known_curves.json"))
    curves = load_known_curves(curves_path)
    os.makedirs(out, exist_ok=True)
    manifest = json.load(open(sources_path))
    registry = {}  # sha256 -> [Cert, [source ids]]
    reports = {}
    for src in manifest["sources"]:
        path = os.path.join(dl, src["file"])
        data = open(path, "rb").read()
        anchors, anchor_rep = [], []
        for ta in src.get("trust_anchors", []):
            ap = os.path.join(dl, ta["path"])
            c = Cert(open(ap, "rb").read(), curves)
            pf = ta.get("published_fingerprint", {})
            comp = {}
            for alg, val in pf.items():
                comp[alg] = {"published": val, "computed": hashlib.new(alg, c.der).hexdigest(),
                             "match": hashlib.new(alg, c.der).hexdigest() == val.replace(":", "").lower()}
            anchors.append(c)
            anchor_rep.append({"path": ta["path"], "subject": c.c.subject.human_friendly, "sha256": c.sha256,
                               "self_signed_valid": c.verified_by(c), "fingerprint_check": comp,
                               "fingerprint_page": ta.get("fingerprint_page"),
                               "not_after": c.not_after.isoformat()})
        certs, rep = verify_cms(data, anchors, curves)
        rep.update({"id": src["id"], "label": src["label"], "file": src["file"], "file_sha256": sha(path),
                    "file_bytes": len(data), "url": src["url"], "page": src.get("page"), "terms": src.get("terms"),
                    "claimed_certs": src.get("claimed_certs"), "trust_anchors": anchor_rep})
        if "published_file_sha256" in src:
            rep["published_file_sha256"] = src["published_file_sha256"]
            rep["published_file_sha256_match"] = rep["file_sha256"] == src["published_file_sha256"]
        if "published_file_sha1" in src:
            rep["published_file_sha1"] = src["published_file_sha1"]
            rep["published_file_sha1_match"] = sha(path, "sha1") == src["published_file_sha1"]
        if "archive" in src:
            rep["archive_sha256"] = sha(os.path.join(dl, src["archive"]))
        reports[src["id"]] = rep
        for c in certs:
            registry.setdefault(c.sha256, [c, []])[1].append(src["id"])
        rep["n_distinct_in_payload"] = len({c.sha256 for c in certs})

    # is each trust anchor also carried by a master list published by somebody else?
    for sid, rep in reports.items():
        for ta in rep["trust_anchors"]:
            ta["also_in_other_lists"] = sorted(s for s in reports if s != sid and s in registry.get(ta["sha256"], [None, []])[1])
    # per-cert rows
    rows = []
    # index by subject for link/self classification
    for sha256, (c, srcs) in sorted(registry.items(), key=lambda kv: (kv[1][0].country(), kv[1][0].not_before)):
        selfname = c.c.subject == c.c.issuer
        self_ok = c.verified_by(c) if selfname else None
        if selfname and self_ok is True:
            kind = "self-signed"
        elif selfname and self_ok is None:
            kind = "same-DN (self-sig not checked)"
        elif selfname:
            kind = "link (same DN, signed by previous key)"
        else:
            kind = "link/cross-signed (issuer DN differs)"
        spki_sha = hashlib.sha256(c.spki.dump()).hexdigest()
        rows.append({
            "country": c.country(),
            "subject": c.c.subject.human_friendly,
            "serial": format(c.c.serial_number, "x"),
            "not_before": c.not_before.date().isoformat(),
            "not_after": c.not_after.date().isoformat(),
            "expired_on_2026-11-28": "yes" if c.not_after < REF_DATE else "no",
            "signature_algorithm": c.sig_label(),
            "key_type": c.info["key_type"],
            "rsa_bits_or_ec_curve": c.info["key_param"],
            "rsa_exponent": c.info["rsa_e"],
            "ec_params_encoding": c.info["curve_enc"],
            "hash": c.hash or "",
            "cert_kind": kind,
            "ca_basic_constraint": c.ca_flag(),
            "sources": ";".join(sorted(set(srcs))),
            "sha256_der": sha256,
            "spki_sha256": spki_sha,
            "key_material_sha256": key_material_sha256(c.spki, c.info),
        })
    cols = ["country", "subject", "serial", "not_before", "not_after", "expired_on_2026-11-28", "signature_algorithm",
            "key_type", "rsa_bits_or_ec_curve", "rsa_exponent", "ec_params_encoding", "hash", "cert_kind",
            "ca_basic_constraint", "sources", "sha256_der", "spki_sha256", "key_material_sha256"]
    with open(os.path.join(out, "coverage-csca.csv"), "w", newline="", encoding="utf8") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader()
        w.writerows(rows)
    json.dump(reports, open(os.path.join(out, "ml_verification.json"), "w"), indent=1, default=str)

    def dist(rs):
        d = {}
        d["certs"] = len(rs)
        d["countries"] = len({r["country"] for r in rs})
        d["by_key"] = Counter(f'{r["key_type"]} {r["rsa_bits_or_ec_curve"]}' for r in rs)
        d["by_sig"] = Counter(r["signature_algorithm"] for r in rs)
        d["by_hash"] = Counter(r["hash"] for r in rs)
        d["by_ec_enc"] = Counter(r["ec_params_encoding"] for r in rs if r["key_type"] == "EC")
        return d
    valid = [r for r in rows if r["expired_on_2026-11-28"] == "no"]
    summ = {"all": dist(rows), "valid_on_ref_date": dist(valid),
            "per_source": {s: len([1 for r in rows if s in r["sources"].split(";")]) for s in reports}}
    json.dump(summ, open(os.path.join(out, "csca_summary.json"), "w"), indent=1, default=dict)
    print(json.dumps(summ, indent=1, default=dict))


if __name__ == "__main__":
    main()
