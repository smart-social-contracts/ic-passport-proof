"""The human-readable diff of a proposal, as Markdown."""
import hashlib
from collections import defaultdict

from .times import utc


def render_markdown(plan, parts):
    out = [f"# CSCA trust-anchor proposal {utc(plan.created_at)}", ""]
    out += (_summary(plan, parts) + _parts(plan, parts) + _sources(plan) + _removals(plan) + _additions(plan)
            + _expired(plan) + _refused(plan) + _unreadable(plan))
    return "\n".join(out).rstrip() + "\n"


def _summary(plan, parts):
    rows = [
        ("Certificates in the current set", len(plan.current)),
        ("Certificates to add", len(plan.add)),
        ("Certificates to remove", len(plan.remove)),
        ("Proposal files", len(parts)),
        ("Expired certificates found in the lists (not added)", len(plan.expired)),
        ("Refused: RSA exponent not 3 or 65537 (not added)", len(plan.refused)),
        ("Certificates in the current set that no list carries but did not come from a configured list (kept)",
         plan.retained),
    ]
    out = ["## Summary", "", "| | Count |", "|---|---|"] + [f"| {name} | {n} |" for name, n in rows]
    if not plan.add and not plan.remove:
        out += ["", "**No change: the current set already matches the lists.**"]
    return out + [""]


def _parts(plan, parts):
    if not plan.add and not plan.remove:
        return []
    out = ["## Proposal files", "",
           "Each file is a complete proposal. Apply them in this order, one registry change each; the removals are in "
           "the first.", "",
           "| File | Additions | Removals | Countries | Bytes | SHA-256 |", "|---|---|---|---|---|---|"]
    for part in parts:
        countries = " to ".join(part.countries) if part.countries else ""
        out.append(f"| {part.name} | {part.adds} | {part.removes} | {countries} | {len(part.text)} | "
                   f"`{hashlib.sha256(part.text.encode()).hexdigest()}` |")
    return out + [""]


def _sources(plan):
    out = ["## Sources", "",
           "Each list was verified: its signer certificate is issued by the pinned CSCA, the CMS signature holds, "
           "and the signer was valid on the signing date. Revocation lists were not checked.", "",
           "| List | Signed | Entries | Distinct | SHA-256 of the list | Signer | Its CSCA is also in |",
           "|---|---|---|---|---|---|---|"]
    for r in plan.results:
        corroborated = [o.source.id for o in plan.results if o is not r
                        and any(c.sha256 == r.source.signer_ca.sha256 for c in o.verified.certs)]
        out.append(f"| {_cell(r.source.id)} | {utc(r.verified.signed_at)} | {r.verified.entries} | "
                   f"{len(r.verified.certs)} | `{r.verified.sha256}` | {_cell(r.verified.signer_subject)} | "
                   f"{', '.join(corroborated) or '**none**'} |")
    attributions = [f"- {r.source.label}: {r.source.attribution}" for r in plan.results if r.source.attribution]
    return out + [""] + (["Credits:", ""] + attributions + [""] if attributions else [])


def _removals(plan):
    if not plan.remove:
        return []
    out = ["## Removals", "",
           "| Country | Certificate | Key | Signed with | Valid | Reason |", "|---|---|---|---|---|---|"]
    for r in sorted(plan.remove, key=lambda r: (r.entry.country, r.entry.sha256)):
        e = r.entry
        out.append(f"| {e.country} | {_cell(e.subject)}<br>`{e.sha256}` | {e.key} | {e.signature} | "
                   f"{e.not_before:%Y-%m-%d} to {e.not_after:%Y-%m-%d} | {r.reason} |")
    return out + [""]


def _additions(plan):
    if not plan.add:
        return []
    by_country = defaultdict(list)
    for c in plan.add:
        by_country[c.cert.country].append(c)
    out = ["## Additions by country", ""]
    for country in sorted(by_country):
        out += [f"### {country} ({len(by_country[country])})", "",
                "| Certificate | Key | Signed with | Valid | In lists |", "|---|---|---|---|---|"]
        for c in by_country[country]:
            out.append(f"| {_cell(c.cert.subject)}<br>`{c.cert.sha256}` | {c.cert.key} | {c.cert.signature} | "
                       f"{c.cert.not_before:%Y-%m-%d} to {c.cert.not_after:%Y-%m-%d} | "
                       f"{', '.join(s.id for s in c.listed_in)} |")
        out.append("")
    return out


def _expired(plan):
    if not plan.expired:
        return []
    out = ["## Expired certificates found in the lists (not added)", "",
           "| Country | Certificate | Expired | In lists |", "|---|---|---|---|"]
    for c in plan.expired:
        out.append(f"| {c.cert.country} | {_cell(c.cert.subject)}<br>`{c.cert.sha256}` | "
                   f"{c.cert.not_after:%Y-%m-%d} | {', '.join(s.id for s in c.listed_in)} |")
    return out + [""]


def _refused(plan):
    if not plan.refused:
        return []
    out = ["## Refused: RSA exponent not 3 or 65537", "",
           "The RSA CSCA->DSC circuits exist only for the public exponents 65537 and 3 (the trust-anchor leaf does not "
           "commit to the exponent), and the registry refuses any other, so these certificates are not added.", "",
           "| Country | Certificate | Key | Exponent | Valid | In lists |", "|---|---|---|---|---|---|"]
    for c in plan.refused:
        out.append(f"| {c.cert.country} | {_cell(c.cert.subject)}<br>`{c.cert.sha256}` | {c.cert.key} | "
                   f"{c.cert.rsa_exponent} | {c.cert.not_before:%Y-%m-%d} to {c.cert.not_after:%Y-%m-%d} | "
                   f"{', '.join(s.id for s in c.listed_in)} |")
    return out + [""]


def _unreadable(plan):
    rows = [(r.source.id, sha, why) for r in plan.results for sha, why in r.verified.unreadable]
    if not rows:
        return []
    out = ["## Entries that could not be read (not added)", "",
           "| List | SHA-256 of the entry | Why |", "|---|---|---|"]
    out += [f"| {source_id} | `{sha}` | {_cell(why)} |" for source_id, sha, why in rows]
    return out + [""]


def _cell(text):
    """Text safe inside a Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|")
