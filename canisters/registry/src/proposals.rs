//! CSCA update proposals, format `ipp-csca-proposal/1` (PROPOSALS.md): parsing and every check that needs no state.
//! Applying is in anchors.rs.
//!
//! A proposal must be in canonical form: compact JSON exactly as Python's `json.dumps(p, separators=(",", ":"))`
//! writes it (ASCII, `\uXXXX` escapes), optionally followed by one newline. So the text a reviewer reads is the text
//! that is applied: no duplicate keys, no trailing data, no alternative encodings.
use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::crypto::countries::{self, StateCode};
use crate::dates;
use crate::der::{self, PublicKey};

const FORMAT: &str = "ipp-csca-proposal/1";
const SYNTHETIC: &str = "synthetic";
/// Each reg_dsc_rsa* circuit hard-codes the CSCA's public exponent (65537, or 3 in the `_e3` circuits), because the
/// trust-anchor leaf does not commit to it. Any other exponent has no circuit, so it is refused.
const RSA_EXPONENTS: [&[u8]; 2] = [&[3], &[1, 0, 1]];

/// Under the 2 MiB ingress limit.
const MAX_PROPOSAL_BYTES: usize = 1_900_000;
const MAX_SOURCES: usize = 64;
/// tools/csca-update splits larger updates into parts of at most 150 certificates.
pub const MAX_ADD: usize = 150;
const MAX_REMOVE: usize = 2000;
const MAX_DER_BYTES: usize = 16 * 1024;
const MAX_TEXT: usize = 1024;

const TOP_KEYS: [&str; 5] = ["format", "created_at", "sources", "add", "remove"];
const SOURCE_KEYS: [&str; 3] = ["url", "sha256", "signer_subject"];
const ADD_KEYS: [&str; 3] = ["der_b64", "country", "source"];
const REMOVE_KEYS: [&str; 2] = ["cert_sha256", "reason"];

/// A certificate a proposal adds, decoded.
#[derive(Clone, Debug)]
pub struct Addition {
    pub der: Vec<u8>,
    pub sha256: [u8; 32],
    pub country: String,
    /// One CSCA leaf per code: today exactly one.
    pub issuing_states: Vec<StateCode>,
    pub source: String,
    pub public_key: Vec<u8>,
    pub not_after_unix: i64,
    /// Days since 1970-01-01.
    pub not_after_day: i64,
}

#[derive(Clone, Debug)]
pub struct Proposal {
    pub created_at: String,
    pub add: Vec<Addition>,
    /// (sha256 of the certificate, reason)
    pub remove: Vec<([u8; 32], String)>,
    /// sha256 of the text as submitted, final newline included.
    pub sha256: [u8; 32],
}

/// A JSON string as Python's `json.dumps` writes it: everything outside printable ASCII escaped.
fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn write_canonical(out: &mut String, value: &Value) -> Result<(), String> {
    match value {
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(out, item)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (key, member)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_canonical(out, member)?;
            }
            out.push('}');
        }
        _ => return Err("only strings, lists and objects are allowed".into()),
    }
    Ok(())
}

/// Python's `json.dumps(v, separators=(",", ":"))` for strings, lists and objects (the only types allowed here).
pub fn canonical_json(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(&mut out, value)?;
    Ok(out)
}

fn is_hex64(value: &Value) -> bool {
    value.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

fn hex32(text: &str) -> [u8; 32] {
    let digit = |c: u8| if c.is_ascii_digit() { c - b'0' } else { c - b'a' + 10 };
    let bytes: Vec<u8> = text.as_bytes().chunks(2).map(|pair| digit(pair[0]) << 4 | digit(pair[1])).collect();
    bytes.try_into().expect("64 hex digits")
}

/// A non-empty string of at most `max` characters.
fn text<'a>(value: &'a Value, what: &str, max: usize) -> Result<&'a str, String> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.chars().count() <= max)
        .ok_or_else(|| format!("{what} must be a non-empty string of at most {max} characters"))
}

/// An object with exactly `keys`.
fn object<'a>(value: &'a Value, keys: &[&str], what: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .filter(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
        .ok_or_else(|| format!("{what} must be an object with exactly the keys {}", keys.join(", ")))
}

/// Standard base64 with padding; any other character, missing padding or non-zero pad bits is an error.
pub fn b64decode_strict(value: &Value) -> Result<Vec<u8>, &'static str> {
    let Some(text) = value.as_str().filter(|s| s.len() % 4 == 0) else {
        return Err("base64: length is not a multiple of 4");
    };
    let body = text.trim_end_matches('=');
    if text.len() - body.len() > 2 {
        return Err("base64: bad padding");
    }
    if !body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/') {
        return Err("base64: invalid character");
    }
    // what is left to refuse is a last symbol with bits beyond the data
    STANDARD.decode(text).map_err(|_| "base64: non-zero pad bits")
}

fn country_ok(value: &Value) -> bool {
    value.as_str().is_some_and(|c| (2..=3).contains(&c.len()) && c.bytes().all(|x| x.is_ascii_uppercase()))
}

fn addition(a: &Value, i: usize, urls: &BTreeSet<&str>, test_mode: bool, today_day: i64) -> Result<Addition, String> {
    let a = object(a, &ADD_KEYS, &format!("add[{i}]"))?;
    let source = text(&a["source"], &format!("add[{i}].source"), 512)?;
    if source == SYNTHETIC {
        if !test_mode {
            return Err(format!("add[{i}]: synthetic trust anchors are refused outside test mode"));
        }
    } else if !urls.contains(source) {
        return Err(format!("add[{i}].source must be the url of one of the sources"));
    }
    if !country_ok(&a["country"]) {
        return Err(format!("add[{i}].country must be 2 or 3 upper-case letters"));
    }
    let country = a["country"].as_str().expect("checked above");
    let der = b64decode_strict(&a["der_b64"]).map_err(|e| format!("add[{i}].der_b64: {e}"))?;
    if !(64..=MAX_DER_BYTES).contains(&der.len()) {
        return Err(format!("add[{i}]: certificate size out of range"));
    }
    let cert = der::parse_certificate(&der).map_err(|e| format!("add[{i}]: {e}"))?;
    if let PublicKey::Rsa { exponent, .. } = &cert.public_key {
        if !RSA_EXPONENTS.contains(&exponent.as_slice()) {
            // real exponents are a few bytes; one that does not fit 64 bits is not worth printing
            let shown = match exponent.len() {
                0..=8 => exponent.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)).to_string(),
                _ => "larger than 64 bits".to_string(),
            };
            return Err(format!(
                "add[{i}]: the RSA exponent is {shown}; the CSCA circuits support only 3 and 65537 (the leaf does not \
                 commit to the exponent)"
            ));
        }
    }
    if cert.country.as_deref() != Some(country) {
        let found = cert.country.as_deref().unwrap_or("None");
        return Err(format!("add[{i}]: country {country}, but the certificate says {found}"));
    }
    let issuing_state =
        countries::issuing_state(country, test_mode).ok_or_else(|| format!("add[{i}]: unknown country code {country}"))?;
    let days = (dates::day_of_yyyymmdd(cert.not_before), dates::day_of_yyyymmdd(cert.not_after));
    let not_after_day = match days {
        (Some(not_before), Some(not_after)) if not_after >= not_before => not_after,
        _ => return Err(format!("add[{i}]: bad validity dates")),
    };
    if not_after_day < today_day {
        return Err(format!("add[{i}]: the certificate expired on {}", cert.not_after));
    }
    Ok(Addition {
        sha256: Sha256::digest(&der).into(),
        der,
        country: country.to_string(),
        issuing_states: vec![issuing_state],
        source: source.to_string(),
        public_key: cert.public_key.bytes().to_vec(),
        not_after_unix: cert.not_after_unix,
        not_after_day,
    })
}

/// Validate a proposal text. `today_day` (days since 1970-01-01, UTC) is used to refuse certificates that have
/// already expired.
pub fn parse(proposal: &str, test_mode: bool, today_day: i64) -> Result<Proposal, String> {
    if proposal.len() > MAX_PROPOSAL_BYTES {
        return Err(format!("the proposal is larger than {MAX_PROPOSAL_BYTES} bytes"));
    }
    let p: Value = serde_json::from_str(proposal).map_err(|_| "the proposal is not JSON")?;
    let canonical = canonical_json(&p)?;
    if proposal != canonical && proposal.strip_suffix('\n') != Some(&canonical) {
        return Err("the proposal is not in canonical form (compact JSON as written by tools/csca-update)".into());
    }
    let p = object(&p, &TOP_KEYS, "the proposal")?;
    if p["format"].as_str() != Some(FORMAT) {
        return Err(format!("format must be {FORMAT}"));
    }
    let created_at = p["created_at"].as_str().filter(|t| dates::valid_rfc3339_utc(t));
    let created_at = created_at.ok_or("created_at must be a UTC time like 2026-11-29T00:00:00Z")?;
    let list = |key: &str| p[key].as_array().ok_or_else(|| format!("{key} must be a list"));
    let (sources, add, remove) = (list("sources")?, list("add")?, list("remove")?);
    if sources.len() > MAX_SOURCES || add.len() > MAX_ADD || remove.len() > MAX_REMOVE {
        return Err(format!("too many entries (at most {MAX_SOURCES} sources, {MAX_ADD} add, {MAX_REMOVE} remove)"));
    }
    if add.is_empty() && remove.is_empty() {
        return Err("the proposal changes nothing".into());
    }

    let mut urls = BTreeSet::new();
    for (i, s) in sources.iter().enumerate() {
        let s = object(s, &SOURCE_KEYS, &format!("sources[{i}]"))?;
        let url = text(&s["url"], &format!("sources[{i}].url"), 512)?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            // integrity comes from the list's CMS signature, checked by tools/csca-update, not from the transport
            return Err(format!("sources[{i}].url must be an http(s) URL"));
        }
        if !urls.insert(url) {
            return Err(format!("sources[{i}].url is listed twice"));
        }
        if !is_hex64(&s["sha256"]) {
            return Err(format!("sources[{i}].sha256 must be 64 lower-case hex digits"));
        }
        text(&s["signer_subject"], &format!("sources[{i}].signer_subject"), MAX_TEXT)?;
    }

    let mut additions: Vec<Addition> = vec![];
    for (i, a) in add.iter().enumerate() {
        let addition = addition(a, i, &urls, test_mode, today_day)?;
        if additions.iter().any(|earlier| earlier.sha256 == addition.sha256) {
            return Err(format!("add[{i}]: the same certificate is added twice"));
        }
        additions.push(addition);
    }

    let mut removals: Vec<([u8; 32], String)> = vec![];
    for (i, r) in remove.iter().enumerate() {
        let r = object(r, &REMOVE_KEYS, &format!("remove[{i}]"))?;
        if !is_hex64(&r["cert_sha256"]) {
            return Err(format!("remove[{i}].cert_sha256 must be 64 lower-case hex digits"));
        }
        let sha256 = hex32(r["cert_sha256"].as_str().expect("checked above"));
        if removals.iter().any(|(earlier, _)| *earlier == sha256) || additions.iter().any(|a| a.sha256 == sha256) {
            return Err(format!("remove[{i}]: certificate listed twice"));
        }
        removals.push((sha256, text(&r["reason"], &format!("remove[{i}].reason"), 256)?.to_string()));
    }

    Ok(Proposal {
        created_at: created_at.to_string(),
        add: additions,
        remove: removals,
        sha256: Sha256::digest(proposal.as_bytes()).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{fixture, hex, registry_python, sha256_hex, to_hex};

    /// The line tests/make_port_vectors.py wrote for a proposal: what was read from it, or the error.
    fn result_line(proposal: &str, test_mode: bool, today_day: i64) -> String {
        match parse(proposal, test_mode, today_day) {
            Err(e) => format!("error: {e}"),
            Ok(p) => {
                let adds: Vec<String> = p
                    .add
                    .iter()
                    .map(|a| {
                        let states: Vec<&str> = a.issuing_states.iter().map(|c| std::str::from_utf8(c).unwrap()).collect();
                        format!(
                            "{}/{}/{}/{}/{}/{}/{}",
                            to_hex(&a.sha256),
                            a.country,
                            states.join(","),
                            a.source,
                            a.not_after_unix,
                            a.not_after_day,
                            sha256_hex(&a.public_key)
                        )
                    })
                    .collect();
                let removes: Vec<String> = p.remove.iter().map(|(h, reason)| format!("{}/{reason}", to_hex(h))).collect();
                format!("ok: {} {} add[{}] remove[{}]", to_hex(&p.sha256), p.created_at, adds.join(";"), removes.join(";"))
            }
        }
    }

    #[test]
    fn proposals_are_read_or_refused_as_the_python_registry_did() {
        let v = registry_python();
        let today = v["today_day"].as_i64().unwrap();
        let cases = v["proposals"].as_array().unwrap();
        assert!(cases.len() >= 68);
        // The Python registry printed any exponent; here one that does not fit 64 bits is only called too large.
        let reworded = [(
            "the RSA exponent is 1180591620717411303425;",
            "the RSA exponent is larger than 64 bits;",
        )];
        for case in cases {
            let mut want = case["result"].as_str().unwrap().to_string();
            for (python, rust) in reworded {
                want = want.replace(python, rust);
            }
            let got = result_line(case["text"].as_str().unwrap(), case["test_mode"].as_bool().unwrap(), today);
            assert_eq!(got, want, "{}", case["name"]);
        }
    }

    #[test]
    fn base64_is_strict_as_in_the_python_registry() {
        for case in registry_python()["base64"].as_array().unwrap() {
            let want = case[1].as_str().map(|h| hex(&Value::String(h.to_string())));
            assert_eq!(b64decode_strict(&case[0]).ok(), want, "{}", case[0]);
        }
        assert!(b64decode_strict(&Value::Null).is_err());
    }

    #[test]
    fn the_fixtures_are_valid_proposals() {
        let today = registry_python()["today_day"].as_i64().unwrap();
        for (name, test_mode, adds, removes) in [
            ("synthetic-anchor-1.json", true, 1, 0),
            ("synthetic-anchor-2.json", true, 1, 0),
            ("synthetic-remove-1.json", true, 0, 1),
            ("csca-bootstrap-part1.json", false, 150, 0),
        ] {
            let p = parse(&fixture(name), test_mode, today).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!((p.add.len(), p.remove.len()), (adds, removes), "{name}");
        }
        assert!(parse(&fixture("synthetic-anchor-1.json"), false, today).unwrap_err().contains("synthetic"));
    }

    #[test]
    fn more_than_150_additions_are_refused_before_they_are_read() {
        let entry = r#"{"der_b64":"","country":"DE","source":"synthetic"}"#;
        let many = vec![entry; MAX_ADD + 1].join(",");
        let proposal = format!(
            r#"{{"format":"{FORMAT}","created_at":"2026-11-29T00:00:00Z","sources":[],"add":[{many}],"remove":[]}}"#
        );
        assert!(parse(&proposal, true, 0).unwrap_err().starts_with("too many entries"));
    }

    #[test]
    fn canonical_json_keeps_the_order_of_keys_and_takes_only_strings_lists_and_objects() {
        let text = r#"{"b":["x",{"z":"1","a":"2"}],"a":""}"#;
        assert_eq!(canonical_json(&serde_json::from_str(text).unwrap()).unwrap(), text);
        for not_allowed in ["1", "true", "null", "[1.5]", r#"{"a":null}"#] {
            assert!(canonical_json(&serde_json::from_str(not_allowed).unwrap()).is_err(), "{not_allowed}");
        }
    }
}
