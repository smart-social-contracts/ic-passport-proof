//! The few X.509 fields the registry reads from a CSCA certificate: subject country, validity and public key.
//! It does not verify signatures: a CSCA is trusted because a controller applied it (R16).
//!
//! This is a port of the Python registry's reader, held to it by tests/vectors/registry-python.json (163
//! certificates and 4,383 single-byte changes), so that the same certificates are accepted and the same key bytes go
//! into the leaf. It reads only the outer structure, in strict DER: single-byte tags, minimal definite lengths.
use crate::dates;

pub type DerResult<T> = Result<T, &'static str>;

/// One DER element: its tag and where its value is.
#[derive(Clone, Copy)]
struct Element {
    tag: u8,
    start: usize,
    end: usize,
}

impl Element {
    fn value<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.start..self.end]
    }
}

/// The element at `at`.
fn element(data: &[u8], at: usize) -> DerResult<Element> {
    if at + 2 > data.len() {
        return Err("DER: truncated");
    }
    let tag = data[at];
    if tag & 0x1f == 0x1f {
        return Err("DER: multi-byte tag");
    }
    let mut length = data[at + 1] as usize;
    let mut start = at + 2;
    if length & 0x80 != 0 {
        let count = length & 0x7f;
        if count == 0 || count > 4 || start + count > data.len() {
            return Err("DER: bad length");
        }
        length = data[start..start + count].iter().fold(0, |n, b| n << 8 | *b as usize);
        if length < 0x80 || (count > 1 && length < 1 << (8 * (count - 1))) {
            return Err("DER: length not minimal");
        }
        start += count;
    }
    // `start` is within the data; compared this way round so that a length near 2^32 cannot overflow on Wasm
    if length > data.len() - start {
        return Err("DER: truncated");
    }
    Ok(Element { tag, start, end: start + length })
}

/// The elements that fill `start..end`.
fn children(data: &[u8], start: usize, end: usize) -> DerResult<Vec<Element>> {
    let mut out = vec![];
    let mut at = start;
    while at < end {
        let child = element(data, at)?;
        if child.end > end {
            return Err("DER: element overruns its parent");
        }
        out.push(child);
        at = child.end;
    }
    Ok(out)
}

fn children_of(data: &[u8], parent: &Element) -> DerResult<Vec<Element>> {
    children(data, parent.start, parent.end)
}

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_VERSION: u8 = 0xa0;

const OID_COUNTRY: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1 rsaEncryption
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]; // 1.2.840.113549.1.1.10
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1 id-ecPublicKey

const NOT_ASCII: &str = "X.509: text is not ASCII";

fn ascii(raw: &[u8]) -> DerResult<&str> {
    if !raw.is_ascii() {
        return Err(NOT_ASCII);
    }
    Ok(std::str::from_utf8(raw).expect("ASCII is UTF-8"))
}

fn digits(text: &str) -> u64 {
    text.bytes().fold(0, |n, d| n * 10 + u64::from(d - b'0'))
}

/// (YYYYMMDD, Unix seconds) of a UTCTime or GeneralizedTime in UTC.
fn time(tag: u8, raw: &[u8]) -> DerResult<(u64, i64)> {
    let text = ascii(raw)?;
    let all_digits = |n: usize| text.len() == n + 1 && text.ends_with('Z') && text[..n].bytes().all(|b| b.is_ascii_digit());
    let full = if tag == TAG_UTC_TIME && all_digits(12) {
        // UTCTime YYMMDDHHMMSSZ: years 50-99 are 19xx
        format!("{}{text}", if digits(&text[..2]) >= 50 { "19" } else { "20" })
    } else if tag == TAG_GENERALIZED_TIME && all_digits(14) {
        text.to_string()
    } else {
        return Err("X.509: unsupported time format");
    };
    let ymd = digits(&full[..8]);
    let (hour, minute, second) = (digits(&full[8..10]), digits(&full[10..12]), digits(&full[12..14]));
    match dates::day_of_yyyymmdd(ymd) {
        Some(day) if hour <= 23 && minute <= 59 && second <= 59 => {
            Ok((ymd, day * 86_400 + (hour * 3600 + minute * 60 + second) as i64))
        }
        _ => Err("X.509: invalid time"),
    }
}

/// The public key as the circuits take it (crypto/csca.rs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// The modulus, big-endian in key-size bytes, and the public exponent, big-endian without leading zeros.
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// The uncompressed point's X || Y.
    Ec { point: Vec<u8> },
}

impl PublicKey {
    pub fn bytes(&self) -> &[u8] {
        match self {
            PublicKey::Rsa { modulus, .. } => modulus,
            PublicKey::Ec { point } => point,
        }
    }
}

/// A DER INTEGER's bytes if it is positive (or zero) and minimal.
fn unsigned_integer(raw: &[u8]) -> Option<&[u8]> {
    let negative = raw.first()? & 0x80 != 0;
    let padded = raw.len() > 1 && raw[0] == 0 && raw[1] & 0x80 == 0;
    (!negative && !padded).then_some(raw)
}

fn public_key(der: &[u8], spki: &Element) -> DerResult<PublicKey> {
    let parts = children_of(der, spki)?;
    let [algorithm, bit_string] = parts[..] else { return Err("X.509: bad SubjectPublicKeyInfo") };
    if algorithm.tag != TAG_SEQUENCE || bit_string.tag != TAG_BIT_STRING {
        return Err("X.509: bad SubjectPublicKeyInfo");
    }
    let oid = match children_of(der, &algorithm)?.first() {
        Some(first) if first.tag == TAG_OID => first.value(der),
        _ => return Err("X.509: bad key algorithm"),
    };
    let key = match bit_string.value(der) {
        [0, key @ ..] => key,
        _ => return Err("X.509: bad key bit string"),
    };
    if oid == OID_RSA || oid == OID_RSA_PSS {
        let outer = element(key, 0)?;
        if outer.tag != TAG_SEQUENCE || outer.end != key.len() {
            return Err("X.509: bad RSA key");
        }
        let numbers = children_of(key, &outer)?;
        let [modulus, exponent] = numbers[..] else { return Err("X.509: bad RSA key") };
        if modulus.tag != TAG_INTEGER || exponent.tag != TAG_INTEGER {
            return Err("X.509: bad RSA key");
        }
        let modulus = unsigned_integer(modulus.value(key)).ok_or("X.509: bad RSA modulus (negative or not minimal)")?;
        let modulus = modulus.strip_prefix(&[0]).unwrap_or(modulus);
        if modulus.len() < 64 {
            return Err("X.509: RSA modulus too short");
        }
        let exponent = unsigned_integer(exponent.value(key)).ok_or("X.509: bad RSA exponent (negative or not minimal)")?;
        let exponent = exponent.strip_prefix(&[0]).unwrap_or(exponent);
        return Ok(PublicKey::Rsa { modulus: modulus.to_vec(), exponent: exponent.to_vec() });
    }
    if oid == OID_EC {
        return match key {
            [0x04, point @ ..] if key.len() >= 3 && key.len() % 2 == 1 => Ok(PublicKey::Ec { point: point.to_vec() }),
            _ => Err("X.509: only uncompressed EC points are supported"),
        };
    }
    Err("X.509: unsupported key algorithm")
}

/// The subject's C= in upper case (the last one, if it has several), or None.
fn subject_country(der: &[u8], subject: &Element) -> DerResult<Option<String>> {
    let mut country = None;
    for rdn in children_of(der, subject)? {
        if rdn.tag != TAG_SET {
            return Err("X.509: bad subject");
        }
        for attribute in children_of(der, &rdn)? {
            let parts = children_of(der, &attribute)?;
            let [kind, value] = parts[..] else { return Err("X.509: bad subject attribute") };
            if attribute.tag != TAG_SEQUENCE || kind.tag != TAG_OID {
                return Err("X.509: bad subject attribute");
            }
            if kind.value(der) == OID_COUNTRY {
                if value.tag != TAG_PRINTABLE_STRING && value.tag != TAG_UTF8_STRING {
                    return Err("X.509: bad country");
                }
                country = Some(ascii(value.value(der))?.to_ascii_uppercase());
            }
        }
    }
    Ok(country)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The subject's C= in upper case.
    pub country: Option<String>,
    /// YYYYMMDD
    pub not_before: u64,
    /// YYYYMMDD
    pub not_after: u64,
    pub not_after_unix: i64,
    pub public_key: PublicKey,
}

pub fn parse_certificate(der: &[u8]) -> DerResult<Certificate> {
    let outer = element(der, 0)?;
    if outer.tag != TAG_SEQUENCE || outer.end != der.len() {
        return Err("X.509: not one DER SEQUENCE");
    }
    let top = children_of(der, &outer)?;
    if top.len() != 3 || top[0].tag != TAG_SEQUENCE {
        return Err("X.509: not a certificate");
    }
    let tbs = children_of(der, &top[0])?;
    let tbs = match tbs.first() {
        Some(version) if version.tag == TAG_VERSION => &tbs[1..],
        _ => &tbs[..],
    };
    let [serial, signature_algorithm, issuer, validity, subject, spki, ..] = tbs[..] else {
        return Err("X.509: tbsCertificate too short");
    };
    if serial.tag != TAG_INTEGER || [signature_algorithm.tag, issuer.tag, validity.tag] != [TAG_SEQUENCE; 3] {
        return Err("X.509: bad tbsCertificate");
    }
    if subject.tag != TAG_SEQUENCE || spki.tag != TAG_SEQUENCE {
        return Err("X.509: bad subject or key");
    }
    let times = children_of(der, &validity)?;
    let [not_before, not_after] = times[..] else { return Err("X.509: bad validity") };
    let (not_before, _) = time(not_before.tag, not_before.value(der))?;
    let (not_after, not_after_unix) = time(not_after.tag, not_after.value(der))?;
    let country = subject_country(der, &subject)?;
    let public_key = public_key(der, &spki)?;
    Ok(Certificate { country, not_before, not_after, not_after_unix, public_key })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{bootstrap_certificates, hex, registry_python, sha256_hex};

    /// The line tests/make_port_vectors.py wrote for a certificate: its fields, or the error.
    fn result_line(der: &[u8]) -> String {
        match parse_certificate(der) {
            Err(NOT_ASCII) => "error: not ASCII".into(),
            Err(e) => format!("error: {e}"),
            Ok(c) => {
                let (kind, exponent) = match &c.public_key {
                    PublicKey::Rsa { exponent, .. } => {
                        let digits: String = exponent.iter().map(|b| format!("{b:02x}")).collect();
                        let digits = digits.trim_start_matches('0');
                        ("rsa", if digits.is_empty() { "0".to_string() } else { digits.to_string() })
                    }
                    PublicKey::Ec { .. } => ("ec", "-".to_string()),
                };
                let key = c.public_key.bytes();
                format!(
                    "{}|{}|{}|{}|{kind}|{}|{}|{exponent}",
                    c.country.as_deref().unwrap_or("None"),
                    c.not_before,
                    c.not_after,
                    c.not_after_unix,
                    sha256_hex(key),
                    key.len()
                )
            }
        }
    }

    #[test]
    fn the_150_real_certificates_read_as_the_python_registry_read_them() {
        let want = registry_python()["certificates"]["bootstrap_part1"].as_array().unwrap().clone();
        let certificates = bootstrap_certificates();
        assert_eq!((certificates.len(), want.len()), (150, 150));
        for (der, want) in certificates.iter().zip(want) {
            assert_eq!(result_line(der), want.as_str().unwrap());
        }
    }

    #[test]
    fn synthetic_certificates_read_as_the_python_registry_read_them() {
        let cases = registry_python()["certificates"]["synthetic"].as_object().unwrap().clone();
        assert!(cases.len() >= 13);
        for (name, case) in cases {
            assert_eq!(result_line(&hex(&case["der"])), case["result"].as_str().unwrap(), "{name}");
        }
    }

    fn source(name: &str) -> Vec<u8> {
        let (kind, which) = name.split_once(':').unwrap();
        match kind {
            "synthetic" => hex(&registry_python()["certificates"]["synthetic"][which]["der"]),
            _ => bootstrap_certificates()[which.parse::<usize>().unwrap()].clone(),
        }
    }

    /// Every single-byte change the Python registry was asked about is accepted or refused the same way, with the
    /// same fields or the same error.
    #[test]
    fn changed_certificates_are_read_or_refused_as_the_python_registry_did() {
        let mutations = registry_python()["certificates"]["mutations"].as_object().unwrap().clone();
        let mut checked = 0;
        for (name, m) in mutations {
            let der = source(&name);
            let results: Vec<&str> = m["results"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
            for case in m["cases"].as_array().unwrap() {
                let offset = case[0].as_u64().unwrap() as usize;
                let mut changed = der.clone();
                changed[offset] = match case[1].as_str().unwrap() {
                    "x01" => der[offset] ^ 0x01,
                    "x80" => der[offset] ^ 0x80,
                    _ => 0xff,
                };
                let mut got = result_line(&changed);
                if !got.starts_with("error") {
                    got = format!("ok:{}", &sha256_hex(got.as_bytes())[..12]);
                }
                assert_eq!(got, results[case[2].as_u64().unwrap() as usize], "{name} offset {offset} {}", case[1]);
                checked += 1;
            }
        }
        assert!(checked > 4000, "{checked}");
    }

    #[test]
    fn cut_and_extended_certificates_are_refused_as_the_python_registry_did() {
        for (name, cases) in registry_python()["certificates"]["truncations"].as_object().unwrap() {
            let der = source(name);
            for case in cases.as_array().unwrap() {
                let length = case[0].as_u64().unwrap() as usize;
                let mut changed = der.clone();
                changed.resize(length, 0);
                assert_eq!(result_line(&changed), case[1].as_str().unwrap(), "{name} cut to {length}");
            }
        }
    }

    #[test]
    fn times_match_the_python_registry() {
        for case in registry_python()["times"].as_array().unwrap() {
            let got = time(case[0].as_u64().unwrap() as u8, &hex(&case[1])).ok();
            let want = case[2].as_array().map(|w| (w[0].as_u64().unwrap(), w[1].as_i64().unwrap()));
            assert_eq!(got, want, "{case}");
        }
    }
}
