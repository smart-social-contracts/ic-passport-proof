//! An independent Rust implementation of the sha256-based identifiers of docs/design/protocol.md section 3, used to
//! check the registry (written in Python) from the outside, and to build the public inputs of test proofs.
use sha2::{Digest, Sha256};

/// BN254 scalar field modulus r, big-endian.
pub const R_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8,
    0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn lp(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `field31(h)`: the first 31 bytes of `h` as a big-endian integer, returned as a 32-byte big-endian word.
pub fn field31(h: [u8; 32]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[1..].copy_from_slice(&h[..31]);
    w
}

pub fn scope_id(registry: &[u8], requester: &[u8], scope: &str) -> [u8; 32] {
    field31(sha256(&[b"ipp/v1/scope", &lp(registry), &lp(requester), &lp(scope.as_bytes())]))
}

pub fn query_hash(mask: u8, min_age: u8) -> [u8; 32] {
    sha256(&[b"ipp/v1/query", &[mask], &[min_age]])
}

pub struct BindingFields<'a> {
    pub registry: &'a [u8],
    pub request_id: u64,
    pub nonce: &'a [u8],
    pub scope_id: [u8; 32],
    pub requester: &'a [u8],
    pub expires_at_ns: u64,
    pub query_hash: [u8; 32],
}

pub fn binding(f: &BindingFields) -> [u8; 32] {
    sha256(&[
        b"ipp/v1/binding",
        &lp(f.registry),
        &f.request_id.to_be_bytes(),
        f.nonce,
        &f.scope_id,
        &lp(f.requester),
        &f.expires_at_ns.to_be_bytes(),
        &f.query_hash,
    ])
}

pub fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

pub fn word_u128(b: &[u8]) -> [u8; 32] {
    assert_eq!(b.len(), 16);
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(b);
    w
}

/// A word from a small seed: random-looking, always below r (top byte zero).
pub fn word_from_seed(seed: &str) -> [u8; 32] {
    field31(sha256(&[b"ipp/test/word", seed.as_bytes()]))
}

pub fn nationality_word(code: &str) -> [u8; 32] {
    assert_eq!(code.len(), 3);
    let mut w = [0u8; 32];
    w[29..].copy_from_slice(code.as_bytes());
    w
}

/// UTC date as YYYYMMDD from nanoseconds since the epoch (proleptic Gregorian, H. Hinnant's civil_from_days).
pub fn yyyymmdd(ns: u64) -> u64 {
    let days = (ns / 1_000_000_000 / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (y as u64) * 10_000 + (m as u64) * 100 + d as u64
}

/// Request circuit public inputs, protocol section 5, in order.
#[derive(Clone, Debug)]
pub struct RequestInputs {
    pub tree_root: [u8; 32],
    pub scope_id: [u8; 32],
    pub binding: [u8; 32],
    pub current_date: u64,
    pub mask: u8,
    pub min_age: u8,
    pub nullifier: [u8; 32],
    pub nationality: [u8; 32],
    pub chip_auth: u8,
}

impl RequestInputs {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(320);
        v.extend_from_slice(&self.tree_root);
        v.extend_from_slice(&self.scope_id);
        v.extend_from_slice(&word_u128(&self.binding[..16]));
        v.extend_from_slice(&word_u128(&self.binding[16..]));
        v.extend_from_slice(&word_u64(self.current_date));
        v.extend_from_slice(&word_u64(self.mask as u64));
        v.extend_from_slice(&word_u64(self.min_age as u64));
        v.extend_from_slice(&self.nullifier);
        v.extend_from_slice(&self.nationality);
        v.extend_from_slice(&word_u64(self.chip_auth as u64));
        v
    }
}

/// The mock verifier's acceptance rule (canisters/mock_verifier): a "proof" is a sha256 commitment to the inputs.
pub fn mock_proof(circuit_id: &str, public_inputs: &[u8]) -> Vec<u8> {
    sha256(&[b"ipp/mock-proof/v1", &(circuit_id.len() as u32).to_be_bytes(), circuit_id.as_bytes(), public_inputs])
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(yyyymmdd(0), 19700101);
        assert_eq!(yyyymmdd(crate::T0_NS), 20261129);
        assert_eq!(yyyymmdd(951_782_400_000_000_000), 20000229);
    }

    #[test]
    fn field31_is_below_r() {
        assert!(field31([0xff; 32]) < R_BE);
    }
}
