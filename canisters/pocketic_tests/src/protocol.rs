//! An independent implementation of the sha256-based identifiers of docs/design/protocol.md section 3, used to
//! check the registry from the outside, and to build the public inputs of test proofs.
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

/// The acceptance rule of the registry's `mock-verifier` build (canisters/registry/src/verifier.rs): a "proof" is a
/// sha256 commitment to the inputs.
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

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The vectors of crypto-py/tests/test_request.py and canisters/registry/tests/vectors, from this implementation.
    #[test]
    fn known_answers() {
        let reg = [0, 0, 0, 0, 0, 0, 0, 1, 1, 1];
        let req = [2u8; 29];
        let nonce: Vec<u8> = (0..32).collect();
        let sid = scope_id(&reg, &req, "age-check");
        assert_eq!(hex(&sid), "00ca30540cced81b55256e0ff6d11d3f12b65330daba7e8031e41d4dc034a36f");
        let qh = query_hash(3, 18);
        assert_eq!(hex(&qh), "2fde298f3948f5f2e5611a1a83373e2630807ba6200dcf12ec73d62386b72250");
        let b = binding(&BindingFields {
            registry: &reg,
            request_id: 7,
            nonce: &nonce,
            scope_id: sid,
            requester: &req,
            expires_at_ns: 1795953900000000000,
            query_hash: qh,
        });
        assert_eq!(hex(&b), "fe0661fd9fc4f72b0630d29aba5a481e71065e546caf4e34c8f829a4867df8d9");

        let reg = [0, 0, 0, 0, 1, 0x50, 0, 1, 1, 1];
        let req = [0, 0, 0, 0, 1, 0x50, 0, 2, 1, 1];
        let sid = scope_id(&reg, &req, "members/2026");
        assert_eq!(hex(&sid), "00d3cfbb52befde00a05f17060fa6c7ee656eac010c03be32ba5ffdc6c769afa");
        let qh = query_hash(7, 18);
        let b = binding(&BindingFields {
            registry: &reg,
            request_id: 42,
            nonce: &nonce,
            scope_id: sid,
            requester: &req,
            expires_at_ns: 1795000000000000000,
            query_hash: qh,
        });
        assert_eq!(hex(&b), "750de5552777822f4ff4bdc641c964fbc39dd27a7657298814f362248df2c3cd");
    }

    #[test]
    fn field31_is_below_r() {
        assert!(field31([0xff; 32]) < R_BE);
    }
}
