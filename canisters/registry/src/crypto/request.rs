//! Request identifiers of protocol section 3 (crypto-py/ipp_crypto/request.py): scope_id, query_hash, binding and
//! aa_challenge. Principals and canister ids are their raw bytes, not their text form.
use sha2::{Digest, Sha256};

use super::poseidon2::Word;

/// Length-prefixed bytes: u32be(len(data)) || data.
fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// A scope, namespaced by the registry and the requester, as a field element: field31 of the hash, so the first
/// byte of the word is zero.
pub fn scope_id(registry: &[u8], requester: &[u8], scope: &str) -> Word {
    let digest = sha256(&[b"ipp/v1/scope", &lp(registry), &lp(requester), &lp(scope.as_bytes())]);
    let mut word = [0; 32];
    word[1..].copy_from_slice(&digest[..31]);
    word
}

pub fn query_hash(mask: u8, min_age: u8) -> [u8; 32] {
    sha256(&[b"ipp/v1/query", &[mask, min_age]])
}

pub struct Binding<'a> {
    pub registry: &'a [u8],
    pub request_id: u64,
    pub nonce: &'a [u8; 32],
    pub scope_id: &'a Word,
    pub requester: &'a [u8],
    pub expires_at_ns: u64,
    pub query_hash: &'a [u8; 32],
}

/// The 32-byte binding of a request.
pub fn binding(b: &Binding) -> [u8; 32] {
    sha256(&[
        b"ipp/v1/binding",
        &lp(b.registry),
        &b.request_id.to_be_bytes(),
        b.nonce,
        b.scope_id,
        &lp(b.requester),
        &b.expires_at_ns.to_be_bytes(),
        b.query_hash,
    ])
}

/// (binding_hi, binding_lo): the binding as the two 128-bit public inputs of a request proof.
pub fn binding_words(binding: &[u8; 32]) -> (Word, Word) {
    let (mut hi, mut lo) = ([0; 32], [0; 32]);
    hi[16..].copy_from_slice(&binding[..16]);
    lo[16..].copy_from_slice(&binding[16..]);
    (hi, lo)
}

/// The 8-byte Active Authentication challenge (RND.IFD) the chip signs for this request.
pub fn aa_challenge(binding: &[u8; 32]) -> [u8; 8] {
    binding[..8].try_into().expect("8 of 32 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{crypto_py, hex, noir, word_of};

    #[test]
    fn identifiers_match_crypto_py() {
        let cases = crypto_py()["request"].as_array().unwrap().clone();
        assert!(cases.len() >= 5);
        for c in cases {
            let (registry, requester) = (hex(&c["registry"]), hex(&c["requester"]));
            let sid = scope_id(&registry, &requester, c["scope"].as_str().unwrap());
            assert_eq!(sid, word_of(&c["scope_id"]));
            let query = query_hash(c["mask"].as_u64().unwrap() as u8, c["min_age"].as_u64().unwrap() as u8);
            assert_eq!(query.to_vec(), hex(&c["query_hash"]));
            let nonce: [u8; 32] = hex(&c["nonce"]).try_into().unwrap();
            let b = binding(&Binding {
                registry: &registry,
                request_id: c["request_id"].as_u64().unwrap(),
                nonce: &nonce,
                scope_id: &sid,
                requester: &requester,
                expires_at_ns: c["expires_at_ns"].as_u64().unwrap(),
                query_hash: &query,
            });
            assert_eq!(b.to_vec(), hex(&c["binding"]));
            assert_eq!(binding_words(&b), (word_of(&c["binding_hi"]), word_of(&c["binding_lo"])));
            assert_eq!(aa_challenge(&b).to_vec(), hex(&c["aa_challenge"]));
        }
    }

    /// The request circuit takes the challenge from binding_hi (circuits/vectors).
    #[test]
    fn the_challenge_is_the_one_the_circuit_derives() {
        let v = noir();
        let hi = word_of(&v["inputs"]["binding_hi"]);
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(&hi[16..]);
        assert_eq!(binding_words(&b).0, hi);
        let want: Vec<u8> = v["outputs"]["aa_challenge"].as_array().unwrap().iter().map(|byte| word_of(byte)[31]).collect();
        assert_eq!(aa_challenge(&b).to_vec(), want);
    }
}
