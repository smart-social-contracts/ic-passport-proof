//! The CSCA trust-anchor leaf and tree, exactly as the CSCA->DSC circuits (`reg_dsc_*`) open them
//! (crypto-py/ipp_crypto/csca.py and packing.py; the leaf is ZKPassport's, leaf version 1):
//!
//! ```text
//! leaf      = Poseidon2(0, 0, 0, int(u8(1) || country[3] || u32be(not_after)), fingerprint, *pack_be_31(public_key))
//! csca_root = root of the depth-16 tree of the leaves
//! ```
//!
//! `public_key` is the RSA modulus, big-endian in key-size bytes, or the EC point's X || Y. The RSA exponent is not
//! in the leaf; each RSA circuit fixes it, and the registry refuses any other (proposals.rs).
use ark_ff::Zero;
use sha2::{Digest, Sha256};

use super::countries::StateCode;
use super::merkle;
use super::poseidon2::{field_from_short_bytes, hash, FieldElement};

const CERT_TYPE_CSCA: u8 = 1;

/// The first 31 bytes of a 32-byte hash as a big-endian integer: always below the field modulus.
pub fn field31(digest: &[u8; 32]) -> FieldElement {
    field_from_short_bytes(&digest[..31])
}

/// Bytes as big-endian 31-byte integers, last chunk first: `pack_be_bytes_into_fields` of the reused ZKPassport
/// `utils` library. When the length is not a multiple of 31 it is the first chunk that is short.
pub fn pack_be_31(data: &[u8]) -> Vec<FieldElement> {
    assert!(!data.is_empty(), "nothing to pack");
    let first = match data.len() % 31 {
        0 => 31,
        short => short,
    };
    let mut chunks = vec![field_from_short_bytes(&data[..first])];
    chunks.extend(data[first..].chunks(31).map(field_from_short_bytes));
    chunks.reverse();
    chunks
}

/// The fingerprint the registry puts in a leaf: field31(sha256(certificate DER)).
pub fn fingerprint(certificate_der: &[u8]) -> FieldElement {
    field31(&Sha256::digest(certificate_der).into())
}

/// The trust-anchor leaf of one CSCA certificate for one issuing-state code.
pub fn leaf(country: StateCode, public_key: &[u8], not_after: u32, fingerprint: FieldElement) -> FieldElement {
    let mut meta = vec![CERT_TYPE_CSCA];
    meta.extend_from_slice(&country);
    meta.extend_from_slice(&not_after.to_be_bytes());
    let zero = FieldElement::zero();
    let mut inputs = vec![zero, zero, zero, field_from_short_bytes(&meta), fingerprint];
    inputs.extend(pack_be_31(public_key));
    hash(&inputs)
}

/// The trust-anchor root of the leaves in index order, or None if they do not fit the tree.
pub fn root(leaves: &[FieldElement]) -> Option<FieldElement> {
    merkle::root(leaves, merkle::CSCA_TREE_DEPTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::poseidon2::{field, word};
    use crate::test_support::{crypto_py, hex, noir, word_of};

    fn fe(v: &serde_json::Value) -> FieldElement {
        field(&word_of(v)).expect("a field element")
    }

    fn code(v: &serde_json::Value) -> StateCode {
        v.as_str().unwrap().as_bytes().try_into().unwrap()
    }

    #[test]
    fn leaves_match_crypto_py() {
        let cases = crypto_py()["csca_leaf"].as_array().unwrap().clone();
        assert!(cases.len() >= 10);
        for c in cases {
            let got = leaf(code(&c["country"]), &hex(&c["public_key"]), c["not_after"].as_u64().unwrap() as u32, fe(&c["fingerprint"]));
            assert_eq!(word(got), word_of(&c["leaf"]), "key of {} bytes", hex(&c["public_key"]).len());
        }
    }

    #[test]
    fn leaves_and_packing_match_noir() {
        let v = noir();
        let (i, o) = (&v["inputs"], &v["outputs"]);
        let not_after = u32::from_str_radix(i["csca_expiry"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        for (key, want) in [("rsa_4096_key", "csca_leaf_rsa_4096"), ("p384_key", "csca_leaf_p384")] {
            let got = leaf(code(&i["country"]), &hex(&i[key]), not_after, fe(&i["csca_fingerprint"]));
            assert_eq!(word(got), word_of(&o[want]), "{key}");
        }
        let packed: Vec<_> = pack_be_31(b"UTO").into_iter().map(word).collect();
        assert_eq!(packed, o["pack_3"].as_array().unwrap().iter().map(word_of).collect::<Vec<_>>());
        let mut dg1 = hex(&i["dg1"]);
        dg1.resize(95, 0);
        let packed: Vec<_> = pack_be_31(&dg1).into_iter().map(word).collect();
        assert_eq!(packed, o["pack_95"].as_array().unwrap().iter().map(word_of).collect::<Vec<_>>());
    }

    /// The registry never computes a document leaf (it is a proof's output), but the hash and the packing it shares
    /// with the phone must give the leaf the circuits give: `document_leaf` and `dg15_hash` of ipp_crypto/document.py.
    #[test]
    fn the_document_leaf_of_the_circuits_follows_from_the_same_hash_and_packing() {
        let v = noir();
        let (i, o) = (&v["inputs"], &v["outputs"]);
        let padded = |name: &str, size: usize| {
            let mut bytes = hex(&i[name]);
            bytes.resize(size, 0);
            bytes
        };
        let dg15 = hex(&i["dg15"]);
        let mut dg15_inputs = vec![FieldElement::from(dg15.len() as u128)];
        dg15_inputs.extend(pack_be_31(&padded("dg15", 640)));
        let dg15_hash = hash(&dg15_inputs);
        assert_eq!(word(dg15_hash), word_of(&o["dg15_hash"]));
        let salt = fe(&i["fields"][4]);
        let secret = fe(&o["private_nullifier_rsa_2048"]);
        for (dg15_hash, want) in [(dg15_hash, "leaf"), (FieldElement::zero(), "leaf_without_dg15")] {
            let mut inputs = vec![salt];
            inputs.extend(pack_be_31(&padded("dg1", 95)));
            inputs.extend([secret, dg15_hash]);
            assert_eq!(word(hash(&inputs)), word_of(&o[want]), "{want}");
        }
        // nullifier = Poseidon2(private_nullifier, scope_id)
        assert_eq!(word(hash(&[secret, fe(&i["fields"][5])])), word_of(&o["nullifier"]));
    }

    #[test]
    fn fingerprints_and_roots_match_crypto_py() {
        let v = crypto_py();
        for c in v["csca_fingerprint"].as_array().unwrap() {
            assert_eq!(word(fingerprint(&hex(&c["der"]))), word_of(&c["fingerprint"]));
        }
        for c in v["csca_root"].as_array().unwrap() {
            let leaves: Vec<_> = c["leaves"].as_array().unwrap().iter().map(fe).collect();
            assert_eq!(word(root(&leaves).unwrap()), word_of(&c["root"]), "{} leaves", leaves.len());
        }
    }
}
