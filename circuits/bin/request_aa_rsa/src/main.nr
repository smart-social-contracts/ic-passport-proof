// A request answered with Active Authentication by an RSA key (protocol sections 4 and 5): the chip signed
// the challenge binding[0:8] of this request with the key of the DG15 the leaf commits to. chip_auth is 1.
// Keys of 1024, 1536 and 2048 bits, e = 65537 or 3, SHA-1 or SHA-256: one circuit, so the circuit used does
// not tell these apart.
use aa::{dg15::rsa_public_key, MAX_KEY_SIZE, verify_rsa_signature};
use ipp::{aa_challenge, dg15_hash, DG15_MAX_LENGTH, DOCUMENT_TREE_DEPTH};
use request::{answer, CHIP_AUTH_AA_FRESH, Document};
use utils::types::DG1Data;

fn main(
    tree_root: pub Field,
    scope_id: pub Field,
    binding_hi: pub Field,
    binding_lo: pub Field,
    current_date: pub u32,
    mask: pub u8,
    min_age: pub u8,
    leaf_salt: Field,
    dg1: DG1Data,
    private_nullifier: Field,
    dg15: [u8; DG15_MAX_LENGTH],
    dg15_len: u32,
    leaf_index: Field,
    leaf_path: [Field; DOCUMENT_TREE_DEPTH],
    // The chip's answer to INTERNAL AUTHENTICATE, big-endian in 256 bytes. It never leaves the phone.
    aa_signature: [u8; MAX_KEY_SIZE],
    aa_redc_param: [u8; MAX_KEY_SIZE + 1],
) -> pub (Field, Field, Field) {
    let key = rsa_public_key(dg15, dg15_len);
    verify_rsa_signature(key, aa_signature, aa_redc_param, aa_challenge(binding_hi));

    let document = Document {
        leaf_salt,
        dg1,
        private_nullifier,
        dg15_hash: dg15_hash(dg15, dg15_len),
        leaf_index,
        leaf_path,
    };
    answer(
        tree_root,
        scope_id,
        binding_hi,
        binding_lo,
        current_date,
        mask,
        min_age,
        document,
        CHIP_AUTH_AA_FRESH,
    )
}
