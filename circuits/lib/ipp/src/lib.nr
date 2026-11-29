// The formats that are ours (docs/design/protocol.md): the document leaf written by registration and what the
// request circuits derive from its opening. crypto-py/ipp_crypto/document.py mirrors every function here, and
// crypto-py/tests/vectors/noir.json holds their outputs for inputs chosen by circuits/vectors/generate.py.
use poseidon::poseidon2::Poseidon2;
use utils::{check_zero_padding, constants::DG1_LENGTH, pack_be_bytes_into_fields, types::DG1Data};

/// Depth of the registry's document tree.
pub global DOCUMENT_TREE_DEPTH: u32 = 24;

/// Largest DG15 file a leaf can commit to. An RSA-2048 key takes 298 bytes, an explicit-parameter
/// 521-bit EC key about 600.
pub global DG15_MAX_LENGTH: u32 = 640;

global DG1_FIELDS: u32 = (DG1_LENGTH + 30) / 31;
global DG15_FIELDS: u32 = (DG15_MAX_LENGTH + 30) / 31;

/// Commitment to a DG15 file (the Active Authentication public key, as read from the chip), and 0 for no file
/// (`dg15_len` 0): the value a leaf carries when the SOD lists no DG15.
pub fn dg15_hash(dg15: [u8; DG15_MAX_LENGTH], dg15_len: u32) -> Field {
    assert(dg15_len <= DG15_MAX_LENGTH, "DG15 is longer than a leaf can commit to");
    check_zero_padding(dg15, dg15_len);
    let packed: [Field; DG15_FIELDS] = pack_be_bytes_into_fields::<DG15_MAX_LENGTH, _, 31>(dg15);
    let mut inputs: [Field; 1 + DG15_FIELDS] = [0; 1 + DG15_FIELDS];
    inputs[0] = dg15_len as Field;
    for i in 0..DG15_FIELDS {
        inputs[1 + i] = packed[i];
    }
    // Hashed in any case and then dropped for an empty file: a hash inside a branch costs far more gates.
    let hash = Poseidon2::hash(inputs, 1 + DG15_FIELDS);
    if dg15_len == 0 {
        0
    } else {
        hash
    }
}

/// The document leaf: what registration appends to the document tree and a request proof opens.
/// `dg15_hash` is 0 when the SOD lists no DG15.
pub fn document_leaf(
    salt: Field,
    dg1: DG1Data,
    private_nullifier: Field,
    dg15_hash: Field,
) -> Field {
    let packed_dg1: [Field; DG1_FIELDS] = pack_be_bytes_into_fields::<DG1_LENGTH, _, 31>(dg1);
    let mut inputs: [Field; 3 + DG1_FIELDS] = [0; 3 + DG1_FIELDS];
    inputs[0] = salt;
    for i in 0..DG1_FIELDS {
        inputs[1 + i] = packed_dg1[i];
    }
    inputs[1 + DG1_FIELDS] = private_nullifier;
    inputs[2 + DG1_FIELDS] = dg15_hash;
    Poseidon2::hash(inputs, 3 + DG1_FIELDS)
}

/// One identifier per document and scope (protocol section 3).
pub fn scoped_nullifier(private_nullifier: Field, scope_id: Field) -> Field {
    Poseidon2::hash([private_nullifier, scope_id], 2)
}

/// The 8-byte Active Authentication challenge: binding[0:8], the top half of `binding_hi`.
pub fn aa_challenge(binding_hi: Field) -> [u8; 8] {
    // to_be_bytes also constrains binding_hi to 128 bits
    let bytes: [u8; 16] = binding_hi.to_be_bytes();
    let mut challenge: [u8; 8] = [0; 8];
    for i in 0..8 {
        challenge[i] = bytes[i];
    }
    challenge
}

mod tests;
