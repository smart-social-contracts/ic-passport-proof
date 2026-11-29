// What every request circuit proves (protocol sections 4 and 5): the prover opens a leaf of the document tree,
// the document satisfies the query, and here are its nullifier for this scope and what was asked to be disclosed.
// The circuits differ only in how they establish `chip_auth`.
pub mod dates;
mod tests;

use common::compute_merkle_root;
use dates::{age_on, expiry_date};
use ipp::{document_leaf, DOCUMENT_TREE_DEPTH, scoped_nullifier};
use utils::{get_dob_from_mrz, get_expiry_date_from_mrz, get_nationality_from_mrz, types::DG1Data};

// chip_auth (protocol section 4)
pub global CHIP_AUTH_NONE_UNSUPPORTED: Field = 0;
pub global CHIP_AUTH_AA_FRESH: Field = 1;
pub global CHIP_AUTH_AA_SKIPPED: Field = 2;

// Query mask bits (protocol section 4)
global MASK_NATIONALITY: u8 = 1;
global MASK_AGE: u8 = 2;
global MASK_NOT_EXPIRED: u8 = 4;
global MASK_AA_FRESH: u8 = 8;

/// The opening of a document leaf and its place in the tree: the private inputs of every request circuit.
pub struct Document {
    pub leaf_salt: Field,
    pub dg1: DG1Data,
    pub private_nullifier: Field,
    /// The leaf's commitment to DG15, 0 for a document without one (ipp::dg15_hash)
    pub dg15_hash: Field,
    pub leaf_index: Field,
    pub leaf_path: [Field; DOCUMENT_TREE_DEPTH],
}

/// Checks the request against the document and returns the circuit outputs (nullifier, nationality, chip_auth).
/// The seven public inputs are passed through as they are; the registry compares them with its request.
pub fn answer(
    tree_root: Field,
    scope_id: Field,
    binding_hi: Field,
    binding_lo: Field,
    current_date: u32,
    mask: u8,
    min_age: u8,
    document: Document,
    chip_auth: Field,
) -> (Field, Field, Field) {
    // The binding is not used by the statement; being a public input ties the proof to it. Each word is half
    // of a hash.
    binding_hi.assert_max_bit_size::<128>();
    binding_lo.assert_max_bit_size::<128>();

    let leaf = document_leaf(
        document.leaf_salt,
        document.dg1,
        document.private_nullifier,
        document.dg15_hash,
    );
    assert(
        compute_merkle_root(leaf, document.leaf_index, document.leaf_path) == tree_root,
        "The document is not in the tree",
    );

    let nationality = check_query(document.dg1, current_date, mask, min_age, chip_auth);
    (scoped_nullifier(document.private_nullifier, scope_id), nationality, chip_auth)
}

/// Asserts what the query asks to be true and returns the nationality to disclose, or 0 when it is not asked.
fn check_query(dg1: DG1Data, current_date: u32, mask: u8, min_age: u8, chip_auth: Field) -> Field {
    assert(mask < 16, "Unknown query bits");

    if (mask & MASK_AGE) != 0 {
        let age = age_on(get_dob_from_mrz(dg1), current_date);
        assert(age >= min_age as u32, "Younger than the query requires");
    } else {
        assert(min_age == 0, "min_age without the age query");
    }

    if (mask & MASK_NOT_EXPIRED) != 0 {
        let expiry = expiry_date(get_expiry_date_from_mrz(dg1), current_date);
        assert(expiry >= current_date, "The document has expired");
    }

    if (mask & MASK_AA_FRESH) != 0 {
        assert(chip_auth == CHIP_AUTH_AA_FRESH, "The query requires Active Authentication");
    }

    if (mask & MASK_NATIONALITY) != 0 {
        // "D<<" comes out as "DEU"
        let code = get_nationality_from_mrz(dg1);
        (code[0] as Field) * 65536 + (code[1] as Field) * 256 + (code[2] as Field)
    } else {
        0
    }
}
