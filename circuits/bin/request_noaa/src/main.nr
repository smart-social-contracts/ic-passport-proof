// A request answered without Active Authentication (protocol sections 4 and 5).
// chip_auth is 0 (none_unsupported) when the leaf commits to no DG15 and 2 (aa_skipped) when it commits to one:
// a document that has an Active Authentication key cannot claim to have none.
use ipp::DOCUMENT_TREE_DEPTH;
use request::{answer, CHIP_AUTH_AA_SKIPPED, CHIP_AUTH_NONE_UNSUPPORTED, Document};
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
    dg15_hash: Field,
    leaf_index: Field,
    leaf_path: [Field; DOCUMENT_TREE_DEPTH],
) -> pub (Field, Field, Field) {
    let chip_auth = if dg15_hash == 0 {
        CHIP_AUTH_NONE_UNSUPPORTED
    } else {
        CHIP_AUTH_AA_SKIPPED
    };
    let document = Document { leaf_salt, dg1, private_nullifier, dg15_hash, leaf_index, leaf_path };
    answer(
        tree_root,
        scope_id,
        binding_hi,
        binding_lo,
        current_date,
        mask,
        min_age,
        document,
        chip_auth,
    )
}
