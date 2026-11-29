use crate::{aa_challenge, dg15_hash, DG15_MAX_LENGTH, document_leaf, scoped_nullifier};
use utils::constants::SAMPLE_DG1;

fn sample_dg15() -> [u8; DG15_MAX_LENGTH] {
    let mut dg15 = [0; DG15_MAX_LENGTH];
    for i in 0..165 {
        dg15[i] = (i + 1) as u8;
    }
    dg15
}

#[test]
fn dg15_hash_depends_on_the_length() {
    let mut dg15 = sample_dg15();
    // a file that ends in a zero byte must not hash like the same file without it
    dg15[164] = 0;
    assert(dg15_hash(dg15, 165) != dg15_hash(dg15, 164));
}

#[test(should_fail_with = "Array is not zero-padded")]
fn dg15_hash_rejects_bytes_after_the_length() {
    let _ = dg15_hash(sample_dg15(), 164);
}

#[test(should_fail_with = "DG15 is longer than a leaf can commit to")]
fn dg15_hash_rejects_a_length_past_the_array() {
    let _ = dg15_hash([0; DG15_MAX_LENGTH], DG15_MAX_LENGTH + 1);
}

#[test]
fn no_dg15_commits_to_zero() {
    assert(dg15_hash([0; DG15_MAX_LENGTH], 0) == 0);
}

#[test]
fn leaf_commits_to_every_part() {
    let key = dg15_hash(sample_dg15(), 165);
    let leaf = document_leaf(1, SAMPLE_DG1, 2, key);
    let mut other_dg1 = SAMPLE_DG1;
    other_dg1[10] = 0x41;
    assert(leaf != document_leaf(3, SAMPLE_DG1, 2, key));
    assert(leaf != document_leaf(1, other_dg1, 2, key));
    assert(leaf != document_leaf(1, SAMPLE_DG1, 3, key));
    assert(leaf != document_leaf(1, SAMPLE_DG1, 2, 0));
}

#[test]
fn nullifier_differs_per_scope() {
    assert(scoped_nullifier(7, 1) != scoped_nullifier(7, 2));
    assert(scoped_nullifier(7, 1) != scoped_nullifier(8, 1));
}

#[test]
fn challenge_is_the_top_half_of_binding_hi() {
    let challenge = aa_challenge(0x0102030405060708_090a0b0c0d0e0f10);
    assert(challenge == [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test(should_fail)]
fn challenge_rejects_a_binding_word_over_128_bits() {
    let _ = aa_challenge(0x01_00000000000000000000000000000000);
}
