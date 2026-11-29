use crate::{
    answer,
    CHIP_AUTH_AA_FRESH,
    CHIP_AUTH_AA_SKIPPED,
    CHIP_AUTH_NONE_UNSUPPORTED,
    dates::{age_on, expiry_date},
    Document,
};
use common::compute_merkle_root;
use ipp::{document_leaf, DOCUMENT_TREE_DEPTH, scoped_nullifier};
use utils::constants::SAMPLE_DG1;

// SAMPLE_DG1: nationality AUS, born 12 Nov 1988, expires 1 Jan 2030
global TODAY: u32 = 20261129;
global AUS: Field = 0x415553;

fn sample_document() -> Document {
    Document {
        leaf_salt: 3,
        dg1: SAMPLE_DG1,
        private_nullifier: 5,
        dg15_hash: 0,
        leaf_index: 6,
        leaf_path: [8; DOCUMENT_TREE_DEPTH],
    }
}

fn root_of(document: Document) -> Field {
    let leaf = document_leaf(
        document.leaf_salt,
        document.dg1,
        document.private_nullifier,
        document.dg15_hash,
    );
    compute_merkle_root(leaf, document.leaf_index, document.leaf_path)
}

fn answer_sample(
    current_date: u32,
    mask: u8,
    min_age: u8,
    chip_auth: Field,
) -> (Field, Field, Field) {
    let document = sample_document();
    answer(
        root_of(document),
        77,
        1,
        2,
        current_date,
        mask,
        min_age,
        document,
        chip_auth,
    )
}

#[test]
fn age_counts_completed_years() {
    let born = "881112".as_bytes();
    assert(age_on(born, 20261111) == 37);
    assert(age_on(born, 20261112) == 38);
    assert(age_on(born, 20261129) == 38);
    assert(age_on(born, 20270101) == 38);
}

#[test]
fn age_takes_the_latest_century_that_is_not_in_the_future() {
    assert(age_on("251130".as_bytes(), 20261129) == 0);
    assert(age_on("261129".as_bytes(), 20261129) == 0);
    assert(age_on("261130".as_bytes(), 20261129) == 99);
    assert(age_on("000101".as_bytes(), 20261129) == 26);
    assert(age_on("990101".as_bytes(), 21050101) == 6);
    assert(age_on("050101".as_bytes(), 21050101) == 0);
}

#[test(should_fail_with = "The MRZ date is not numeric")]
fn an_unknown_birth_date_gives_no_age() {
    let _ = age_on("88<<<<".as_bytes(), 20261129);
}

#[test]
fn the_first_and_last_month_and_day_are_dates() {
    assert(age_on("080101".as_bytes(), 20260101) == 18);
    assert(age_on("081231".as_bytes(), 20261230) == 17);
    assert(age_on("081231".as_bytes(), 20261231) == 18);
}

// Read as the earliest date of 2008, a birth date of 080000 would be 18 on 1 January 2026, whenever in 2008
// the holder was born.
#[test(should_fail_with = "The MRZ date has no such month")]
fn a_birth_date_with_month_00_gives_no_age() {
    let _ = age_on("080000".as_bytes(), 20260101);
}

#[test(should_fail_with = "The MRZ date has no such day")]
fn a_birth_date_with_day_00_gives_no_age() {
    let _ = age_on("080100".as_bytes(), 20260101);
}

#[test(should_fail_with = "The MRZ date has no such month")]
fn a_birth_date_with_month_13_gives_no_age() {
    let _ = age_on("081301".as_bytes(), 20260101);
}

#[test(should_fail_with = "The MRZ date has no such day")]
fn a_birth_date_with_day_32_gives_no_age() {
    let _ = age_on("080132".as_bytes(), 20260101);
}

#[test(should_fail_with = "The MRZ date has no such month")]
fn an_expiry_date_needs_a_real_month_too() {
    let _ = expiry_date("301301".as_bytes(), 20261129);
}

#[test]
fn expiry_takes_the_century_near_the_current_date() {
    assert(expiry_date("300101".as_bytes(), 20261129) == 20300101);
    assert(expiry_date("250101".as_bytes(), 20261129) == 20250101);
    assert(expiry_date("560101".as_bytes(), 20261129) == 20560101);
    assert(expiry_date("570101".as_bytes(), 20261129) == 19570101);
    assert(expiry_date("050101".as_bytes(), 20951129) == 21050101);
    assert(expiry_date("990101".as_bytes(), 21011129) == 20990101);
}

#[test]
fn discloses_nothing_when_nothing_is_asked() {
    let (nullifier, nationality, chip_auth) =
        answer_sample(TODAY, 0, 0, CHIP_AUTH_NONE_UNSUPPORTED);
    assert(nullifier == scoped_nullifier(5, 77));
    assert(nationality == 0);
    assert(chip_auth == CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test]
fn answers_a_full_query() {
    let (_, nationality, chip_auth) = answer_sample(TODAY, 15, 38, CHIP_AUTH_AA_FRESH);
    assert(nationality == AUS);
    assert(chip_auth == CHIP_AUTH_AA_FRESH);
}

#[test(should_fail_with = "Younger than the query requires")]
fn too_young_fails() {
    let _ = answer_sample(TODAY, 2, 39, CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test(should_fail_with = "min_age without the age query")]
fn min_age_needs_the_age_bit() {
    let _ = answer_sample(TODAY, 1, 18, CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test]
fn valid_through_the_expiry_date() {
    let _ = answer_sample(20300101, 4, 0, CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test(should_fail_with = "The document has expired")]
fn expired_fails() {
    let _ = answer_sample(20300102, 4, 0, CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test]
fn an_expired_document_still_answers_other_queries() {
    let (_, nationality, _) = answer_sample(20300102, 3, 18, CHIP_AUTH_NONE_UNSUPPORTED);
    assert(nationality == AUS);
}

#[test(should_fail_with = "The query requires Active Authentication")]
fn the_aa_bit_refuses_a_skipped_signature() {
    let _ = answer_sample(TODAY, 8, 0, CHIP_AUTH_AA_SKIPPED);
}

#[test(should_fail_with = "Unknown query bits")]
fn unknown_mask_bits_fail() {
    let _ = answer_sample(TODAY, 16, 0, CHIP_AUTH_NONE_UNSUPPORTED);
}

#[test(should_fail_with = "The document is not in the tree")]
fn another_leaf_is_not_in_the_tree() {
    let document = sample_document();
    let root = root_of(document);
    let mut other = document;
    other.private_nullifier = 6;
    let _ = answer(
        root,
        77,
        1,
        2,
        TODAY,
        0,
        0,
        other,
        CHIP_AUTH_NONE_UNSUPPORTED,
    );
}

#[test(should_fail_with = "The document is not in the tree")]
fn a_leaf_with_dg15_cannot_be_opened_without_it() {
    let mut document = sample_document();
    document.dg15_hash = 1234;
    let root = root_of(document);
    document.dg15_hash = 0;
    let _ = answer(
        root,
        77,
        1,
        2,
        TODAY,
        0,
        0,
        document,
        CHIP_AUTH_NONE_UNSUPPORTED,
    );
}

#[test(should_fail)]
fn a_binding_word_over_128_bits_fails() {
    let document = sample_document();
    let _ = answer(
        root_of(document),
        77,
        0x01_00000000000000000000000000000000,
        2,
        TODAY,
        0,
        0,
        document,
        CHIP_AUTH_NONE_UNSUPPORTED,
    );
}
