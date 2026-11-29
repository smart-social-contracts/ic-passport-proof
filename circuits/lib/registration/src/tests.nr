use crate::{commit_to_dsc, CSCA_TREE_DEPTH, data_groups::read_data_group_hashes};
use common::{
    calculate_certificate_registry_leaf_v1, CertificateTreeLeaf, compute_merkle_root, CSC_CERT_TYPE,
    hash_salt_country_tbs,
};
use utils::{constants::ECONTENT_LENGTH, types::EContentData};

global SHA256_OID: [u8; 11] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// The hash that the test documents list for data group `number`.
fn hash_of(number: u8) -> [u8; 32] {
    [0xA0 + number; 32]
}

/// A version-0 LDS Security Object with SHA-256 hashes of the first `count` data groups in `numbers`.
/// Returns it with its length.
fn security_object<let N: u32>(numbers: [u8; N], count: u32) -> (EContentData, u32) {
    let list_len = count * 39;
    let mut bytes: BoundedVec<u8, ECONTENT_LENGTH> = BoundedVec::new();
    // the outer SEQUENCE holds version (3), algorithm (15) and the list with its header
    push_sequence_header(
        &mut bytes,
        3 + 15 + sequence_header_len(list_len) + list_len,
    );
    bytes.extend_from_array([0x02, 0x01, 0x00]);
    bytes.extend_from_array([0x30, 0x0D]);
    bytes.extend_from_array(SHA256_OID);
    bytes.extend_from_array([0x05, 0x00]);
    push_sequence_header(&mut bytes, list_len);
    for i in 0..count {
        bytes.extend_from_array([0x30, 0x25, 0x02, 0x01, numbers[i], 0x04, 0x20]);
        bytes.extend_from_array(hash_of(numbers[i]));
    }
    (bytes.storage(), bytes.len())
}

fn sequence_header_len(len: u32) -> u32 {
    if len < 128 {
        2
    } else if len < 256 {
        3
    } else {
        4
    }
}

fn push_sequence_header(bytes: &mut BoundedVec<u8, ECONTENT_LENGTH>, len: u32) {
    bytes.push(0x30);
    if len >= 256 {
        bytes.push(0x82);
        bytes.push((len >> 8) as u8);
    } else if len >= 128 {
        bytes.push(0x81);
    }
    bytes.push(len as u8);
}

#[test]
fn reads_dg1_and_dg15() {
    let (e_content, size) = security_object([1, 2, 15], 3);
    let listed = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
    assert(listed.dg1 == hash_of(1));
    assert(listed.has_dg15);
    assert(listed.dg15 == hash_of(15));
}

#[test]
fn a_document_without_dg15_has_none() {
    let (e_content, size) = security_object([1, 2, 14], 3);
    let listed = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
    assert(listed.dg1 == hash_of(1));
    assert(!listed.has_dg15);
    assert(listed.dg15 == [0; 32]);
}

#[test]
fn reads_a_full_list_whatever_its_order() {
    // 16 elements need the two-byte length form
    let (e_content, size) =
        security_object([16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1], 16);
    let listed = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
    assert(listed.dg1 == hash_of(1));
    assert(listed.dg15 == hash_of(15));
}

#[test]
fn reads_a_version_1_object() {
    let (mut e_content, size) = security_object([1, 2], 2);
    // version 1, with 5 more bytes (standing in for ldsVersionInfo) inside the outer SEQUENCE
    e_content[1] += 5;
    e_content[4] = 1;
    let listed = read_data_group_hashes::<32, 11>(e_content, size + 5, SHA256_OID);
    assert(listed.dg1 == hash_of(1));
}

#[test(should_fail_with = "The SOD must list DG1 once")]
fn dg1_must_be_listed() {
    let (e_content, size) = security_object([2, 15], 2);
    let _ = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
}

#[test(should_fail_with = "The SOD must list DG1 once")]
fn dg1_must_not_be_listed_twice() {
    let (e_content, size) = security_object([1, 1], 2);
    let _ = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
}

#[test(should_fail_with = "The SOD lists DG15 twice")]
fn dg15_must_not_be_listed_twice() {
    let (e_content, size) = security_object([1, 15, 15], 3);
    let _ = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
}

#[test(should_fail_with = "The data groups are hashed with another algorithm")]
fn another_hash_algorithm_is_rejected() {
    let (mut e_content, size) = security_object([1, 2], 2);
    e_content[17] = 0x02; // SHA-384
    let _ = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
}

#[test(should_fail_with = "eContent has another length than its DER says")]
fn the_length_must_be_the_der_length() {
    let (e_content, size) = security_object([1, 2], 2);
    let _ = read_data_group_hashes::<32, 11>(e_content, size + 1, SHA256_OID);
}

#[test(should_fail_with = "Malformed data group hash")]
fn a_data_group_hash_of_another_shape_is_rejected() {
    let (mut e_content, size) = security_object([1, 2, 15], 3);
    // the third element claims a 31-byte hash
    e_content[22 + 2 * 39 + 6] = 0x1F;
    let _ = read_data_group_hashes::<32, 11>(e_content, size, SHA256_OID);
}

#[test(should_fail_with = "The data group hashes do not fill their list")]
fn a_list_that_is_not_whole_elements_is_rejected() {
    let (mut e_content, size) = security_object([1, 2], 2);
    // after the two elements, the header of a third one whose hash is missing
    let cut_short = [0x30, 0x25, 0x02, 0x01, 0x03, 0x04, 0x20];
    e_content[1] += 7;
    e_content[21] += 7;
    for i in 0..7 {
        e_content[size + i] = cut_short[i];
    }
    let _ = read_data_group_hashes::<32, 11>(e_content, size + 7, SHA256_OID);
}

#[test(should_fail_with = "Unexpected data after the data group hashes")]
fn version_0_ends_with_the_list() {
    let (mut e_content, size) = security_object([1, 2], 2);
    e_content[1] += 5;
    let _ = read_data_group_hashes::<32, 11>(e_content, size + 5, SHA256_OID);
}

fn trust_anchor_root(
    country: str<3>,
    key: [u8; 96],
    index: Field,
    path: [Field; CSCA_TREE_DEPTH],
) -> Field {
    let leaf = calculate_certificate_registry_leaf_v1(
        CertificateTreeLeaf {
            tags: [0; 3],
            cert_type: CSC_CERT_TYPE,
            country,
            public_key: key,
            expiry: 2051222400,
            fingerprint: 7,
        },
    );
    compute_merkle_root(leaf, index, path)
}

#[test]
fn a_listed_csca_yields_comm_1() {
    let key = [5; 96];
    let path = [9; CSCA_TREE_DEPTH];
    let root = trust_anchor_root("UTO", key, 3, path);
    let comm_1 = commit_to_dsc(root, 3, path, "UTO", key, 2051222400, 7, [1; 700], 11);
    assert(comm_1 == hash_salt_country_tbs(11, "UTO", [1; 700]));
}

#[test(should_fail_with = "The CSCA is not under the trust-anchor root")]
fn a_csca_of_another_country_is_not_listed() {
    let key = [5; 96];
    let path = [9; CSCA_TREE_DEPTH];
    let root = trust_anchor_root("UTO", key, 3, path);
    let _ = commit_to_dsc(root, 3, path, "FRA", key, 2051222400, 7, [1; 700], 11);
}

#[test(should_fail_with = "The CSCA is not under the trust-anchor root")]
fn another_key_is_not_listed() {
    let path = [9; CSCA_TREE_DEPTH];
    let root = trust_anchor_root("UTO", [5; 96], 3, path);
    let _ = commit_to_dsc(root, 3, path, "UTO", [6; 96], 2051222400, 7, [1; 700], 11);
}
