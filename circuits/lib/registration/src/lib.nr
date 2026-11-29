// What our registration circuits add to the reused ZKPassport checks (protocol sections 2 and 6):
// the trust-anchor root of `reg_dsc_*` and the document leaf of `reg_dg_*`.
pub mod data_groups;
mod tests;

use common::{
    CertificateTreeLeaf, compute_certificate_tree_root_using_hash_path_v1, CSC_CERT_TYPE,
    get_country_from_dg1, hash_salt_country_signed_attr_dg1_e_content_private_nullifier,
    hash_salt_country_tbs,
};
use data_groups::read_data_group_hashes;
use ipp::{dg15_hash, DG15_MAX_LENGTH, document_leaf};
use utils::{
    check_zero_padding,
    is_subarray_in_array,
    types::{Alpha3CountryCode, DG1Data, EContentData, SignedAttrsData},
};

/// Depth of the registry's CSCA tree.
pub global CSCA_TREE_DEPTH: u32 = 16;

/// CSCA -> DSC: the CSCA whose signature on the DSC certificate was just verified is a trust anchor under
/// `csca_root`. Returns comm_1, which hands the issuing state and the DSC certificate to `reg_sod_*`.
///
/// Adapted from ZKPassport's `commit_to_dsc`: the same leaf (version 1, tags 0), but `csca_root` is the root of
/// the certificate tree itself, without their registry-root wrapper around it.
pub fn commit_to_dsc<let KEY_SIZE: u32, let TBS_SIZE: u32>(
    csca_root: Field,
    csca_index: Field,
    csca_path: [Field; CSCA_TREE_DEPTH],
    country: Alpha3CountryCode,
    csca_public_key: [u8; KEY_SIZE],
    csca_expiry: u32,
    csca_fingerprint: Field,
    tbs_certificate: [u8; TBS_SIZE],
    salt: Field,
) -> Field {
    let leaf = CertificateTreeLeaf {
        tags: [0; 3],
        cert_type: CSC_CERT_TYPE,
        country,
        public_key: csca_public_key,
        expiry: csca_expiry,
        fingerprint: csca_fingerprint,
    };
    let root = compute_certificate_tree_root_using_hash_path_v1(leaf, csca_index, csca_path);
    assert(root == csca_root, "The CSCA is not under the trust-anchor root");
    hash_salt_country_tbs(salt, country, tbs_certificate)
}

/// SOD -> data groups: everything `reg_dg_*` proves apart from the hashing, which depends on the algorithms.
/// The caller hashes DG1, DG15 and eContent and passes the digests.
///
/// Two hashes are at work, and a document may use two different ones (a SOD can list SHA-1 data group hashes
/// under a SignerInfo that digests with SHA-256). `data_group_oid` names the one of the data groups, the
/// `hashAlgorithm` of the LDS Security Object; the digest of eContent is of the one the signed attributes
/// hold, the SignerInfo's `digestAlgorithm`. Each has its own size.
///
/// - the inputs are the ones `reg_sod_*` committed to in comm_2;
/// - eContent is what the signed attributes sign;
/// - DG1 is the file whose hash eContent lists;
/// - DG15 is the file eContent lists, or eContent lists none.
///
/// Returns the document leaf. It commits to DG15, or to 0 when there is none: the SOD is signed, so a document
/// with an Active Authentication key cannot get a leaf that says it has none.
pub fn commit_to_leaf<let DATA_GROUP_HASH_SIZE: u32, let E_CONTENT_HASH_SIZE: u32, let OID_SIZE: u32>(
    comm_2: Field,
    salt_2: Field,
    dg1: DG1Data,
    signed_attributes: SignedAttrsData,
    signed_attributes_size: u32,
    e_content: EContentData,
    e_content_size: u32,
    private_nullifier: Field,
    dg15: [u8; DG15_MAX_LENGTH],
    dg15_len: u32,
    leaf_salt: Field,
    data_group_oid: [u8; OID_SIZE],
    dg1_digest: [u8; DATA_GROUP_HASH_SIZE],
    dg15_digest: [u8; DATA_GROUP_HASH_SIZE],
    e_content_digest: [u8; E_CONTENT_HASH_SIZE],
) -> Field {
    let country = get_country_from_dg1(dg1);
    assert(
        comm_2
            == hash_salt_country_signed_attr_dg1_e_content_private_nullifier(
                salt_2,
                country,
                signed_attributes,
                signed_attributes_size as Field,
                dg1,
                e_content,
                private_nullifier,
            ),
        "The inputs are not the ones committed to in comm_2",
    );

    // The private nullifier hashes the padded eContent array, so the padding must not be a free choice.
    check_zero_padding(e_content, e_content_size);
    assert(
        is_subarray_in_array(e_content_digest, signed_attributes),
        "The signed attributes do not sign this eContent",
    );

    let listed = read_data_group_hashes(e_content, e_content_size, data_group_oid);
    assert(listed.dg1 == dg1_digest, "DG1 is not the file the SOD lists");

    if listed.has_dg15 {
        assert(dg15_len != 0, "The SOD lists DG15");
        assert(listed.dg15 == dg15_digest, "DG15 is not the file the SOD lists");
    } else {
        assert(dg15_len == 0, "The SOD lists no DG15");
    }
    let key_commitment = dg15_hash(dg15, dg15_len);
    document_leaf(leaf_salt, dg1, private_nullifier, key_commitment)
}
