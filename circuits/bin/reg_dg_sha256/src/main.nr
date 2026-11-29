// Registration, step 3 (protocol section 6): the data of comm_2 is consistent, and here is its leaf.
// Signed attributes and data groups hashed with SHA-256.
// Adapted from ZKPassport's data_check_integrity_sa_sha256_dg_sha256; see registration::commit_to_leaf.
use data_check_integrity::get_checked_dg1_size;
use ipp::DG15_MAX_LENGTH;
use registration::commit_to_leaf;
use sha256::sha256_var;
use utils::types::{DG1Data, EContentData, SignedAttrsData};

// OBJECT IDENTIFIER 2.16.840.1.101.3.4.2.1 (id-sha256)
global SHA256_OID: [u8; 11] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

fn main(
    comm_2: pub Field,
    salt_2: Field,
    dg1: DG1Data,
    signed_attributes: SignedAttrsData,
    e_content: EContentData,
    private_nullifier: Field,
    // The DG15 file as read from the chip; all zero with length 0 when the SOD lists no DG15
    dg15: [u8; DG15_MAX_LENGTH],
    dg15_len: u32,
    leaf_salt: Field,
) -> pub Field {
    // Safety: reg_sod_* signed over this length and committed to it in comm_2
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    // Safety: commit_to_leaf requires this to be the length the eContent's own DER states
    let e_content_size = unsafe { utils::unsafe_get_asn1_element_length(e_content) };

    commit_to_leaf(
        comm_2,
        salt_2,
        dg1,
        signed_attributes,
        signed_attributes_size,
        e_content,
        e_content_size,
        private_nullifier,
        dg15,
        dg15_len,
        leaf_salt,
        SHA256_OID,
        sha256_var(dg1, get_checked_dg1_size(dg1)),
        sha256_var(dg15, dg15_len),
        sha256_var(e_content, e_content_size),
    )
}
