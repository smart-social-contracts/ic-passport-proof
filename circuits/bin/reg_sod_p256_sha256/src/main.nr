// Registration, step 2 (protocol section 6): the DSC of comm_1 signed the document's signed attributes.
// DSC key: ECDSA on P-256 with SHA-256. Also derives the private nullifier.
// Adapted from ZKPassport's sig_check_id_data_tbs_700_ecdsa_nist_p256_sha256.
use commitment::commit_to_id;
use data_check_tbs_pubkey::verify_ecdsa_pubkey_in_tbs;
use sig_check_common::sha256_and_check_data_to_sign;
use sig_check_ecdsa::verify_nist_p256;
use utils::{split_array, types::{DG1Data, EContentData, SignedAttrsData}};

fn main(
    comm_1: pub Field,
    salt_1: Field,
    salt_2: Field,
    dg1: DG1Data,
    dsc_pubkey_x: [u8; 32],
    dsc_pubkey_y: [u8; 32],
    // r || s, with s in the lower half of the group order: the private nullifier depends on these bytes,
    // and the signature check accepts only this one of the two valid forms
    sod_signature: [u8; 64],
    tbs_certificate: [u8; 700],
    signed_attributes: SignedAttrsData,
    e_content: EContentData,
) -> pub Field {
    // Safety: a wrong length gives another hash, and the signature check below fails
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    let (r, s) = split_array(sod_signature);
    let msg_hash = sha256_and_check_data_to_sign(signed_attributes, signed_attributes_size);
    verify_ecdsa_pubkey_in_tbs(dsc_pubkey_x, dsc_pubkey_y, tbs_certificate);
    assert(
        verify_nist_p256(dsc_pubkey_x, dsc_pubkey_y, r, s, msg_hash),
        "ECDSA signature verification failed",
    );
    commit_to_id(
        comm_1,
        salt_1,
        salt_2,
        dg1,
        tbs_certificate,
        sod_signature,
        signed_attributes,
        signed_attributes_size as Field,
        e_content,
    )
}
