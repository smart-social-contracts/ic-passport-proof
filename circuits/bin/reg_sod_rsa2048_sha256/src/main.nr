// Registration, step 2 (protocol section 6): the DSC of comm_1 signed the document's signed attributes.
// DSC key: RSA-2048, PKCS#1 v1.5 with SHA-256. Also derives the private nullifier.
// Adapted from ZKPassport's sig_check_id_data_tbs_700_rsa_pkcs_2048_sha256.
use commitment::commit_to_id;
use data_check_tbs_pubkey::verify_rsa_pubkey_in_tbs;
use sig_check_rsa::verify_signature;
use utils::types::{DG1Data, EContentData, SignedAttrsData};

fn main(
    comm_1: pub Field,
    salt_1: Field,
    salt_2: Field,
    dg1: DG1Data,
    dsc_pubkey: [u8; 256],
    dsc_pubkey_redc_param: [u8; 257],
    exponent: u32,
    sod_signature: [u8; 256],
    tbs_certificate: [u8; 700],
    signed_attributes: SignedAttrsData,
    e_content: EContentData,
) -> pub Field {
    verify_rsa_pubkey_in_tbs(dsc_pubkey, exponent, tbs_certificate);
    // Safety: a wrong length gives another hash, and the signature check below fails
    let signed_attributes_size =
        unsafe { utils::unsafe_get_asn1_element_length(signed_attributes) };
    assert(
        verify_signature::<256, 0, 256, 32>(
            dsc_pubkey,
            sod_signature,
            dsc_pubkey_redc_param,
            exponent,
            signed_attributes,
            signed_attributes_size,
            0,
        ),
        "RSA signature verification failed",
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
