// Registration, step 1 (protocol section 6): a CSCA under the trust-anchor root signed the DSC certificate.
// CSCA key: ECDSA on P-384 with SHA-384. DSC certificate (TBS) of at most 700 bytes.
// Adapted from ZKPassport's sig_check_dsc_tbs_700_ecdsa_nist_p384_sha384.
use registration::{commit_to_dsc, CSCA_TREE_DEPTH};
use sig_check_common::sha384_and_check_data_to_sign;
use sig_check_ecdsa::verify_nist_p384;
use utils::{split_array, types::Alpha3CountryCode};

fn main(
    csca_root: pub Field,
    csca_index: Field,
    csca_path: [Field; CSCA_TREE_DEPTH],
    country: Alpha3CountryCode,
    csca_expiry: u32,
    csca_fingerprint: Field,
    csca_pubkey_x: [u8; 48],
    csca_pubkey_y: [u8; 48],
    tbs_certificate: [u8; 700],
    // r || s, with s in the lower half of the group order
    dsc_signature: [u8; 96],
    salt_1: Field,
) -> pub Field {
    // Safety: a wrong length gives another hash, and the signature check below fails
    let tbs_certificate_len = unsafe { utils::unsafe_get_asn1_element_length(tbs_certificate) };
    let (r, s) = split_array(dsc_signature);
    let msg_hash = sha384_and_check_data_to_sign(tbs_certificate, tbs_certificate_len);
    assert(
        verify_nist_p384(csca_pubkey_x, csca_pubkey_y, r, s, msg_hash),
        "ECDSA signature verification failed",
    );
    commit_to_dsc(
        csca_root,
        csca_index,
        csca_path,
        country,
        csca_pubkey_x.concat(csca_pubkey_y),
        csca_expiry,
        csca_fingerprint,
        tbs_certificate,
        salt_1,
    )
}
