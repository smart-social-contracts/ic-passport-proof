// Registration, step 1 (protocol section 6): a CSCA under the trust-anchor root signed the DSC certificate.
// CSCA key: RSA-4096 with the public exponent 65537, PKCS#1 v1.5 with SHA-256. DSC certificate (TBS) of at
// most 700 bytes.
// Adapted from ZKPassport's sig_check_dsc_tbs_700_rsa_pkcs_4096_sha256.
use registration::{commit_to_dsc, CSCA_TREE_DEPTH};
use sig_check_rsa::verify_signature;
use utils::types::Alpha3CountryCode;

// The trust-anchor leaf holds the CSCA's modulus but not its public exponent, so the circuit fixes it: left to
// the prover, a proof would only say that the signature is valid for some exponent.
global CSCA_EXPONENT: u32 = 65537;

fn main(
    csca_root: pub Field,
    csca_index: Field,
    csca_path: [Field; CSCA_TREE_DEPTH],
    country: Alpha3CountryCode,
    csca_expiry: u32,
    csca_fingerprint: Field,
    csca_pubkey: [u8; 512],
    csca_pubkey_redc_param: [u8; 513],
    tbs_certificate: [u8; 700],
    dsc_signature: [u8; 512],
    salt_1: Field,
) -> pub Field {
    // Safety: a wrong length gives another hash, and the signature check below fails
    let tbs_certificate_len = unsafe { utils::unsafe_get_asn1_element_length(tbs_certificate) };
    assert(
        verify_signature::<512, 0, 700, 32>(
            csca_pubkey,
            dsc_signature,
            csca_pubkey_redc_param,
            CSCA_EXPONENT,
            tbs_certificate,
            tbs_certificate_len,
            0,
        ),
        "RSA signature verification failed",
    );
    commit_to_dsc(
        csca_root,
        csca_index,
        csca_path,
        country,
        csca_pubkey,
        csca_expiry,
        csca_fingerprint,
        tbs_certificate,
        salt_1,
    )
}
