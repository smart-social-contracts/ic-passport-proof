// Not a circuit to prove: `nargo execute` runs the Noir functions that crypto-py mirrors and prints their
// results as `name=value` lines. generate.py supplies the inputs and writes crypto-py/tests/vectors/noir.json.
use common::{
    calculate_certificate_registry_leaf_v1, calculate_private_nullifier, CertificateTreeLeaf,
    compute_merkle_root, CSC_CERT_TYPE,
    hash_salt_country_signed_attr_dg1_e_content_private_nullifier, hash_salt_country_tbs,
};
use ipp::{aa_challenge, dg15_hash, DG15_MAX_LENGTH, document_leaf, scoped_nullifier};
use poseidon::{poseidon2::Poseidon2, poseidon2_permutation};
use utils::{pack_be_bytes_into_fields, types::{DG1Data, EContentData, SignedAttrsData}};

fn csca_leaf<let N: u32>(
    country: str<3>,
    public_key: [u8; N],
    expiry: u32,
    fingerprint: Field,
) -> Field {
    calculate_certificate_registry_leaf_v1(
        CertificateTreeLeaf {
            tags: [0; 3],
            cert_type: CSC_CERT_TYPE,
            country,
            public_key,
            expiry,
            fingerprint,
        },
    )
}

fn main(
    fields: [Field; 10],
    index_24: Field,
    path_24: [Field; 24],
    index_16: Field,
    path_16: [Field; 16],
    country: str<3>,
    csca_expiry: u32,
    csca_fingerprint: Field,
    rsa_4096_key: [u8; 512],
    p384_key: [u8; 96],
    tbs_certificate: [u8; 1200],
    dg1: DG1Data,
    e_content: EContentData,
    signed_attributes: SignedAttrsData,
    signed_attributes_size: Field,
    sod_signature_rsa_2048: [u8; 256],
    sod_signature_p256: [u8; 64],
    dg15: [u8; DG15_MAX_LENGTH],
    dg15_len: u32,
    binding_hi: Field,
) {
    let permutation = poseidon2_permutation([fields[0], fields[1], fields[2], fields[3]]);
    println(f"permutation={permutation}");
    let permutation_of_largest = poseidon2_permutation([-1; 4]);
    println(f"permutation_of_largest={permutation_of_largest}");

    // Poseidon2::hash of the first `length` elements, for every length the sponge treats differently
    let mut hashes: [Field; 11] = [0; 11];
    for length in 0..11 {
        hashes[length] = Poseidon2::hash(fields, length);
    }
    println(f"hash_by_length={hashes}");

    let packed_3: [Field; 1] = pack_be_bytes_into_fields::<3, 1, 31>(country.as_bytes());
    println(f"pack_3={packed_3}");
    let packed_95: [Field; 4] = pack_be_bytes_into_fields::<95, 4, 31>(dg1);
    println(f"pack_95={packed_95}");

    let root_24 = compute_merkle_root(fields[0], index_24, path_24);
    println(f"root_24={root_24}");
    let root_16 = compute_merkle_root(fields[1], index_16, path_16);
    println(f"root_16={root_16}");

    let csca_leaf_rsa_4096 = csca_leaf(country, rsa_4096_key, csca_expiry, csca_fingerprint);
    println(f"csca_leaf_rsa_4096={csca_leaf_rsa_4096}");
    let csca_leaf_p384 = csca_leaf(country, p384_key, csca_expiry, csca_fingerprint);
    println(f"csca_leaf_p384={csca_leaf_p384}");

    let comm_1 = hash_salt_country_tbs(fields[2], country, tbs_certificate);
    println(f"comm_1={comm_1}");

    let private_nullifier_rsa_2048 =
        calculate_private_nullifier(dg1, e_content, sod_signature_rsa_2048);
    println(f"private_nullifier_rsa_2048={private_nullifier_rsa_2048}");
    let private_nullifier_p256 = calculate_private_nullifier(dg1, e_content, sod_signature_p256);
    println(f"private_nullifier_p256={private_nullifier_p256}");

    let comm_2 = hash_salt_country_signed_attr_dg1_e_content_private_nullifier(
        fields[3],
        country,
        signed_attributes,
        signed_attributes_size,
        dg1,
        e_content,
        private_nullifier_rsa_2048,
    );
    println(f"comm_2={comm_2}");

    let dg15_commitment = dg15_hash(dg15, dg15_len);
    println(f"dg15_hash={dg15_commitment}");
    let leaf = document_leaf(fields[4], dg1, private_nullifier_rsa_2048, dg15_commitment);
    println(f"leaf={leaf}");
    let leaf_without_dg15 = document_leaf(fields[4], dg1, private_nullifier_rsa_2048, 0);
    println(f"leaf_without_dg15={leaf_without_dg15}");

    let nullifier = scoped_nullifier(private_nullifier_rsa_2048, fields[5]);
    println(f"nullifier={nullifier}");
    let challenge = aa_challenge(binding_hi);
    println(f"aa_challenge={challenge}");
}
