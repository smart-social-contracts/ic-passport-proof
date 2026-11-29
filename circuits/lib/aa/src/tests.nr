// The DG15 parsers and the digest ECDSA signs. Signature verification needs real keys and signatures, so it is
// tested through the request_aa_* circuits with the synthetic documents (circuits/tests).
use crate::dg15::{ec_public_key, rsa_public_key};
use crate::ecdsa::challenge_digest;
use ipp::DG15_MAX_LENGTH;

type File = BoundedVec<u8, DG15_MAX_LENGTH>;

fn length_size(len: u32) -> u32 {
    if len < 128 {
        1
    } else if len < 256 {
        2
    } else {
        3
    }
}

fn push_header(file: &mut File, tag: u8, len: u32) {
    file.push(tag);
    if len >= 256 {
        file.push(0x82);
        file.push((len >> 8) as u8);
    } else if len >= 128 {
        file.push(0x81);
    }
    file.push(len as u8);
}

/// A DG15 file with an RSA key of `size` bytes, each `fill`, and the first `exponent_len` bytes of `exponent`.
fn dg15_file(
    size: u32,
    fill: u8,
    exponent: [u8; 3],
    exponent_len: u32,
) -> ([u8; DG15_MAX_LENGTH], u32) {
    let modulus_content = size + 1;
    let key_content = 1 + length_size(modulus_content) + modulus_content + 2 + exponent_len;
    let bits_content = 1 + 1 + length_size(key_content) + key_content;
    let info_content = 15 + 1 + length_size(bits_content) + bits_content;
    let mut file: File = BoundedVec::new();
    push_header(
        &mut file,
        0x6F,
        1 + length_size(info_content) + info_content,
    );
    push_header(&mut file, 0x30, info_content);
    file.extend_from_array([
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ]);
    push_header(&mut file, 0x03, bits_content);
    file.push(0x00);
    push_header(&mut file, 0x30, key_content);
    push_header(&mut file, 0x02, modulus_content);
    file.push(0x00);
    for _ in 0..size {
        file.push(fill);
    }
    file.push(0x02);
    file.push(exponent_len as u8);
    for i in 0..exponent_len {
        file.push(exponent[i]);
    }
    (file.storage(), file.len())
}

#[test]
fn reads_a_1024_bit_key() {
    let (file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    assert(len == 165);
    let key = rsa_public_key(file, len);
    assert(key.size == 128);
    assert(key.exponent == 65537);
    for i in 0..256 {
        assert(key.modulus[i] == if i < 128 { 0xC1 } else { 0 });
    }
}

#[test]
fn reads_1536_and_2048_bit_keys_and_exponent_3() {
    let (file, len) = dg15_file(192, 0xD2, [3, 0, 0], 1);
    let key = rsa_public_key(file, len);
    assert((key.size == 192) & (key.exponent == 3));
    assert((key.modulus[191] == 0xD2) & (key.modulus[192] == 0));

    let (file, len) = dg15_file(256, 0xE3, [1, 0, 1], 3);
    assert(len == 298);
    let key = rsa_public_key(file, len);
    assert((key.size == 256) & (key.modulus[255] == 0xE3));
}

#[test(should_fail_with = "Unsupported RSA key size")]
fn another_key_size_is_rejected() {
    let (file, len) = dg15_file(384, 0xC1, [1, 0, 1], 3);
    let _ = rsa_public_key(file, len);
}

#[test(should_fail_with = "The DG15 key is not an RSA key")]
fn another_key_type_is_rejected() {
    let (mut file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    // the last byte of the algorithm OID: 1.2.840.113549.1.1.10 is RSASSA-PSS
    file[18] = 0x0A;
    let _ = rsa_public_key(file, len);
}

#[test(should_fail_with = "A DG15 length does not match the file")]
fn the_file_length_must_be_the_der_length() {
    let (file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    let _ = rsa_public_key(file, len + 1);
}

#[test(should_fail_with = "Unexpected data after the RSA key")]
fn nothing_may_follow_the_exponent() {
    let (mut file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    // one byte more in every enclosing element
    file[2] += 1;
    file[5] += 1;
    file[23] += 1;
    file[27] += 1;
    let _ = rsa_public_key(file, len + 1);
}

#[test(should_fail_with = "Malformed RSA modulus")]
fn a_modulus_without_its_sign_byte_is_rejected() {
    let (mut file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    file[31] = 0xC1;
    let _ = rsa_public_key(file, len);
}

/// A DG15 file with an EC key whose coordinates are `size` bytes of `x` and of `y`, after `parameters_len`
/// bytes of curve parameters: a named curve takes about 10, explicit parameters 200 to 450.
fn ec_dg15_file(
    size: u32,
    x: u8,
    y: u8,
    parameters_len: u32,
    point_form: u8,
) -> ([u8; DG15_MAX_LENGTH], u32) {
    let algorithm_content = 9 + 1 + length_size(parameters_len) + parameters_len;
    let bits_content = 2 + 2 * size;
    let info_content = 1
        + length_size(algorithm_content)
        + algorithm_content
        + 1
        + length_size(bits_content)
        + bits_content;
    let mut file: File = BoundedVec::new();
    push_header(
        &mut file,
        0x6F,
        1 + length_size(info_content) + info_content,
    );
    push_header(&mut file, 0x30, info_content);
    push_header(&mut file, 0x30, algorithm_content);
    file.extend_from_array([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    push_header(&mut file, 0x30, parameters_len);
    for _ in 0..parameters_len {
        file.push(0x5A);
    }
    push_header(&mut file, 0x03, bits_content);
    file.push(0x00);
    file.push(point_form);
    for _ in 0..size {
        file.push(x);
    }
    for _ in 0..size {
        file.push(y);
    }
    (file.storage(), file.len())
}

#[test]
fn reads_an_ec_key_with_a_named_curve() {
    let (file, len) = ec_dg15_file(32, 0xA1, 0xB2, 8, 0x04);
    let (x, y): ([u8; 32], [u8; 32]) = ec_public_key(file, len);
    assert((x == [0xA1; 32]) & (y == [0xB2; 32]));
}

#[test]
fn reads_ec_keys_with_explicit_parameters() {
    let (file, len) = ec_dg15_file(32, 0xA1, 0xB2, 224, 0x04);
    let (x, y): ([u8; 32], [u8; 32]) = ec_public_key(file, len);
    assert((x == [0xA1; 32]) & (y == [0xB2; 32]));

    let (file, len) = ec_dg15_file(48, 0xC3, 0xD4, 330, 0x04);
    let (x, y): ([u8; 48], [u8; 48]) = ec_public_key(file, len);
    assert((x == [0xC3; 48]) & (y == [0xD4; 48]));
}

#[test(should_fail_with = "The DG15 key is not of this curve's size")]
fn an_ec_key_of_another_size_is_rejected() {
    let (file, len) = ec_dg15_file(48, 0xA1, 0xB2, 8, 0x04);
    let _: ([u8; 32], [u8; 32]) = ec_public_key(file, len);
}

#[test(should_fail_with = "The DG15 key is not an uncompressed point")]
fn a_compressed_point_is_rejected() {
    let (file, len) = ec_dg15_file(32, 0xA1, 0xB2, 8, 0x02);
    let _: ([u8; 32], [u8; 32]) = ec_public_key(file, len);
}

#[test(should_fail_with = "The DG15 key is not an EC key")]
fn an_rsa_key_is_not_an_ec_key() {
    let (file, len) = dg15_file(128, 0xC1, [1, 0, 1], 3);
    let _: ([u8; 32], [u8; 32]) = ec_public_key(file, len);
}

#[test(should_fail_with = "A DG15 length does not match the file")]
fn nothing_may_follow_the_point() {
    let (file, len) = ec_dg15_file(32, 0xA1, 0xB2, 8, 0x04);
    let _: ([u8; 32], [u8; 32]) = ec_public_key(file, len + 1);
}

// hashlib's digests of the challenge 01 02 03 04 05 06 07 08
#[test]
fn the_challenge_digest_is_the_selected_hash_as_a_number() {
    let challenge = [1, 2, 3, 4, 5, 6, 7, 8];
    assert(
        challenge_digest(challenge, 20)
            == [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xdd, 0x57, 0x83, 0xbc, 0xf1, 0xe9, 0x00, 0x2b,
                0xc0, 0x0a, 0xd5, 0xb8, 0x3a, 0x95, 0xed, 0x6e, 0x4e, 0xbb, 0x4a, 0xd5,
            ],
    );
    assert(
        challenge_digest(challenge, 32)
            == [
                0x66, 0x84, 0x0d, 0xda, 0x15, 0x4e, 0x8a, 0x11, 0x3c, 0x31, 0xdd, 0x0a, 0xd3, 0x2f,
                0x7f, 0x3a, 0x36, 0x6a, 0x80, 0xe8, 0x13, 0x69, 0x79, 0xd8, 0xf5, 0xa1, 0x01, 0xd3,
                0xd2, 0x9d, 0x6f, 0x72,
            ],
    );
}

// SHA-224 has 28 bytes
#[test(should_fail_with = "Unsupported Active Authentication hash")]
fn another_hash_size_is_rejected() {
    let _ = challenge_digest([1, 2, 3, 4, 5, 6, 7, 8], 28);
}
