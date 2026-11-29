// The public key of a DG15 file (ICAO 9303-10: tag 6F around a SubjectPublicKeyInfo). With an RSA key:
//
//   6F len  30 len                                   DG15, SubjectPublicKeyInfo
//             30 len 06 09 2A864886F70D010101 [05 00]  rsaEncryption
//             03 len 00                                BIT STRING
//               30 len                                 RSAPublicKey
//                 02 len 00 <modulus>                  the 00 keeps the INTEGER positive
//                 02 len <public exponent>
//
// With an EC key:
//
//   6F len  30 len                                   DG15, SubjectPublicKeyInfo
//             30 len 06 07 2A8648CE3D0201 <curve>      id-ecPublicKey; a named curve or explicit parameters
//             03 len 00 04 <X> <Y>                     BIT STRING: the uncompressed point
//
// The file is walked from its first byte with the DER lengths, so the key is the one of this structure and
// not a window the prover chose. The leaf commits to the whole file (ipp::dg15_hash).
use crate::MAX_KEY_SIZE;
use ipp::DG15_MAX_LENGTH;
use utils::read_der_length;

// OBJECT IDENTIFIER 1.2.840.113549.1.1.1 (rsaEncryption)
global RSA_ENCRYPTION_OID: [u8; 11] =
    [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

// OBJECT IDENTIFIER 1.2.840.10045.2.1 (id-ecPublicKey)
global EC_PUBLIC_KEY_OID: [u8; 9] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

pub struct RsaPublicKey {
    /// The modulus, big-endian, then zero bytes up to 256: as a number, n * 2^(8 * (256 - size)).
    pub modulus: [u8; MAX_KEY_SIZE],
    /// Bytes of the modulus: 128, 192 or 256.
    pub size: u32,
    pub exponent: u32,
}

pub fn rsa_public_key(dg15: [u8; DG15_MAX_LENGTH], dg15_len: u32) -> RsaPublicKey {
    assert(dg15[0] == 0x6F, "Not a DG15 file");
    let mut p = enter(dg15, 0, dg15_len);
    assert(dg15[p] == 0x30, "Malformed public key info");
    p = enter(dg15, p, dg15_len);

    assert(dg15[p] == 0x30, "Malformed key algorithm");
    let algorithm_len = dg15[p + 1] as u32;
    assert((algorithm_len == 11) | (algorithm_len == 13), "Malformed key algorithm");
    for i in 0..11 {
        assert(dg15[p + 2 + i] == RSA_ENCRYPTION_OID[i], "The DG15 key is not an RSA key");
    }
    p += 2 + algorithm_len;

    assert(dg15[p] == 0x03, "Malformed public key");
    p = enter(dg15, p, dg15_len);
    assert(dg15[p] == 0x00, "Malformed public key");
    p += 1;
    assert(dg15[p] == 0x30, "Malformed RSA public key");
    p = enter(dg15, p, dg15_len);

    assert(dg15[p] == 0x02, "Malformed RSA modulus");
    let (modulus_len, modulus_len_octets) = read_der_length(dg15, p + 1);
    p += 1 + modulus_len_octets;
    assert(dg15[p] == 0x00, "Malformed RSA modulus");
    p += 1;
    let size = modulus_len - 1;
    assert((size == 128) | (size == 192) | (size == 256), "Unsupported RSA key size");
    let mut modulus: [u8; MAX_KEY_SIZE] = [0; MAX_KEY_SIZE];
    for i in 0..MAX_KEY_SIZE {
        if i < size {
            modulus[i] = dg15[p + i];
        }
    }
    p += size;

    assert(dg15[p] == 0x02, "Malformed RSA exponent");
    let exponent_len = dg15[p + 1] as u32;
    assert((exponent_len >= 1) & (exponent_len <= 3), "Unsupported RSA exponent");
    let mut exponent: u32 = 0;
    for i in 0..3 {
        if i < exponent_len {
            exponent = exponent * 256 + dg15[p + 2 + i] as u32;
        }
    }
    assert(p + 2 + exponent_len == dg15_len, "Unexpected data after the RSA key");

    RsaPublicKey { modulus, size, exponent }
}

/// The coordinates X and Y of an EC key, `SIZE` bytes each.
///
/// The curve the file names is not read. The caller verifies a signature on its own curve, and that fails
/// for a point that is not on it: a key on another curve of the same size does not pass.
pub fn ec_public_key<let SIZE: u32>(
    dg15: [u8; DG15_MAX_LENGTH],
    dg15_len: u32,
) -> ([u8; SIZE], [u8; SIZE]) {
    assert(dg15[0] == 0x6F, "Not a DG15 file");
    let mut p = enter(dg15, 0, dg15_len);
    assert(dg15[p] == 0x30, "Malformed public key info");
    p = enter(dg15, p, dg15_len);

    assert(dg15[p] == 0x30, "Malformed key algorithm");
    let (algorithm_len, algorithm_len_octets) = read_der_length(dg15, p + 1);
    p += 1 + algorithm_len_octets;
    for i in 0..9 {
        assert(dg15[p + i] == EC_PUBLIC_KEY_OID[i], "The DG15 key is not an EC key");
    }
    p += algorithm_len;

    assert(dg15[p] == 0x03, "Malformed public key");
    p = enter(dg15, p, dg15_len);
    assert((dg15[p] == 0x00) & (dg15[p + 1] == 0x04), "The DG15 key is not an uncompressed point");
    p += 2;
    assert(p + 2 * SIZE == dg15_len, "The DG15 key is not of this curve's size");
    let mut x: [u8; SIZE] = [0; SIZE];
    let mut y: [u8; SIZE] = [0; SIZE];
    for i in 0..SIZE {
        x[i] = dg15[p + i];
        y[i] = dg15[p + SIZE + i];
    }
    (x, y)
}

/// Steps into the element whose tag is at `tag_at` and returns where its content starts.
/// Every element entered here is the last one of its parent, so its content must end with the file.
fn enter(dg15: [u8; DG15_MAX_LENGTH], tag_at: u32, dg15_len: u32) -> u32 {
    let (content_len, len_octets) = read_der_length(dg15, tag_at + 1);
    let content_at = tag_at + 1 + len_octets;
    assert(content_at + content_len == dg15_len, "A DG15 length does not match the file");
    content_at
}
