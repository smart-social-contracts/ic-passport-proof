// Active Authentication (ICAO 9303-11, section 6.1): the chip signed the request's challenge with the key of
// DG15. This file is the RSA case, `ecdsa` the ECDSA one.
//
// With an RSA key the chip answers INTERNAL AUTHENTICATE with an ISO/IEC 9796-2 scheme 1 signature. Opened with
// the public key of DG15, it reads
//
//   F = 6A || M1 || H(M1 || challenge) || trailer
//
// where M1 is a nonce of the chip that fills the block, and the trailer names the hash: BC for SHA-1, or two
// bytes ending in CC (33CC SHA-1, 34CC SHA-256).
pub mod dg15;
pub mod ecdsa;
mod tests;

use bignum::{params::BigNumParams, RuntimeBigNum};
use dg15::RsaPublicKey;
use sha1::sha1;
use sha256::sha256_var;
use utils::pack_be_bytes_into_u128s;

/// Bytes of the largest key: RSA-2048. Shorter keys are computed in the same 2048-bit arithmetic.
pub global MAX_KEY_SIZE: u32 = 256;

/// The longest M1 || challenge: SHA-1 with the one-byte trailer under the largest key.
global MAX_MESSAGE_SIZE: u32 = MAX_KEY_SIZE - 22 + 8;

global CHALLENGE_SIZE: u32 = 8;
global SHA1_SIZE: u32 = 20;
global SHA256_SIZE: u32 = 32;

/// Asserts that `signature` is the chip's signature over `challenge` under `key`.
///
/// `signature` is big-endian in 256 bytes whatever the key size. `redc_param` is the Barrett parameter of
/// `key.modulus` that noir-bignum needs for its witness, floor(2^4102 / modulus) in 257 bytes; it is not trusted.
pub fn verify_rsa_signature(
    key: RsaPublicKey,
    signature: [u8; MAX_KEY_SIZE],
    redc_param: [u8; MAX_KEY_SIZE + 1],
    challenge: [u8; CHALLENGE_SIZE],
) {
    let block = open_signature(key, signature, redc_param);

    assert(block[0] == 0x6A, "Not an ISO 9796-2 signature with partial recovery");
    let last = block[key.size - 1];
    let hash_id = block[key.size - 2];
    assert((last == 0xBC) | (last == 0xCC), "Unknown ISO 9796-2 trailer");
    let trailer_size: u32 = if last == 0xBC { 1 } else { 2 };
    let is_sha1 = (last == 0xBC) | (hash_id == 0x33);
    assert(is_sha1 | (hash_id == 0x34), "Unsupported Active Authentication hash");
    let hash_size: u32 = if is_sha1 { SHA1_SIZE } else { SHA256_SIZE };

    // M = M1 || challenge, zero-padded. Every index below is inside its array whatever the key size and
    // the hash are, also in a branch that is not taken.
    let m1_size = key.size - 1 - hash_size - trailer_size;
    let mut message: [u8; MAX_MESSAGE_SIZE] = [0; MAX_MESSAGE_SIZE];
    for i in 0..MAX_MESSAGE_SIZE {
        if i < m1_size {
            message[i] = block[1 + i];
        }
    }
    for i in 0..CHALLENGE_SIZE {
        message[m1_size + i] = challenge[i];
    }
    let message_size = m1_size + CHALLENGE_SIZE;

    // Both hashes are computed whatever the trailer says: a hash inside a branch costs far more gates.
    // The digest sits at the end of 32 bytes, as it sits at the end of the block before the trailer.
    let sha1_digest = sha1::sha1_var(BoundedVec::from_parts(message, message_size));
    let mut digest: [u8; SHA256_SIZE] = sha256_var(message, message_size);
    if is_sha1 {
        for i in 0..SHA1_SIZE {
            digest[SHA256_SIZE - SHA1_SIZE + i] = sha1_digest[i];
        }
    }
    let digest_end = key.size - trailer_size;
    for i in 0..SHA256_SIZE {
        if i < hash_size {
            assert(
                block[digest_end - 1 - i] == digest[SHA256_SIZE - 1 - i],
                "The chip did not sign this challenge",
            );
        }
    }
}

/// signature^e mod n as `key.size` bytes followed by zeros, in the form that ends in the nibble C.
///
/// The arithmetic is modulo `key.modulus`, which is n * 2^shift with a 2048-bit result: x mod (n * 2^shift)
/// is congruent to x mod n, and multiplying it by 2^shift modulo n * 2^shift gives exactly
/// (x mod n) * 2^shift, the value we want, left-aligned.
///
/// ISO 9796-2 lets the signer send min(s, n - s), so the block is the result or its negative, whichever ends
/// in C as both trailers do (the public exponent is odd).
fn open_signature(
    key: RsaPublicKey,
    signature: [u8; MAX_KEY_SIZE],
    redc_param: [u8; MAX_KEY_SIZE + 1],
) -> [u8; MAX_KEY_SIZE] {
    let params: BigNumParams<18, 2048> = BigNumParams::new(
        false,
        pack_be_bytes_into_u128s::<MAX_KEY_SIZE, 18, 15>(key.modulus),
        pack_be_bytes_into_u128s::<MAX_KEY_SIZE + 1, 18, 15>(redc_param),
    );
    let s: RuntimeBigNum<18, 2048> = RuntimeBigNum::from_be_bytes(params, signature);

    // Chips use e = 65537 or e = 3.
    assert((key.exponent == 3) | (key.exponent == 65537), "Unsupported public exponent");
    let squared = s * s;
    let cubed = squared * s;
    let mut power = squared;
    for _ in 0..15 {
        power = power * power;
    }
    let to_65537 = power * s;
    let recovered = RuntimeBigNum::from_array(
        params,
        if key.exponent == 3 {
            cubed.get_limbs()
        } else {
            to_65537.get_limbs()
        },
    );

    // 2^shift for the three key sizes, in noir-bignum's 120-bit limbs: 2^0, 2^512 = 2^(4*120+32),
    // 2^1024 = 2^(8*120+64)
    let mut shift_limbs: [u128; 18] = [0; 18];
    shift_limbs[0] = if key.size == 256 { 1 } else { 0 };
    shift_limbs[4] = if key.size == 192 { 0x100000000 } else { 0 };
    shift_limbs[8] = if key.size == 128 {
        0x10000000000000000
    } else {
        0
    };
    let aligned = recovered * RuntimeBigNum::from_array(params, shift_limbs);

    // to_be_bytes requires a value below the modulus, so there is one byte string per candidate
    let positive: [u8; MAX_KEY_SIZE] = aligned.to_be_bytes();
    let negative: [u8; MAX_KEY_SIZE] = (-aligned).to_be_bytes();
    let block = if (positive[key.size - 1] & 0x0F) == 0x0C {
        positive
    } else {
        negative
    };
    for i in 0..MAX_KEY_SIZE {
        if i >= key.size {
            assert(block[i] == 0, "The opened signature is longer than the key");
        }
    }
    block
}
