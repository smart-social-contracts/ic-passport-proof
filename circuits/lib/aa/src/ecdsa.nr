// Active Authentication with an ECDSA key (ICAO 9303-11, section 6.1.2.3): the chip answers INTERNAL
// AUTHENTICATE with a plain signature r || s over H(challenge).
//
// DG14 names the hash H, and the leaf does not commit to DG14, so the prover says which hash the chip used.
// That gives a forger nothing. A signature verifies only for the hash the chip made it with, and one the chip
// made earlier for another challenge counts for this one only if two digests collide.
use sha1::sha1;

global CHALLENGE_SIZE: u32 = 8;
global SHA1_SIZE: u32 = 20;
global SHA256_SIZE: u32 = 32;

/// What ECDSA signs for `challenge` on a curve with a 256-bit group order: the digest as a big-endian number in
/// 32 bytes. `hash_size` selects the hash by its digest size: 20 SHA-1, 32 SHA-256.
pub fn challenge_digest(challenge: [u8; CHALLENGE_SIZE], hash_size: u32) -> [u8; SHA256_SIZE] {
    assert(
        (hash_size == SHA1_SIZE) | (hash_size == SHA256_SIZE),
        "Unsupported Active Authentication hash",
    );
    // Both are computed whatever the chip uses: a hash inside a branch costs far more gates.
    let sha1_digest = sha1::digest(challenge);
    let sha256_digest = sha256::digest(challenge);

    let mut digest: [u8; SHA256_SIZE] = [0; SHA256_SIZE];
    for i in 0..SHA256_SIZE {
        // the shorter digest keeps its value: zero bytes come first
        let from_sha1 = if i < SHA256_SIZE - SHA1_SIZE {
            0
        } else {
            sha1_digest[i - (SHA256_SIZE - SHA1_SIZE)]
        };
        digest[i] = if hash_size == SHA1_SIZE {
            from_sha1
        } else {
            sha256_digest[i]
        };
    }
    digest
}
