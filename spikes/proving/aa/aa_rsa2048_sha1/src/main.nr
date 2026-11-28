// ICAO 9303 Active Authentication check inside a circuit (phase-0 gate count, requirement R5).
// The chip signs the terminal's 8-byte challenge M2 with RSA-2048 (e = 65537) and
// ISO/IEC 9796-2 digital signature scheme 1 (partial message recovery), SHA-1, trailer 0xBC:
//   J = s^e mod n, or n - J when J != 12 mod 16;  J = 0x6A || M1 || SHA-1(M1 || M2) || 0xBC
// with M1 = k - 22 = 234 bytes for k = 256. The AA public key stays private; the circuit
// outputs a Poseidon2 commitment to it, which a real design would tie to DG15 in the SOD.
// Not covered: the 0x33CC two-byte trailer (explicit hash id), RSA keys other than 2048 bits.
use bignum::{params::BigNumParams, RuntimeBigNum};
use poseidon::poseidon2::Poseidon2;
use sha1::sha1;

global K: u32 = 256;
global M1_LEN: u32 = 234;

fn main(
    params: BigNumParams<18, 2048>,
    signature: [u128; 18],
    challenge: pub [u8; 8],
) -> pub Field {
    let s: RuntimeBigNum<18, 2048> = RuntimeBigNum { params, limbs: signature };
    // s^65537 mod n: 16 squarings and one multiplication
    let mut r = s;
    for _ in 0..16 {
        r = r * r;
    }
    r = r * s;
    let f = r.to_le_bytes();
    let g = (-r).to_le_bytes();
    let use_f = (f[0] & 0x0f) == 0x0c;
    let mut em: [u8; K] = [0; K];
    for i in 0..K {
        em[i] = if use_f { f[K - 1 - i] } else { g[K - 1 - i] };
    }
    assert(em[0] == 0x6a, "AA: header is not 0x6A");
    assert(em[K - 1] == 0xbc, "AA: trailer is not 0xBC (SHA-1)");
    let mut msg: [u8; M1_LEN + 8] = [0; M1_LEN + 8];
    for i in 0..M1_LEN {
        msg[i] = em[1 + i];
    }
    for i in 0..8 {
        msg[M1_LEN + i] = challenge[i];
    }
    let h = sha1::digest(msg);
    for i in 0..20 {
        assert(em[1 + M1_LEN + i] == h[i], "AA: digest mismatch");
    }
    let mut key: [Field; 18] = [0; 18];
    for i in 0..18 {
        key[i] = params.modulus[i] as Field;
    }
    Poseidon2::hash(key, 18)
}
