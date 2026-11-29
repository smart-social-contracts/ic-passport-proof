// A circuit for the tests of app/prover-native, not part of the protocol. It has two properties the small
// circuits lack: at 228,685 gates it is larger than any circuit of decision 0001 and needs the whole 2^18-point
// SRS, and one of its inputs can be wrong.
global ROUNDS: u32 = 100;

fn main(seed: [u8; 32], count: pub u32) -> pub [u8; 32] {
    assert(count == ROUNDS, "count is not the number of rounds");
    let mut digest = seed;
    for _ in 0..ROUNDS {
        digest = std::hash::blake3(digest);
    }
    digest
}
