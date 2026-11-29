// A circuit for the tests of app/prover-native, not part of the protocol: the smallest one that refuses an input.
fn main(count: pub u32) {
    assert(count == 2, "count is not two");
}
