// The smallest circuit with a private input, public inputs and a return value. check-toolchain.sh proves it
// with the pinned nargo and bb and checks the proof with the verifier crate the canister uses.
use poseidon::poseidon2::Poseidon2;

fn main(secret: Field, salt: pub Field) -> pub Field {
    Poseidon2::hash([secret, salt], 2)
}
