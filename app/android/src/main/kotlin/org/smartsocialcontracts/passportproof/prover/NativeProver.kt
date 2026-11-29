package org.smartsocialcontracts.passportproof.prover

/**
 * The on-device prover, libippprover.so: ACVM witness generation, Barretenberg UltraHonk proving and the Poseidon2
 * hash of the circuits, built from source in app/prover-native. Its JNI side is app/prover-native/src/java.rs; the
 * two must name the same functions.
 *
 * A function that fails throws a RuntimeException carrying the library's message: the inputs do not satisfy the
 * circuit, a file is missing or malformed, or Barretenberg reports an error. The message can quote values from
 * the inputs, so treat it as you treat them: never log or send it (R1). Proving calls run one at a time, and each
 * blocks for as long as the proof takes, so call from a worker thread.
 */
object NativeProver {
    init {
        System.loadLibrary("ippprover")
    }

    /** The pinned versions the library was built from, for example "bb 5.2.1 / acvm 1.0.0". */
    external fun version(): String

    /**
     * Proves a circuit: a zero-knowledge proof with the Keccak transcript, what `bb prove -t evm` makes.
     *
     * @param circuitJson the circuit as `nargo compile` writes it
     * @param inputsJson the circuit's parameters by name, as one JSON object
     * @param srsPath a directory holding `bn254_g1.dat` and `bn254_g2.dat`, as app/prover-native/srs.sh makes it.
     *   It is read once per process; a later call must name the same directory.
     * @param threads the number of threads to prove with, at least 1
     * @return the proof length as 4 bytes big-endian, the proof, then the public inputs as 32-byte words
     */
    external fun prove(circuitJson: ByteArray, inputsJson: String, srsPath: String, threads: Int): ByteArray

    /** The circuit's verification key, what `bb write_vk -t evm` makes. For [srsPath] see [prove]. */
    external fun verificationKey(circuitJson: ByteArray, srsPath: String): ByteArray

    /**
     * Noir's `Poseidon2::hash(inputs, n)` of n field elements.
     *
     * @param inputs n field elements as 32-byte big-endian words
     * @return the hash, 32 bytes big-endian
     */
    external fun poseidon2Hash(inputs: ByteArray): ByteArray

    /**
     * The path of a leaf in a Poseidon2 Merkle tree whose leaves fill it from index 0, the rest being empty (zero):
     * `ipp_crypto.merkle.path`. The registry's document tree has depth 24.
     *
     * @param leaves the leaves as 32-byte big-endian words
     * @return the sibling at every level, bottom-up, as [depth] 32-byte words
     */
    external fun merklePath(leaves: ByteArray, index: Int, depth: Int): ByteArray
}
