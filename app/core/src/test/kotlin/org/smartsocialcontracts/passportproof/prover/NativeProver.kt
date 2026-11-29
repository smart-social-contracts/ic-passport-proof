package org.smartsocialcontracts.passportproof.prover

/**
 * The native methods of the app's NativeProver (app/android/.../prover/NativeProver.kt), declared again for the JVM of
 * the host end-to-end test. JNI binds by class and method name, so libippprover.so cannot tell the two apart. The
 * library is the x86-64 build of the same crate (e2e/prover-host.sh), loaded from the file that the system property
 * `ipp.prover.library` names; nothing else in the tests loads it.
 */
object NativeProver {
    init {
        System.load(requireNotNull(System.getProperty("ipp.prover.library")) { "ipp.prover.library is not set" })
    }

    external fun version(): String

    external fun prove(circuitJson: ByteArray, inputsJson: String, srsPath: String, threads: Int): ByteArray

    external fun verificationKey(circuitJson: ByteArray, srsPath: String): ByteArray

    external fun poseidon2Hash(inputs: ByteArray): ByteArray

    external fun merklePath(leaves: ByteArray, index: Int, depth: Int): ByteArray
}
