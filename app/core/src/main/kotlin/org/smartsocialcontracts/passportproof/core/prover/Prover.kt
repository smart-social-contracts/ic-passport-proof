package org.smartsocialcontracts.passportproof.core.prover

/**
 * The versions that circuits, the verifier canister and the app's prover must share (circuits/TOOLCHAIN). The canister's
 * verifier accepts exactly one proof format: Barretenberg 5.2.1 with the Keccak transcript. A proof from bb 6.x fails
 * there with "Sumcheck Failed", so a prover of another version is refused before any work is done.
 */
object Toolchain {
    const val BB_VERSION = "5.2.1"
    const val NARGO_VERSION = "1.0.0"
}

open class ProverException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** A proof and the public inputs it was made for: concatenated 32-byte big-endian words, as the registry takes them. */
class ProofBytes(val proof: ByteArray, val publicInputs: ByteArray)

/**
 * Generates the witness and proves, in one call, for one compiled circuit. A thin layer over the native library
 * (`NativeProver`, built from source with the NDK): the Kotlin side knows nothing about proving. Blocking and heavy;
 * call it from a background thread. Proving happens on this phone only (R8).
 */
interface Prover {
    /** The Barretenberg version the native library was built from. It must contain [Toolchain.BB_VERSION] as a whole number. */
    fun version(): String

    /** [circuitJson] is the compiled circuit, [inputsJson] its inputs as nargo reads them. */
    @Throws(ProverException::class)
    fun prove(circuitJson: ByteArray, inputsJson: String): ProofBytes

    /** The verification key of the circuit, for checks against the verifier canister's stored key. */
    @Throws(ProverException::class)
    fun verificationKey(circuitJson: ByteArray): ByteArray

    companion object {
        /**
         * Reads the native library's answer: `u32be(proof length) || proof || public inputs`, the public inputs being
         * 32-byte words.
         */
        fun decode(raw: ByteArray): ProofBytes {
            if (raw.size < 4) throw ProverException("The prover returned too little data")
            val length = ((raw[0].toLong() and 0xFF) shl 24) or ((raw[1].toLong() and 0xFF) shl 16) or
                ((raw[2].toLong() and 0xFF) shl 8) or (raw[3].toLong() and 0xFF)
            if (length > raw.size - 4) throw ProverException("The prover's proof is longer than its output")
            val inputs = raw.size - 4 - length.toInt()
            if (inputs % 32 != 0) throw ProverException("The prover's public inputs are not whole 32-byte words")
            return ProofBytes(raw.copyOfRange(4, 4 + length.toInt()), raw.copyOfRange(4 + length.toInt(), raw.size))
        }

        /** Fails loudly if the prover is not built from the Barretenberg version the verifier canister understands. */
        fun requireExpectedVersion(prover: Prover) {
            val version = try {
                prover.version()
            } catch (e: Exception) {
                throw ProverException("The prover library could not be loaded: ${e.message}", e)
            }
            val numbers = version.split(Regex("[^0-9.]+")).filter { it.isNotEmpty() }
            if (Toolchain.BB_VERSION !in numbers) {
                throw ProverException(
                    "The prover is built from Barretenberg '$version', but the canister's verifier needs ${Toolchain.BB_VERSION}. " +
                        "Proofs from another version are rejected, so none is made.",
                )
            }
        }
    }
}

/** Where the compiled circuits come from. A circuit that is not there is an error: no other one stands in for it. */
fun interface CircuitSource {
    @Throws(ProverException::class)
    fun circuit(circuitId: String): ByteArray

    /**
     * Called once in a run, before its first proof, with the circuits the run will prove. A source that has to fetch its
     * circuits does it now, and reports the bytes as they arrive; it reports nothing if nothing had to be fetched.
     */
    fun prepare(circuitIds: List<String>, onProgress: (doneBytes: Long, totalBytes: Long) -> Unit) {}
}
