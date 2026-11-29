package org.smartsocialcontracts.passportproof

import android.content.Context
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProofBytes
import org.smartsocialcontracts.passportproof.core.prover.Prover
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.IOException

/**
 * Stands in until the native prover library (`libippprover.so`, built from source with the NDK in `prover-native/`)
 * is part of the build. Every call says so, so nothing can pretend to prove.
 */
object UnavailableProver : Prover {
    private const val REASON = "The prover library is not part of this build, so no proof can be made yet."
    override fun version(): String = throw ProverException(REASON)
    override fun prove(circuitJson: ByteArray, inputsJson: String): ProofBytes = throw ProverException(REASON)
    override fun verificationKey(circuitJson: ByteArray): ByteArray = throw ProverException(REASON)
}

/** The compiled circuits shipped as app assets: `assets/circuits/<circuit id>.json`. */
class AssetCircuitSource(private val context: Context) : CircuitSource {
    override fun circuit(circuitId: String): ByteArray = try {
        require(circuitId.matches(Regex("[a-z0-9_]+"))) { "Not a circuit id: $circuitId" }
        context.assets.open("circuits/$circuitId.json").use { it.readBytes() }
    } catch (e: IOException) {
        throw ProverException("The circuit '$circuitId' is not part of this build", e)
    }
}
