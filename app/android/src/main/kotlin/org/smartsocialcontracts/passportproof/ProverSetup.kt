package org.smartsocialcontracts.passportproof

import android.content.Context
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProofBytes
import org.smartsocialcontracts.passportproof.core.prover.Prover
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import org.smartsocialcontracts.passportproof.core.prover.SrsFiles
import org.smartsocialcontracts.passportproof.prover.NativeProver
import java.io.File
import java.io.IOException
import java.math.BigInteger

/**
 * The on-device prover: [NativeProver] (`libippprover.so`, built from source with the NDK in `prover-native/`) behind the
 * [Prover] interface. The SRS is copied from the APK to private storage on first use and checked against its pinned hashes.
 * If the library is not in this build (a debug build made without it), every call says so and nothing pretends to prove.
 * The library's own error text can quote values from the circuit's inputs, so it is dropped here: it is never shown,
 * logged or kept (R1).
 */
class NativeProverAdapter(private val context: Context, private val threads: Int = defaultThreads()) : Prover {
    private val srsDirectory: File by lazy {
        SrsFiles().ensure(File(context.filesDir, "srs")) { context.assets.open(it) }
    }

    override fun version(): String = guard { NativeProver.version() }

    override fun prove(circuitJson: ByteArray, inputsJson: String): ProofBytes =
        guard { Prover.decode(NativeProver.prove(circuitJson, inputsJson, srsDirectory.path, threads)) }

    override fun verificationKey(circuitJson: ByteArray): ByteArray = guard { NativeProver.verificationKey(circuitJson, srsDirectory.path) }

    private fun <T> guard(call: () -> T): T = try {
        call()
    } catch (e: ProverException) {
        throw e
    } catch (e: LinkageError) {
        throw ProverException("The prover library is not part of this build, so no proof can be made.")
    } catch (e: RuntimeException) {
        throw ProverException("The prover refused the inputs of this circuit, or could not read its files.")
    }

    companion object {
        /** Four threads is what the library was measured with; more do not help the cores of a phone that differ in speed. */
        fun defaultThreads() = Runtime.getRuntime().availableProcessors().coerceIn(1, 4)
    }
}

/**
 * The Merkle path of a leaf computed by the native library (Barretenberg's Poseidon2 is much faster than BigInteger).
 * Without the library it is computed in Kotlin, which gives the same path, only more slowly.
 */
fun nativeMerklePath(leaves: List<BigInteger>, index: Int): List<BigInteger> {
    val depth = MerkleTree.DOCUMENT_TREE_DEPTH
    val words = try {
        NativeProver.merklePath(leaves.fold(ByteArray(0)) { all, leaf -> all + Protocol.u256be(leaf) }, index, depth)
    } catch (e: LinkageError) {
        return MerkleTree.path(leaves, index, depth)
    }
    check(words.size == 32 * depth) { "The native library returned a path of the wrong length" }
    return List(depth) { BigInteger(1, words.copyOfRange(32 * it, 32 * it + 32)) }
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
