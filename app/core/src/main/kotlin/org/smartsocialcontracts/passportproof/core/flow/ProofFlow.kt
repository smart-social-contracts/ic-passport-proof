package org.smartsocialcontracts.passportproof.core.flow

import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.crypto.PublicInputs
import org.smartsocialcontracts.passportproof.core.protocol.ProofData
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.RegistryApi
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProofBytes
import org.smartsocialcontracts.passportproof.core.prover.Prover
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Calendar
import java.util.TimeZone

/** The request cannot be answered with this document, for a reason the user can act on. */
class FlowException(message: String) : Exception(message)

/** What the screen shows while the proof is made. */
sealed class FlowEvent {
    object CheckingProver : FlowEvent()
    object ReadingTree : FlowEvent()
    data class Registering(val step: Int, val of: Int) : FlowEvent()
    object Proving : FlowEvent()
    object Submitting : FlowEvent()
}

/**
 * Answers one request with one document that was just read (protocol section 2): register the document if its leaf is
 * not in the registry's tree yet, then prove the request against the tree, then submit. Every proof is checked against
 * the request before it leaves the phone.
 */
class ProofFlow(
    private val registry: RegistryApi,
    private val prover: Prover,
    private val circuits: CircuitSource,
    private val witness: WitnessBuilder,
    private val store: OpeningStore = NoOpeningStore,
    private val clock: () -> Long = System::currentTimeMillis,
    private val random: SecureRandom = SecureRandom(),
    private val pageSize: Int = 1000,
    /** The sibling path of a leaf in the document tree. The native library computes it much faster than Kotlin can. */
    private val merklePath: (leaves: List<BigInteger>, index: Int) -> List<BigInteger> = { leaves, index -> MerkleTree.path(leaves, index) },
) {
    /**
     * [remember] is the user's choice to keep the opening on this phone (encrypted), so that the next request skips
     * registration. Without it nothing is stored.
     */
    fun run(request: RequestInfo, chip: ChipData, remember: Boolean, onEvent: (FlowEvent) -> Unit): Verified {
        onEvent(FlowEvent.CheckingProver)
        Prover.requireExpectedVersion(prover)
        requireChipProof(request, chip)

        val stored = store.load()?.takeIf { it.isFor(chip) }
        val opening = stored ?: DocumentOpening.from(chip, random)

        // The tree is read now, not remembered from an earlier run or from this phone's own registration: a proof made
        // against an old root would show that this document was registered at that time, and all its requests would carry
        // the same root. The latest root is the one everyone else's proofs carry too.
        onEvent(FlowEvent.ReadingTree)
        var tree = Tree.download(registry, pageSize)
        var index = tree.indexOf(opening.leaf)
        if (index < 0) {
            register(request, chip, opening, onEvent)
            // Registering takes a while and changes the tree: read it again before proving the request.
            tree = Tree.download(registry, pageSize)
            index = tree.indexOf(opening.leaf)
            if (index < 0) throw FlowException("The registry did not add the document. Try again.")
        }
        if (remember && stored == null) store.save(opening)

        val path = merklePath(tree.leaves, index)
        val root = MerkleTree.rootFromPath(opening.leaf, index.toLong(), path)
        if (!tree.recentRoots.contains(root)) throw FlowException("The registry's document tree changed while it was read. Try again.")

        onEvent(FlowEvent.Proving)
        val material = RequestMaterial(request, root, index.toLong(), path, today())
        val call = witness.request(chip, opening, material)
        val proof = prove(call)
        checkRequestProof(call.circuitId, request, material, proof)

        onEvent(FlowEvent.Submitting)
        return registry.submitProof(request.requestId, ProofData(call.circuitId, proof.proof, proof.publicInputs))
    }

    /** The registry takes a registration only for an open request of an allowed requester, so it names this request. */
    private fun register(request: RequestInfo, chip: ChipData, opening: DocumentOpening, onEvent: (FlowEvent) -> Unit) {
        val anchors = generateSequence(0L) { it + pageSize }
            .map { registry.cscaEntries(it, pageSize) }
            .takeWhile { it.isNotEmpty() }
            .flatten().toList()
        val calls = witness.registration(chip, opening, anchors)
        val proofs = calls.mapIndexed { i, call ->
            onEvent(FlowEvent.Registering(i + 1, calls.size))
            val proof = prove(call)
            ProofData(call.circuitId, proof.proof, proof.publicInputs)
        }
        // The last registration proof outputs the leaf; it must be the leaf this phone will open.
        val last = proofs.last()
        val leaf = PublicInputs.parse(last.circuitId, last.publicInputs)["leaf"]
        if (leaf != opening.leaf) throw ProverException("The registration proof is for another document leaf than this phone computed. Nothing was sent.")
        registry.registerDocument(request.requestId, proofs)
    }

    private fun prove(call: CircuitCall): ProofBytes = prover.prove(circuits.circuit(call.circuitId), call.inputsJson)

    /** A request that demands the chip's proof cannot be answered by a document that did not give one. */
    private fun requireChipProof(request: RequestInfo, chip: ChipData) {
        if (!request.query.requiresChipAuth) return
        when (val outcome = chip.activeAuth) {
            is ActiveAuthOutcome.Done -> Unit
            is ActiveAuthOutcome.NotSupported -> throw FlowException("The requester needs proof that the chip is present, and this document cannot give it: it has no Active Authentication.")
            is ActiveAuthOutcome.Skipped -> throw FlowException("The chip's authentication was not run for this request. Try again.")
            is ActiveAuthOutcome.Failed -> throw FlowException("The requester needs proof that the chip is present, but ${outcome.reason.replaceFirstChar { it.lowercase() }}.")
        }
    }

    /** The proof must say what the request says; if it does not, nothing is submitted (R4). */
    private fun checkRequestProof(circuitId: String, request: RequestInfo, material: RequestMaterial, proof: ProofBytes) {
        val inputs = try {
            PublicInputs.parse(circuitId, proof.publicInputs)
        } catch (e: IllegalArgumentException) {
            throw ProverException("The prover's public inputs are not those of a request proof: ${e.message}", e)
        }
        val (hi, lo) = Protocol.bindingHalves(request.binding)
        val expected = mapOf(
            "tree_root" to material.treeRoot,
            "scope_id" to request.scopeId,
            "binding_hi" to hi,
            "binding_lo" to lo,
            "current_date" to BigInteger.valueOf(material.currentDate.toLong()),
            "mask" to BigInteger.valueOf(request.query.mask.toLong()),
            "min_age" to BigInteger.valueOf(request.query.minAge.toLong()),
        )
        for ((name, value) in expected) {
            if (inputs[name] != value) throw ProverException("The proof's '$name' is not the request's. Nothing was sent.")
        }
        if (request.query.requiresChipAuth && inputs["chip_auth"] != BigInteger.valueOf(PublicInputs.CHIP_AUTH_AA_FRESH.toLong())) {
            throw ProverException("The proof does not show a fresh chip authentication. Nothing was sent.")
        }
    }

    private fun today(): Int {
        val calendar = Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply { timeInMillis = clock() }
        return calendar.get(Calendar.YEAR) * 10000 + (calendar.get(Calendar.MONTH) + 1) * 100 + calendar.get(Calendar.DAY_OF_MONTH)
    }

    /** The registry's leaves, downloaded in pages. They are pinned by the proof: a wrong tree makes the proof fail. */
    private class Tree(val leaves: List<BigInteger>, val recentRoots: Set<BigInteger>) {
        fun indexOf(leaf: BigInteger) = leaves.indexOf(leaf)

        companion object {
            fun download(registry: RegistryApi, pageSize: Int): Tree {
                val info = registry.documentTree()
                val leaves = mutableListOf<BigInteger>()
                while (leaves.size < info.size) {
                    val page = registry.leaves(leaves.size.toLong(), pageSize)
                    if (page.isEmpty()) throw FlowException("The registry returned fewer leaves than its tree holds.")
                    page.forEach { leaves.add(BigInteger(1, it)) }
                }
                return Tree(leaves.take(info.size.toInt()), info.recentRoots.map { BigInteger(1, it) }.toSet())
            }
        }
    }
}
