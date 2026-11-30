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
import java.util.Calendar
import java.util.TimeZone

/** Why a request cannot be answered with this document. The screen has a sentence for each, in every language. */
enum class FlowFailure {
    /** The registry took the registration, but the document's leaf is not in its tree. */
    NOT_REGISTERED,
    /** The tree changed between reading its leaves and its roots. */
    TREE_CHANGED,
    /** The registry returned fewer leaves than its tree holds. */
    TREE_INCOMPLETE,
    /** The request needs the chip's own proof, and the document has no chip key. */
    NO_CHIP_KEY,
    /** The request needs the chip's own proof, and the chip was not asked for it. */
    CHIP_NOT_ASKED,
    /** The request needs the chip's own proof, and the chip did not give it. */
    CHIP_DID_NOT_ANSWER,
    /** The request needs the chip's own proof, and the document was to answer from what the phone keeps, without its chip. */
    CHIP_NEEDED,
    /** The document was to answer without its chip, but it is not in the registry's tree: registering it needs the chip. */
    REGISTERING_NEEDS_CHIP,
}

/** The request cannot be answered with this document, for a reason the user can act on. */
class FlowException(val failure: FlowFailure) : Exception(failure.name)

/** What the screen shows while the proof is made. */
sealed class FlowEvent {
    object CheckingProver : FlowEvent()
    object ReadingTree : FlowEvent()

    /**
     * The proofs this run makes, by circuit id: the three registration proofs if the document is not in the registry's
     * tree yet (none otherwise), then the request proof. Sent once, before the first proof, so that the screen can list
     * the steps and say how long each may take.
     */
    data class Plan(val registration: List<String>, val request: String) : FlowEvent()

    /** Circuit files are being fetched: so many bytes of so many. Sent only if a circuit of the plan is not on the phone yet. */
    data class Downloading(val doneBytes: Long, val totalBytes: Long) : FlowEvent()
    data class Registering(val step: Int, val of: Int) : FlowEvent()
    object SendingRegistration : FlowEvent()
    object Proving : FlowEvent()
    object Submitting : FlowEvent()
}

/**
 * Answers one request with one document that was just read (protocol section 2): register the document if its leaf is
 * not in the registry's tree yet, then prove the request against the tree, then submit. Every proof is checked against
 * the request before it leaves the phone. Nothing is stored here: whether a document is remembered is the caller's
 * business, which hands in the opening.
 */
class ProofFlow(
    private val registry: RegistryApi,
    private val prover: Prover,
    private val circuits: CircuitSource,
    private val witness: WitnessBuilder,
    private val clock: () -> Long = System::currentTimeMillis,
    private val pageSize: Int = 1000,
    /** The sibling path of a leaf in the document tree. The native library computes it much faster than Kotlin can. */
    private val merklePath: (leaves: List<BigInteger>, index: Int) -> List<BigInteger> = { leaves, index -> MerkleTree.path(leaves, index) },
) {
    /**
     * [opening] is the document's: the one of a remembered document, which skips registration if it is still in the
     * tree, or a fresh one ([DocumentOpening.from]).
     */
    fun run(request: RequestInfo, chip: ChipData, opening: DocumentOpening, onEvent: (FlowEvent) -> Unit): Verified {
        onEvent(FlowEvent.CheckingProver)
        Prover.requireExpectedVersion(prover)
        requireChipProof(request, chip)

        // The tree is read now, not remembered from an earlier run or from this phone's own registration: a proof made
        // against an old root would show that this document was registered at that time, and all its requests would carry
        // the same root. The latest root is the one everyone else's proofs carry too.
        onEvent(FlowEvent.ReadingTree)
        var tree = Tree.download(registry, pageSize)
        var index = tree.indexOf(opening.leaf)
        val registration = if (index < 0) witness.registration(chip, opening, trustAnchors()) else emptyList()
        val plan = FlowEvent.Plan(registration.map { it.circuitId }, witness.requestCircuit(chip, request))
        onEvent(plan)
        circuits.prepare(plan.registration + plan.request) { done, total -> onEvent(FlowEvent.Downloading(done, total)) }
        if (registration.isNotEmpty()) {
            register(request, registration, opening, onEvent)
            // Registering takes a while and changes the tree: read it again before proving the request.
            tree = Tree.download(registry, pageSize)
            index = tree.indexOf(opening.leaf)
            if (index < 0) throw FlowException(FlowFailure.NOT_REGISTERED)
        }

        return answer(request, opening, tree, index, onEvent) { material -> witness.request(chip, opening, material) }
    }

    /**
     * Answers [request] from what a remembered document keeps of itself ([opening], `RememberedDocument.keptOpening`),
     * without its chip. Only a request that does not need the chip's own proof can be answered so, and only while the
     * document is in the registry's tree: a registration is made from the chip's security file, which is never kept.
     * The proof is the one of a chip that was read but not asked to sign: the registry records `aa_skipped` for a
     * document with a chip key and `none_unsupported` for one without (protocol section 4).
     */
    fun runWithoutChip(request: RequestInfo, opening: DocumentOpening, onEvent: (FlowEvent) -> Unit): Verified {
        if (request.query.requiresChipAuth) throw FlowException(FlowFailure.CHIP_NEEDED)
        onEvent(FlowEvent.CheckingProver)
        Prover.requireExpectedVersion(prover)
        onEvent(FlowEvent.ReadingTree)
        val tree = Tree.download(registry, pageSize)
        val index = tree.indexOf(opening.leaf)
        if (index < 0) throw FlowException(FlowFailure.REGISTERING_NEEDS_CHIP)
        val plan = FlowEvent.Plan(emptyList(), CircuitSelection.REQUEST_NOAA)
        onEvent(plan)
        circuits.prepare(listOf(plan.request)) { done, total -> onEvent(FlowEvent.Downloading(done, total)) }
        return answer(request, opening, tree, index, onEvent) { material -> witness.requestWithoutChip(opening, material) }
    }

    /** Proves the request for the leaf at [index] of [tree] and submits the proof, after checking it against the request. */
    private fun answer(request: RequestInfo, opening: DocumentOpening, tree: Tree, index: Int, onEvent: (FlowEvent) -> Unit, inputs: (RequestMaterial) -> CircuitCall): Verified {
        val path = merklePath(tree.leaves, index)
        val root = MerkleTree.rootFromPath(opening.leaf, index.toLong(), path)
        if (!tree.recentRoots.contains(root)) throw FlowException(FlowFailure.TREE_CHANGED)

        onEvent(FlowEvent.Proving)
        val material = RequestMaterial(request, root, index.toLong(), path, today())
        val call = inputs(material)
        val proof = prove(call)
        checkRequestProof(call.circuitId, request, material, proof)

        onEvent(FlowEvent.Submitting)
        return registry.submitProof(request.requestId, ProofData(call.circuitId, proof.proof, proof.publicInputs))
    }

    private fun trustAnchors() = generateSequence(0L) { it + pageSize }
        .map { registry.cscaEntries(it, pageSize) }
        .takeWhile { it.isNotEmpty() }
        .flatten().toList()

    /** The registry takes a registration only for an open request of an allowed requester, so it names this request. */
    private fun register(request: RequestInfo, calls: List<CircuitCall>, opening: DocumentOpening, onEvent: (FlowEvent) -> Unit) {
        val proofs = calls.mapIndexed { i, call ->
            onEvent(FlowEvent.Registering(i + 1, calls.size))
            val proof = prove(call)
            ProofData(call.circuitId, proof.proof, proof.publicInputs)
        }
        // The last registration proof outputs the leaf; it must be the leaf this phone will open.
        val last = proofs.last()
        val leaf = PublicInputs.parse(last.circuitId, last.publicInputs)["leaf"]
        if (leaf != opening.leaf) throw ProverException("The registration proof is for another document leaf than this phone computed. Nothing was sent.")
        onEvent(FlowEvent.SendingRegistration)
        registry.registerDocument(request.requestId, proofs)
    }

    private fun prove(call: CircuitCall): ProofBytes = prover.prove(circuits.circuit(call.circuitId), call.inputsJson)

    /** A request that demands the chip's proof cannot be answered by a document that did not give one. */
    private fun requireChipProof(request: RequestInfo, chip: ChipData) {
        if (!request.query.requiresChipAuth) return
        when (chip.activeAuth) {
            is ActiveAuthOutcome.Done -> Unit
            is ActiveAuthOutcome.NotSupported -> throw FlowException(FlowFailure.NO_CHIP_KEY)
            is ActiveAuthOutcome.Skipped -> throw FlowException(FlowFailure.CHIP_NOT_ASKED)
            is ActiveAuthOutcome.Failed -> throw FlowException(FlowFailure.CHIP_DID_NOT_ANSWER)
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
                    if (page.isEmpty()) throw FlowException(FlowFailure.TREE_INCOMPLETE)
                    page.forEach { leaves.add(BigInteger(1, it)) }
                }
                return Tree(leaves.take(info.size.toInt()), info.recentRoots.map { BigInteger(1, it) }.toSet())
            }
        }
    }
}
