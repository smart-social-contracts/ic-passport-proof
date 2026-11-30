package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.documents.Documents
import org.smartsocialcontracts.passportproof.core.files.FileException
import org.smartsocialcontracts.passportproof.core.files.FileFailure
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.math.BigInteger

class ProofFlowTest {
    private val passport = ToolPassport.rsaAa()
    private val request = TestRequests.build()
    private val noEvents: (FlowEvent) -> Unit = {}
    private val clock = { 1_795_000_000_000L }

    private fun chip(challengeOf: ByteArray? = Protocol.aaChallenge(request.binding)): ChipData =
        ReplayChipReader(passport).read(passport.key, challengeOf) {}

    private fun flow(
        registry: FakeRegistry = FakeRegistry(),
        prover: FakeProver = FakeProver(),
        witness: WitnessBuilder = FakeWitnessBuilder(),
        circuits: CircuitSource = fakeCircuits,
    ) = ProofFlow(registry, prover, circuits, witness, clock)

    /** Answers with a document that is not remembered: a fresh opening. */
    private fun ProofFlow.answer(request: RequestInfo, chip: ChipData, onEvent: (FlowEvent) -> Unit = noEvents) =
        run(request, chip, DocumentOpening.from(chip), onEvent)

    @Test
    fun registersThenProvesThenSubmits() {
        val registry = FakeRegistry()
        val prover = FakeProver()
        val events = mutableListOf<FlowEvent>()
        val verified = flow(registry, prover).answer(request, chip()) { events.add(it) }

        assertEquals(7L, verified.requestId)
        val registration = listOf("reg_dsc_rsa2048_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256")
        assertEquals(registration + "request_aa_rsa", prover.proved)
        assertEquals(1, registry.registered.size)
        assertEquals("the registry takes a registration only for a request", listOf(7L), registry.registeredFor)
        val (id, proof) = registry.submitted.single()
        assertEquals(7L, id)
        assertEquals("request_aa_rsa", proof.circuitId)
        assertEquals(
            listOf(
                FlowEvent.CheckingProver, FlowEvent.ReadingTree, FlowEvent.Plan(registration, "request_aa_rsa"),
                FlowEvent.Registering(1, 3), FlowEvent.Registering(2, 3), FlowEvent.Registering(3, 3), FlowEvent.SendingRegistration,
                FlowEvent.Proving, FlowEvent.Submitting,
            ),
            events,
        )
    }

    @Test
    fun theCircuitsOfThePlanAreFetchedBeforeTheFirstProofAndTheDownloadIsReported() {
        val prover = FakeProver()
        val prepared = mutableListOf<List<String>>()
        val circuits = object : CircuitSource {
            override fun circuit(circuitId: String) = circuitId.toByteArray()

            override fun prepare(circuitIds: List<String>, onProgress: (doneBytes: Long, totalBytes: Long) -> Unit) {
                assertTrue("nothing is proved before the circuits are there", prover.proved.isEmpty())
                prepared.add(circuitIds)
                onProgress(10, 40)
                onProgress(40, 40)
            }
        }
        val events = mutableListOf<FlowEvent>()
        flow(prover = prover, circuits = circuits).answer(request, chip()) { events.add(it) }

        val plan = listOf("reg_dsc_rsa2048_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256", "request_aa_rsa")
        assertEquals("asked once, for every circuit of the run", listOf(plan), prepared)
        val planned = events.indexOfFirst { it is FlowEvent.Plan }
        assertEquals(listOf(FlowEvent.Downloading(10, 40), FlowEvent.Downloading(40, 40), FlowEvent.Registering(1, 3)), events.subList(planned + 1, planned + 4))
        assertEquals(plan, prover.proved)
    }

    @Test
    fun withoutTheCircuitFilesNothingIsProvedRegisteredOrSent() {
        val registry = FakeRegistry()
        val prover = FakeProver()
        val circuits = object : CircuitSource {
            override fun circuit(circuitId: String) = error("no circuit was fetched")

            override fun prepare(circuitIds: List<String>, onProgress: (doneBytes: Long, totalBytes: Long) -> Unit) =
                throw FileException(FileFailure.NOT_SERVED, "The registry answered 404")
        }
        val e = assertThrows(FileException::class.java) { flow(registry, prover, circuits = circuits).answer(request, chip()) }
        assertEquals(FileFailure.NOT_SERVED, e.failure)
        assertTrue(prover.proved.isEmpty())
        assertTrue(registry.registered.isEmpty() && registry.submitted.isEmpty())
    }

    @Test
    fun theProofIsMadeForTheDocumentLeafAtItsPosition() {
        val registry = FakeRegistry()
        flow(registry).answer(request, chip())
        val opened = org.smartsocialcontracts.passportproof.core.crypto.PublicInputs.parse("request_aa_rsa", registry.submitted.single().second.publicInputs)
        assertEquals(BigInteger(1, registry.documentTree().root), opened["tree_root"])
        assertEquals(request.scopeId, opened["scope_id"])
        assertEquals(BigInteger.valueOf(20261118), opened["current_date"])
    }

    @Test
    fun anOpeningThatIsRegisteredSkipsRegistration() {
        val registry = FakeRegistry()
        val opening = DocumentOpening.from(chip())
        flow(registry).run(request, chip(), opening, noEvents)

        val prover = FakeProver()
        val events = mutableListOf<FlowEvent>()
        val next = TestRequests.build(requestId = 8)
        flow(registry, prover).run(next, chip(challengeOf = Protocol.aaChallenge(next.binding)), opening) { events.add(it) }
        assertEquals("only the request proof", listOf("request_aa_rsa"), prover.proved)
        assertEquals(1, registry.registered.size)
        assertTrue("the plan lists no registration", FlowEvent.Plan(emptyList(), "request_aa_rsa") in events)
    }

    @Test
    fun aPassportAddedWithoutARequestIsRegisteredByTheFirstRequestAndSkippedByTheNext() {
        // "Add a passport" in My documents: the passport is read and kept. There is no request, so the chip is not
        // challenged, and nothing is registered: the registry takes a registration only for a request.
        val registry = FakeRegistry()
        val storage = MemoryDocumentStorage()
        val documents = Documents(storage, MemoryFirstVersion())
        documents.remember(DocumentOpening.from(chip(challengeOf = null)), "Mine", showName = false)
        assertEquals("the record is kept", 1, storage.records.size)
        assertEquals("adding asks and tells the registry nothing", 0, registry.calls)

        // The first request answered with it registers it, for that request.
        val first = chip()
        val prover = FakeProver()
        flow(registry, prover).run(request, first, documents.find(first)!!.opening(first), noEvents)
        assertEquals(listOf(7L), registry.registeredFor)
        assertEquals("three registration proofs and the request's", 4, prover.proved.size)

        // The next request finds it registered.
        val next = TestRequests.build(requestId = 8)
        val second = chip(challengeOf = Protocol.aaChallenge(next.binding))
        val again = FakeProver()
        flow(registry, again).run(next, second, documents.find(second)!!.opening(second), noEvents)
        assertEquals("only the request proof", listOf("request_aa_rsa"), again.proved)
        assertEquals("still registered once", 1, registry.registered.size)
        assertEquals(2, registry.submitted.size)
    }

    // Answering without the chip: a remembered document that keeps its DG1 and DG15, for a request that does not need the chip's own proof.

    /** A registry in which the document behind [opening] is registered, as after a first request answered with its chip. */
    private fun registryWith(opening: DocumentOpening) = FakeRegistry().also { flow(it).run(request, chip(), opening, noEvents) }

    /** What a remembered document that answers without its chip gives back from its record, with no chip at hand. */
    private fun keptOpening(opening: DocumentOpening): DocumentOpening {
        val storage = MemoryDocumentStorage()
        Documents(storage, MemoryFirstVersion()).remember(opening, "Mine", showName = false, answerWithoutChip = true)
        return Documents(storage, MemoryFirstVersion()).all().single().keptOpening()!!
    }

    @Test
    fun aRegisteredDocumentAnswersFromWhatIsKeptWithoutItsChip() {
        val opening = DocumentOpening.from(chip())
        val registry = registryWith(opening)
        val prover = FakeProver()
        val events = mutableListOf<FlowEvent>()
        val next = TestRequests.build(mask = 3, requestId = 8)

        val verified = flow(registry, prover).runWithoutChip(next, keptOpening(opening)) { events.add(it) }

        assertEquals(8L, verified.requestId)
        assertEquals("only the request proof, and the one that uses no answer of the chip", listOf("request_noaa"), prover.proved)
        assertEquals("nothing is registered again", 1, registry.registered.size)
        val (id, proof) = registry.submitted.last()
        assertEquals(8L, id)
        assertEquals("request_noaa", proof.circuitId)
        assertEquals(
            listOf(FlowEvent.CheckingProver, FlowEvent.ReadingTree, FlowEvent.Plan(emptyList(), "request_noaa"), FlowEvent.Proving, FlowEvent.Submitting),
            events,
        )
        // The proof is for this request and for the leaf the chip's own read registered.
        val shown = org.smartsocialcontracts.passportproof.core.crypto.PublicInputs.parse("request_noaa", proof.publicInputs)
        assertEquals(BigInteger(1, registry.documentTree().root), shown["tree_root"])
        assertEquals(next.scopeId, shown["scope_id"])
    }

    @Test
    fun aRequestThatNeedsTheChipsOwnProofIsNeverAnsweredWithoutTheChip() {
        val opening = DocumentOpening.from(chip())
        val registry = registryWith(opening)
        val asked = registry.calls
        val prover = FakeProver()
        // Mask bit 8: the requester wants `aa_fresh`. What the phone keeps cannot give that, whatever else the request asks.
        for (mask in listOf(8, 8 or 1, 8 or 2 or 4)) {
            val needsChip = TestRequests.build(mask = mask, requestId = 9)
            val e = assertThrows(FlowException::class.java) { flow(registry, prover).runWithoutChip(needsChip, keptOpening(opening), noEvents) }
            assertEquals(FlowFailure.CHIP_NEEDED, e.failure)
        }
        assertTrue("nothing is proved", prover.proved.isEmpty())
        assertEquals("and the registry is neither asked nor told anything", asked, registry.calls)
    }

    @Test
    fun aDocumentThatIsNotRegisteredCannotAnswerWithoutItsChip() {
        // Added to My documents without a request, or the registry is another one: its leaf is not in the tree, and a
        // registration is made from the chip's security file, which the phone does not keep.
        val registry = FakeRegistry()
        val prover = FakeProver()
        val e = assertThrows(FlowException::class.java) { flow(registry, prover).runWithoutChip(TestRequests.build(mask = 3), keptOpening(DocumentOpening.from(chip())), noEvents) }
        assertEquals(FlowFailure.REGISTERING_NEEDS_CHIP, e.failure)
        assertTrue(prover.proved.isEmpty())
        assertTrue(registry.registered.isEmpty() && registry.submitted.isEmpty())
    }

    @Test
    fun aFreshOpeningOfARegisteredDocumentRegistersAgain() {
        val registry = FakeRegistry()
        flow(registry).answer(request, chip())
        val next = TestRequests.build(requestId = 8)
        flow(registry).answer(next, chip(challengeOf = Protocol.aaChallenge(next.binding)))
        assertEquals(2, registry.registered.size)
    }

    @Test
    fun aProverOfAnotherVersionIsRefusedBeforeAnyWork() {
        val registry = FakeRegistry()
        for (version in listOf("bb 6.0.0", "5.2.10", "", "bb 5.2")) {
            val prover = FakeProver(version)
            val e = assertThrows(version, ProverException::class.java) { flow(registry, prover).answer(request, chip()) }
            assertTrue(e.message!!.contains("5.2.1"))
            assertTrue(prover.proved.isEmpty())
        }
        assertTrue(registry.registered.isEmpty())
        // The version may be reported in any wording that contains it as a whole number.
        flow(prover = FakeProver("barretenberg v5.2.1 (aarch64)")).answer(request, chip())
    }

    @Test
    fun aProofForAnotherBindingIsNeverSubmitted() {
        val registry = FakeRegistry()
        assertThrows(ProverException::class.java) {
            flow(registry, witness = FakeWitnessBuilder(wrongBinding = true)).answer(request, chip())
        }
        assertTrue(registry.submitted.isEmpty())
    }

    @Test
    fun aRegistrationProofForAnotherLeafIsNeverSent() {
        val registry = FakeRegistry()
        val prover = FakeProver { it.copyOf().also { bytes -> bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte() } }
        assertThrows(ProverException::class.java) { flow(registry, prover).answer(request, chip()) }
        assertTrue(registry.registered.isEmpty())
    }

    @Test
    fun aTreeThatChangedIsReported() {
        val registry = FakeRegistry().apply { staleRoots = true }
        assertThrows(FlowException::class.java) { flow(registry).answer(request, chip()) }
        assertTrue(registry.submitted.isEmpty())
    }

    @Test
    fun aRequestThatNeedsTheChipRefusesADocumentWithoutIt() {
        val needsChip = TestRequests.build(mask = 1 or 8)
        val challenge = Protocol.aaChallenge(needsChip.binding)
        val plain = ToolPassport.noAa()
        val noAa = ReplayChipReader(plain).read(plain.key, challenge) {}
        assertTrue(noAa.activeAuth is ActiveAuthOutcome.NotSupported)
        fun refusal(chip: ChipData) = assertThrows(FlowException::class.java) { flow().answer(needsChip, chip) }.failure
        assertEquals(FlowFailure.NO_CHIP_KEY, refusal(noAa))

        val skipped = ReplayChipReader(passport).read(passport.key, null) {}
        assertEquals(FlowFailure.CHIP_NOT_ASKED, refusal(skipped))

        val failed = ChipData(skipped.com, skipped.sod, skipped.dg1, skipped.dg15, skipped.access, ActiveAuthOutcome.Failed("The chip did not answer the challenge"))
        assertEquals(FlowFailure.CHIP_DID_NOT_ANSWER, refusal(failed))
    }

    @Test
    fun theMerklePathCanComeFromElsewhere() {
        // The app passes the native library's path function; the flow must use it and the proof must still carry the right root.
        val calls = mutableListOf<Pair<Int, Int>>()
        val registry = FakeRegistry()
        val flow = ProofFlow(registry, FakeProver(), fakeCircuits, FakeWitnessBuilder(), clock) { leaves, index ->
            calls.add(leaves.size to index)
            org.smartsocialcontracts.passportproof.core.crypto.MerkleTree.path(leaves, index)
        }
        flow.answer(request, chip())
        assertEquals(listOf(1 to 0), calls)
    }

    @Test
    fun noAaDocumentsUseTheCircuitWithoutIt() {
        val plain = ToolPassport.noAa()
        val chip = ReplayChipReader(plain).read(plain.key, Protocol.aaChallenge(request.binding)) {}
        val prover = FakeProver()
        flow(prover = prover).answer(request, chip)
        assertEquals("request_noaa", prover.proved.last())
    }

    @Test
    fun decodesTheNativeLibrariesAnswer() {
        val raw = byteArrayOf(0, 0, 0, 3, 9, 8, 7) + ByteArray(64) { 1 }
        val decoded = org.smartsocialcontracts.passportproof.core.prover.Prover.decode(raw)
        assertEquals(listOf<Byte>(9, 8, 7), decoded.proof.toList())
        assertEquals(64, decoded.publicInputs.size)
        for (bad in listOf(byteArrayOf(0, 0), byteArrayOf(0, 0, 0, 9, 1), byteArrayOf(0, 0, 0, 1, 5, 1, 2, 3))) {
            assertThrows(ProverException::class.java) { org.smartsocialcontracts.passportproof.core.prover.Prover.decode(bad) }
        }
    }
}
