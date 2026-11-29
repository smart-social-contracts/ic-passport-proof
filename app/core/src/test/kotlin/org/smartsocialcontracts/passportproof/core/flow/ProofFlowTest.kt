package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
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
        store: OpeningStore = NoOpeningStore,
    ) = ProofFlow(registry, prover, fakeCircuits, witness, store, clock)

    @Test
    fun registersThenProvesThenSubmits() {
        val registry = FakeRegistry()
        val prover = FakeProver()
        val events = mutableListOf<FlowEvent>()
        val verified = flow(registry, prover).run(request, chip(), remember = false) { events.add(it) }

        assertEquals(7L, verified.requestId)
        assertEquals(listOf("reg_dsc_rsa2048_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256", "request_aa_rsa"), prover.proved)
        assertEquals(1, registry.registered.size)
        assertEquals("the registry takes a registration only for a request", listOf(7L), registry.registeredFor)
        val (id, proof) = registry.submitted.single()
        assertEquals(7L, id)
        assertEquals("request_aa_rsa", proof.circuitId)
        assertEquals(
            listOf(FlowEvent.CheckingProver, FlowEvent.ReadingTree, FlowEvent.Registering(1, 3), FlowEvent.Registering(2, 3), FlowEvent.Registering(3, 3), FlowEvent.Proving, FlowEvent.Submitting),
            events,
        )
    }

    @Test
    fun theProofIsMadeForTheDocumentLeafAtItsPosition() {
        val registry = FakeRegistry()
        flow(registry).run(request, chip(), remember = false, onEvent = noEvents)
        val opened = org.smartsocialcontracts.passportproof.core.crypto.PublicInputs.parse("request_aa_rsa", registry.submitted.single().second.publicInputs)
        assertEquals(BigInteger(1, registry.documentTree().root), opened["tree_root"])
        assertEquals(request.scopeId, opened["scope_id"])
        assertEquals(BigInteger.valueOf(20261118), opened["current_date"])
    }

    @Test
    fun aRememberedOpeningSkipsRegistration() {
        val registry = FakeRegistry()
        val store = MemoryOpeningStore()
        flow(registry, store = store).run(request, chip(), remember = true, onEvent = noEvents)
        assertNotNull(store.saved)

        val prover = FakeProver()
        flow(registry, prover, store = store).run(TestRequests.build(requestId = 8), chip(challengeOf = Protocol.aaChallenge(TestRequests.build(requestId = 8).binding)), remember = true, onEvent = noEvents)
        assertEquals("only the request proof", listOf("request_aa_rsa"), prover.proved)
        assertEquals(1, registry.registered.size)
    }

    @Test
    fun nothingIsStoredWithoutConsent() {
        val store = MemoryOpeningStore()
        flow(store = store).run(request, chip(), remember = false, onEvent = noEvents)
        assertNull(store.saved)
    }

    @Test
    fun anOpeningOfAnotherDocumentIsNotUsed() {
        val store = MemoryOpeningStore()
        val other = ToolPassport.rsaAa()
        store.saved = DocumentOpening.from(ReplayChipReader(other).read(other.key, null) {})
        val registry = FakeRegistry()
        flow(registry, store = store).run(request, chip(), remember = false, onEvent = noEvents)
        assertEquals(1, registry.registered.size)
    }

    @Test
    fun aProverOfAnotherVersionIsRefusedBeforeAnyWork() {
        val registry = FakeRegistry()
        for (version in listOf("bb 6.0.0", "5.2.10", "", "bb 5.2")) {
            val prover = FakeProver(version)
            val e = assertThrows(version, ProverException::class.java) { flow(registry, prover).run(request, chip(), false, noEvents) }
            assertTrue(e.message!!.contains("5.2.1"))
            assertTrue(prover.proved.isEmpty())
        }
        assertTrue(registry.registered.isEmpty())
        // The version may be reported in any wording that contains it as a whole number.
        flow(prover = FakeProver("barretenberg v5.2.1 (aarch64)")).run(request, chip(), false, noEvents)
    }

    @Test
    fun aProofForAnotherBindingIsNeverSubmitted() {
        val registry = FakeRegistry()
        assertThrows(ProverException::class.java) {
            flow(registry, witness = FakeWitnessBuilder(wrongBinding = true)).run(request, chip(), false, noEvents)
        }
        assertTrue(registry.submitted.isEmpty())
    }

    @Test
    fun aRegistrationProofForAnotherLeafIsNeverSent() {
        val registry = FakeRegistry()
        val prover = FakeProver { it.copyOf().also { bytes -> bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte() } }
        assertThrows(ProverException::class.java) { flow(registry, prover).run(request, chip(), false, noEvents) }
        assertTrue(registry.registered.isEmpty())
    }

    @Test
    fun aTreeThatChangedIsReported() {
        val registry = FakeRegistry().apply { staleRoots = true }
        assertThrows(FlowException::class.java) { flow(registry).run(request, chip(), false, noEvents) }
        assertTrue(registry.submitted.isEmpty())
    }

    @Test
    fun aRequestThatNeedsTheChipRefusesADocumentWithoutIt() {
        val needsChip = TestRequests.build(mask = 1 or 8)
        val challenge = Protocol.aaChallenge(needsChip.binding)
        val plain = ToolPassport.noAa()
        val noAa = ReplayChipReader(plain).read(plain.key, challenge) {}
        assertTrue(noAa.activeAuth is ActiveAuthOutcome.NotSupported)
        val e = assertThrows(FlowException::class.java) { flow().run(needsChip, noAa, false, noEvents) }
        assertTrue(e.message!!.contains("cannot give it"))

        val skipped = ReplayChipReader(passport).read(passport.key, null) {}
        assertTrue(assertThrows(FlowException::class.java) { flow().run(needsChip, skipped, false, noEvents) }.message!!.contains("not run"))

        val failed = ChipData(skipped.com, skipped.sod, skipped.dg1, skipped.dg15, skipped.access, ActiveAuthOutcome.Failed("The chip did not answer the challenge"))
        assertTrue(assertThrows(FlowException::class.java) { flow().run(needsChip, failed, false, noEvents) }.message!!.contains("did not answer"))
    }

    @Test
    fun theMerklePathCanComeFromElsewhere() {
        // The app passes the native library's path function; the flow must use it and the proof must still carry the right root.
        val calls = mutableListOf<Pair<Int, Int>>()
        val registry = FakeRegistry()
        val flow = ProofFlow(registry, FakeProver(), fakeCircuits, FakeWitnessBuilder(), NoOpeningStore, clock) { leaves, index ->
            calls.add(leaves.size to index)
            org.smartsocialcontracts.passportproof.core.crypto.MerkleTree.path(leaves, index)
        }
        flow.run(request, chip(), remember = false, onEvent = noEvents)
        assertEquals(listOf(1 to 0), calls)
    }

    @Test
    fun noAaDocumentsUseTheCircuitWithoutIt() {
        val plain = ToolPassport.noAa()
        val chip = ReplayChipReader(plain).read(plain.key, Protocol.aaChallenge(request.binding)) {}
        val prover = FakeProver()
        flow(prover = prover).run(request, chip, false, noEvents)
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
