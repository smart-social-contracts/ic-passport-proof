package org.smartsocialcontracts.passportproof.core.progress

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.CircuitSelection
import org.smartsocialcontracts.passportproof.core.flow.FlowEvent

class ProofProgressTest {
    @Test
    fun fetchingCircuitFilesIsAStepOfItsOwnThatSaysHowFarItIs() {
        val progress = progress()
        progress.on(FlowEvent.Plan(registration, "request_noaa"))
        assertTrue("no step for a download until one starts", progress.steps().none { it.step == ProofStep.DOWNLOAD })

        now = 1_500
        progress.on(FlowEvent.Downloading(1_048_576, 5_000_000))
        assertEquals(ProofStep.entries, progress.steps().map { it.step })
        assertEquals(StepState(ProofStep.PREPARE, StepStatus.DONE, 1_500, null), progress.steps()[0])
        now = 4_000
        progress.on(FlowEvent.Downloading(2_097_152, 5_000_000))
        assertEquals(StepState(ProofStep.DOWNLOAD, StepStatus.RUNNING, 2_500, null, Download(2_097_152, 5_000_000)), progress.steps()[1])

        now = 9_000
        progress.on(FlowEvent.Downloading(5_000_000, 5_000_000))
        progress.on(FlowEvent.Registering(1, 3))
        assertEquals(StepState(ProofStep.DOWNLOAD, StepStatus.DONE, 7_500, null, Download(5_000_000, 5_000_000)), progress.steps()[1])
        assertEquals(ProofStep.PROVE_CERTIFICATE, progress.current)
        assertNull("the other steps carry no download", progress.steps()[2].download)
    }

    private var now = 0L
    private val registration = listOf("reg_dsc_rsa4096_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256")

    private fun progress(speed: ProvingSpeed = ProvingSpeed(100.0)) = ProofProgress(speed) { now }

    @Test
    fun everyCircuitHasASize() {
        assertEquals("a new circuit needs its gate count here", CircuitSelection.ALL, CircuitGates.GATES.keys)
    }

    @Test
    fun theFirstGuessGrowsWithTheCircuitAndAMeasurementMovesItHalfway() {
        val speed = ProvingSpeed(100.0)
        assertEquals(15_523L, speed.estimateMillis("reg_sod_rsa2048_sha256"))
        assertTrue(speed.estimateMillis("reg_dsc_p521_sha512")!! > speed.estimateMillis("reg_dg_sha256")!!)
        assertNull("no guess for a circuit of unknown size", speed.estimateMillis("reg_new"))
        // 155,232 gates in 31.0464 s is 200 ms per thousand gates: halfway from 100 is 150.
        assertEquals(150.0, speed.after("reg_sod_rsa2048_sha256", 31_046).millisPerThousandGates, 0.01)
        assertEquals(100.0, speed.after("reg_new", 5_000).millisPerThousandGates, 0.0)
    }

    @Test
    fun aRegisteredDocumentHasThreeSteps() {
        val progress = progress()
        assertEquals(listOf(ProofStep.PREPARE, ProofStep.PROVE_REQUEST, ProofStep.SEND), progress.steps().map { it.step })
        progress.on(FlowEvent.CheckingProver)
        progress.on(FlowEvent.ReadingTree)
        now = 2_000
        progress.on(FlowEvent.Plan(emptyList(), "request_aa_rsa"))
        assertEquals(3, progress.steps().size)
        assertEquals(StepState(ProofStep.PREPARE, StepStatus.RUNNING, 2_000, null), progress.steps()[0])
        assertEquals("the request proof has an estimate before it starts", StepState(ProofStep.PROVE_REQUEST, StepStatus.WAITING, 0, 11_677), progress.steps()[1])
    }

    @Test
    fun aNewDocumentListsItsRegistrationAndEachProofCorrectsTheNextEstimates() {
        val progress = progress()
        progress.on(FlowEvent.Plan(registration, "request_aa_rsa"))
        assertEquals("nothing is fetched, so there is no step for it", ProofStep.entries - ProofStep.DOWNLOAD, progress.steps().map { it.step })
        assertEquals(13_618L, progress.steps().single { it.step == ProofStep.PROVE_DATA }.estimateMillis)

        now = 1_000
        progress.on(FlowEvent.Registering(1, 3))
        assertEquals(ProofStep.PROVE_CERTIFICATE, progress.current)
        assertEquals(StepState(ProofStep.PREPARE, StepStatus.DONE, 1_000, null), progress.steps()[0])
        // The first proof takes twice its estimate: this phone is slower than was believed.
        now = 1_000 + 2 * 15_524
        progress.on(FlowEvent.Registering(2, 3))
        assertEquals(150.0, progress.speed.millisPerThousandGates, 0.1)
        assertEquals(StepStatus.DONE, progress.steps()[1].status)
        assertEquals(31_048L, progress.steps()[1].elapsedMillis)
        assertEquals("the next estimates use the measured speed", 20_427.0, progress.steps().single { it.step == ProofStep.PROVE_DATA }.estimateMillis!!.toDouble(), 30.0)

        now += 5_000
        assertEquals(StepState(ProofStep.PROVE_SIGNATURE, StepStatus.RUNNING, 5_000, progress.steps()[2].estimateMillis), progress.steps()[2])
        progress.on(FlowEvent.Registering(3, 3))
        progress.on(FlowEvent.SendingRegistration)
        assertEquals(ProofStep.REGISTER, progress.current)
        assertNull("the network's steps have no estimate", progress.steps().single { it.step == ProofStep.REGISTER }.estimateMillis)
        progress.on(FlowEvent.Proving)
        progress.on(FlowEvent.Submitting)
        now += 700
        progress.finish()
        assertTrue(progress.steps().all { it.status == StepStatus.DONE })
        assertEquals(700L, progress.steps().last().elapsedMillis)
    }
}
