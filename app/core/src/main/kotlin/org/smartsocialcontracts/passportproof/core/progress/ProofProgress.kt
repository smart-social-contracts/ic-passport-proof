package org.smartsocialcontracts.passportproof.core.progress

import org.smartsocialcontracts.passportproof.core.flow.FlowEvent

/** The steps the progress screen names, in the order they happen. The three registration proofs and REGISTER only when the document is new to the registry. */
enum class ProofStep { PREPARE, PROVE_CERTIFICATE, PROVE_SIGNATURE, PROVE_DATA, REGISTER, PROVE_REQUEST, SEND }

enum class StepStatus { WAITING, RUNNING, DONE }

/** One line of the progress screen. [estimateMillis] is null for a step whose length the phone cannot guess (the network's). */
data class StepState(val step: ProofStep, val status: StepStatus, val elapsedMillis: Long, val estimateMillis: Long?)

/**
 * Follows a run of the proof flow by its events: which step is running, how long each took, and how long the proofs
 * still to come may take. Every finished proof corrects [speed], so the later estimates of the same run are already
 * better. Not thread safe: feed it and read it on one thread.
 */
class ProofProgress(speed: ProvingSpeed, private val clock: () -> Long = System::currentTimeMillis) {
    /** The phone's proving speed as this run has measured it so far: what to keep for the next run. */
    var speed = speed
        private set

    var current = ProofStep.PREPARE
        private set

    private var steps = listOf(ProofStep.PREPARE, ProofStep.PROVE_REQUEST, ProofStep.SEND)
    private val circuits = mutableMapOf<ProofStep, String>()
    private val took = mutableMapOf<ProofStep, Long>()
    private var currentSince = clock()
    private var finished = false

    fun on(event: FlowEvent) {
        when (event) {
            FlowEvent.CheckingProver, FlowEvent.ReadingTree -> Unit
            is FlowEvent.Plan -> plan(event)
            is FlowEvent.Registering -> enter(REGISTRATION_PROOFS[event.step - 1])
            FlowEvent.SendingRegistration -> enter(ProofStep.REGISTER)
            FlowEvent.Proving -> enter(ProofStep.PROVE_REQUEST)
            FlowEvent.Submitting -> enter(ProofStep.SEND)
        }
    }

    /** The run ended well: the last step is done too. */
    fun finish() {
        close()
        finished = true
    }

    fun steps(): List<StepState> = steps.map { step ->
        val estimate = circuits[step]?.let(speed::estimateMillis)
        when {
            step in took -> StepState(step, StepStatus.DONE, took.getValue(step), estimate)
            step == current && !finished -> StepState(step, StepStatus.RUNNING, clock() - currentSince, estimate)
            else -> StepState(step, StepStatus.WAITING, 0, estimate)
        }
    }

    private fun plan(plan: FlowEvent.Plan) {
        circuits[ProofStep.PROVE_REQUEST] = plan.request
        if (plan.registration.isEmpty()) return
        REGISTRATION_PROOFS.zip(plan.registration).forEach { (step, circuit) -> circuits[step] = circuit }
        steps = ProofStep.entries
    }

    private fun enter(step: ProofStep) {
        close()
        current = step
        currentSince = clock()
    }

    /** Ends the running step. A proof that just ended says how fast this phone is. */
    private fun close() {
        val millis = clock() - currentSince
        took[current] = millis
        circuits[current]?.let { speed = speed.after(it, millis) }
    }

    private companion object {
        val REGISTRATION_PROOFS = listOf(ProofStep.PROVE_CERTIFICATE, ProofStep.PROVE_SIGNATURE, ProofStep.PROVE_DATA)
    }
}
