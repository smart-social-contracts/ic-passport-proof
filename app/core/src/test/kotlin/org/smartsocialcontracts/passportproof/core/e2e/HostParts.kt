package org.smartsocialcontracts.passportproof.core.e2e

import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ChipEvent
import org.smartsocialcontracts.passportproof.core.chip.ChipException
import org.smartsocialcontracts.passportproof.core.chip.ChipFailure
import org.smartsocialcontracts.passportproof.core.chip.ChipReader
import org.smartsocialcontracts.passportproof.core.chip.ReadStep
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.LeafInfo
import org.smartsocialcontracts.passportproof.core.protocol.ProofData
import org.smartsocialcontracts.passportproof.core.protocol.RegistryApi
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.TreeInfo
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import org.smartsocialcontracts.passportproof.core.prover.CircuitSource
import org.smartsocialcontracts.passportproof.core.prover.ProofBytes
import org.smartsocialcontracts.passportproof.core.prover.Prover
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import org.smartsocialcontracts.passportproof.prover.NativeProver
import java.io.File
import java.security.MessageDigest
import java.util.IdentityHashMap
import java.util.concurrent.TimeUnit

/** What e2e/run.sh hands the test: one JSON object of strings (see run.sh, `e2e.json`). */
class E2eSettings(file: File) {
    private val map = MiniJson.parse(file.readText()) as Map<*, *>
    operator fun get(name: String): String = requireNotNull(map[name] as? String) { "e2e settings: '$name' is missing" }

    val local = MiniJson.parse(File(this["canisters_json"]).readText()) as Map<*, *>
    val gateway get() = (local["gateway"] as String).trimEnd('/')
    val registry get() = Principal.fromText(local["registry"] as String)
    val rootKey get() = (local["root_key"] as String).hexToBytes()
}

/** Wall times of the steps, in the order they ran, for the report. */
class Timings {
    class Step(val scenario: String, val name: String, val seconds: Double)

    val steps = mutableListOf<Step>()
    var scenario = ""

    fun <T> step(name: String, block: () -> T): T {
        val start = System.nanoTime()
        try {
            return block()
        } finally {
            val seconds = (System.nanoTime() - start) / 1e9
            steps.add(Step(scenario, name, seconds))
            println("  [%7.2f s] %s: %s".format(seconds, scenario, name))
        }
    }
}

/**
 * [Prover] over the JNI library, as the app's adapter does on the phone: the native answer is
 * `u32be(proof length) || proof || public inputs`. Each proof is timed under the circuit's id.
 */
class JniProver(private val srsDir: String, private val circuits: AssetCircuits, private val timings: Timings, private val threads: Int = 4) : Prover {
    val proved = mutableListOf<String>()

    override fun version(): String = NativeProver.version()

    override fun prove(circuitJson: ByteArray, inputsJson: String): ProofBytes {
        val id = circuits.idOf(circuitJson)
        proved.add(id)
        val raw = try {
            timings.step("prove $id (libippprover.so over JNI)") { NativeProver.prove(circuitJson, inputsJson, srsDir, threads) }
        } catch (e: RuntimeException) {
            throw ProverException("The prover refused $id: ${e.message}", e)
        }
        return Prover.decode(raw)
    }

    override fun verificationKey(circuitJson: ByteArray): ByteArray = NativeProver.verificationKey(circuitJson, srsDir)
}

/**
 * The compiled circuits from circuits/scripts/build-app-assets, checked against the committed manifest
 * (circuits/app-assets.manifest.json) as the app's Gradle build checks the files it puts into the APK.
 */
class AssetCircuits(private val dir: File, manifest: File) : CircuitSource {
    private val sha256 = (MiniJson.parse(manifest.readText()) as Map<*, *>)["sha256"] as Map<*, *>
    private val ids = IdentityHashMap<ByteArray, String>()

    override fun circuit(circuitId: String): ByteArray {
        val name = "$circuitId.json"
        val expected = sha256[name] as? String ?: throw ProverException("The circuit '$circuitId' is not in the manifest")
        val bytes = File(dir, name).readBytes()
        val got = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
        if (got != expected) throw ProverException("$name has sha256 $got, the manifest says $expected")
        ids[bytes] = circuitId
        return bytes
    }

    fun idOf(circuit: ByteArray): String = ids[circuit] ?: "unknown circuit"
}

/**
 * A synthetic chip: the files of a tools/synthetic-passport document, read as a [ChipReader] would return them, and the
 * Active Authentication answer to the request's challenge computed by that tool itself (`python -m synthetic_passport
 * aa`), not by the app. A wrong access key is refused, as a chip refuses BAC or PACE.
 *
 * What it does not do: BAC, PACE, secure messaging and the APDUs of a real chip; those need a phone.
 */
class SyntheticChip(private val profile: String, private val repoRoot: File, private val timings: Timings) : ChipReader {
    private val passport = if (profile == "rsa_aa") ToolPassport.rsaAa() else ToolPassport.noAa()

    override fun read(key: MrzKey, aaChallenge: ByteArray?, onEvent: (ChipEvent) -> Unit): ChipData {
        onEvent(ChipEvent.Step(ReadStep.UNLOCKING))
        if (key.documentNumber != passport.documentNumber || key.birthDate != passport.birthDate || key.expiryDate != passport.expiryDate) {
            throw ChipException(ChipFailure.ACCESS_DENIED, "The chip refused the access key")
        }
        val outcome = when {
            passport.dg15 == null -> ActiveAuthOutcome.NotSupported
            aaChallenge == null -> ActiveAuthOutcome.Skipped
            else -> {
                onEvent(ChipEvent.Step(ReadStep.ACTIVE_AUTHENTICATION))
                ActiveAuthOutcome.Done(aaChallenge, timings.step("Active Authentication (synthetic responder)") { respond(aaChallenge) })
            }
        }
        onEvent(ChipEvent.Step(ReadStep.DONE))
        return ChipData(passport.com, passport.sod, passport.dg1, passport.dg15, AccessMethod.PACE, outcome)
    }

    private fun respond(challenge: ByteArray): ByteArray {
        val process = ProcessBuilder("python3", "-m", "synthetic_passport", "aa", profile, challenge.toHex())
            .directory(File(repoRoot, "tools/synthetic-passport"))
            .redirectErrorStream(true)
            .start()
        val out = process.inputStream.bufferedReader().readText().trim()
        check(process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0) { "synthetic_passport aa failed: $out" }
        return out.hexToBytes()
    }
}

/** The registry client, with every call timed and the writes recorded (for the replay checks and the refusal check). */
class TimedRegistry(private val inner: RegistryApi, private val timings: Timings) : RegistryApi {
    val registrations = mutableListOf<List<ProofData>>()
    val submissions = mutableListOf<Pair<Long, ProofData>>()

    override val canister: Principal get() = inner.canister
    override fun requestInfo(requestId: Long): RequestInfo? = timings.step("request_info (certified call)") { inner.requestInfo(requestId) }
    override fun documentTree(): TreeInfo = timings.step("document_tree (query)") { inner.documentTree() }
    override fun leaves(from: Long, limit: Int): List<ByteArray> = timings.step("leaves (query)") { inner.leaves(from, limit) }
    override fun cscaEntries(from: Long, limit: Int): List<CscaEntry> = timings.step("csca_entries (query)") { inner.cscaEntries(from, limit) }

    override fun registerDocument(proofs: List<ProofData>): LeafInfo {
        registrations.add(proofs)
        return timings.step("register_document (certified call, 3 proofs verified on chain)") { inner.registerDocument(proofs) }
    }

    override fun submitProof(requestId: Long, proof: ProofData): Verified {
        submissions.add(requestId to proof)
        return timings.step("submit_proof (certified call, verified on chain)") { inner.submitProof(requestId, proof) }
    }
}

/** A small JSON writer for the report that run.sh reads. */
object Json {
    fun quote(s: String) = buildString {
        append('"')
        s.forEach { c ->
            when {
                c == '"' || c == '\\' -> append('\\').append(c)
                c < ' ' -> append("\\u%04x".format(c.code))
                else -> append(c)
            }
        }
        append('"')
    }

    fun of(value: Any?): String = when (value) {
        null -> "null"
        is String -> quote(value)
        is Number, is Boolean -> value.toString()
        is Map<*, *> -> value.entries.joinToString(",", "{", "}") { quote(it.key.toString()) + ":" + of(it.value) }
        is List<*> -> value.joinToString(",", "[", "]") { of(it) }
        else -> quote(value.toString())
    }
}
