package org.smartsocialcontracts.passportproof.core.e2e

import org.junit.AfterClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.FixMethodOrder
import org.junit.Test
import org.junit.runners.MethodSorters
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipChecks
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.FlowException
import org.smartsocialcontracts.passportproof.core.flow.NoirWitnessBuilder
import org.smartsocialcontracts.passportproof.core.flow.ProofFlow
import org.smartsocialcontracts.passportproof.core.ic.CertificateVerifier
import org.smartsocialcontracts.passportproof.core.ic.IcAgent
import org.smartsocialcontracts.passportproof.core.ic.IcHttpTransport
import org.smartsocialcontracts.passportproof.core.ic.toHex
import org.smartsocialcontracts.passportproof.core.mrz.MrzParser
import org.smartsocialcontracts.passportproof.core.protocol.ChipAuth
import org.smartsocialcontracts.passportproof.core.protocol.Consent
import org.smartsocialcontracts.passportproof.core.protocol.ProofData
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RegistryClient
import org.smartsocialcontracts.passportproof.core.protocol.RegistryRefusedException
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.protocol.Verified
import java.io.File

/**
 * The host end-to-end test (e2e/run.sh): the app's core against a local IC with the real canisters (PocketIC through its
 * HTTP gateway, canisters/scripts/deploy-local.sh), with the x86-64 build of the phone's prover library over JNI, on the
 * synthetic passports of tools/synthetic-passport. Requests are made by the requester example (examples/requester)
 * before this runs, and their answers read by it afterwards.
 *
 * What the phone does is done here with the same classes, in the same order as MainActivity: request_info as a certified
 * call (which recomputes scope id, binding and the AA challenge), the consent check, the chip (replayed), the app's
 * checks of the chip data, then ProofFlow: the trust anchors, the witness builder, three registration proofs, the
 * registration, the latest tree, the request proof, its check against the request, and the submission.
 *
 * Synthetic test data only: every result says environment = "test" and verifies nothing about a real document.
 * Not run by `test`: the `e2eTest` task, with -Pipp.e2e=<settings file>.
 */
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class HostEndToEndTest {
    companion object {
        private val settingsPath: String? = System.getProperty("ipp.e2e")?.takeIf { it.isNotEmpty() }
        private val repoRoot = File(requireNotNull(System.getProperty("repo.root")))
        private val timings = Timings()
        private val results = linkedMapOf<String, Any?>()
        private var rsaProof: ProofData? = null

        private val settings by lazy { E2eSettings(File(requireNotNull(settingsPath))) }
        private val agent by lazy { IcAgent(settings.gateway, IcHttpTransport(allowLocal = true), CertificateVerifier(settings.rootKey)) }
        private val client by lazy { RegistryClient(agent, settings.registry) }
        private val registry by lazy { TimedRegistry(client, timings) }
        private val circuits by lazy { AssetCircuits(File(settings["circuits_dir"]), File(repoRoot, "circuits/app-assets.manifest.json")) }
        private val prover by lazy {
            System.setProperty("ipp.prover.library", settings["prover_library"])
            JniProver(settings["srs_dir"], circuits, timings)
        }

        @AfterClass
        @JvmStatic
        fun writeReport() {
            val path = settingsPath?.let { settings["report"] } ?: return
            val steps = timings.steps.map { mapOf("scenario" to it.scenario, "step" to it.name, "seconds" to "%.3f".format(it.seconds).toDouble()) }
            File(path).writeText(Json.of(mapOf("results" to results, "timings" to steps)) + "\n")
        }
    }

    @Before
    fun needsTheLocalIc() = assumeTrue("e2e/run.sh starts the local IC and passes -Pipp.e2e", settingsPath != null)

    private fun flow() = ProofFlow(registry = registry, prover = prover, circuits = circuits, witness = NoirWitnessBuilder())

    /** What the phone does from the deep link to the approval: a certified request_info and the consent screen's checks. */
    private fun open(scenario: String, requestKey: String): RequestInfo {
        timings.scenario = scenario
        val info = registry.requestInfo(settings[requestKey].toLong())
        assertNotNull("the registry has the request", info)
        info!!
        val consent = timings.step("consent check") { Consent.of(info, System.currentTimeMillis()) }
        assertNull(consent.blockedReason, consent.blockedReason)
        assertTrue("a test registry is shown as one", consent.testRegistry)
        assertEquals(settings.registry.toText(), consent.registry.toText())
        println("  consent: requester ${consent.requester.toText()}, scope \"${consent.scope}\", asks ${consent.asks.size}: ${consent.asks}")
        return info
    }

    /** The holder types the zone lines; the chip is read with the request's challenge, and the app checks what it gave. */
    private fun readChip(profile: String, info: RequestInfo): ChipData {
        val passport = MiniJson.parse(File(repoRoot, "tools/synthetic-passport/documents/$profile/passport.json").readText()) as Map<*, *>
        val key = MrzParser.parse((passport["mrz"] as List<*>).map { it as String })
        val chip = timings.step("chip read (synthetic replay)") { SyntheticChip(profile, repoRoot, timings).read(key, info.aaChallenge) {} }
        assertEquals("the app's checks of the chip data", emptyList<String>(), timings.step("chip data checks (hashes, AA signature)") { ChipChecks.problems(chip) })
        return chip
    }

    private fun run(info: RequestInfo, chip: ChipData): Verified = timings.step("whole proof flow") {
        flow().run(info, chip, remember = false) { event -> println("  flow: " + (event.toString().takeUnless { '@' in it } ?: event::class.simpleName)) }
    }

    private fun assertFacts(verified: Verified, chipAuth: ChipAuth) {
        assertEquals("UTO", verified.nationality)
        assertEquals(18, verified.ageOver)
        assertTrue("the expiry was proven", verified.expiryChecked)
        assertEquals(chipAuth, verified.chipAuth)
        assertEquals("test", verified.environment)
        assertTrue(verified.isTestResult)
    }

    private fun facts(verified: Verified) = mapOf(
        "request_id" to verified.requestId.toString(),
        "nationality" to verified.nationality,
        "age_over" to verified.ageOver,
        "expiry_checked" to verified.expiryChecked,
        "chip_auth" to verified.chipAuth.caseName,
        "environment" to verified.environment,
        "nullifier" to verified.nullifier.toHex(),
    )

    @Test
    fun a_rsaAaAnswersWithFreshActiveAuthentication() {
        val info = open("rsa_aa", "request_rsa_aa")
        assertEquals(Query.NATIONALITY or Query.AGE or Query.NOT_EXPIRED or Query.CHIP_AUTH, info.query.mask)
        val chip = readChip("rsa_aa", info)
        assertTrue("the chip answered the challenge", chip.activeAuth is ActiveAuthOutcome.Done)
        val verified = run(info, chip)
        assertEquals(listOf("reg_dsc_rsa4096_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256", "request_aa_rsa"), prover.proved)
        assertFacts(verified, ChipAuth.AA_FRESH)
        rsaProof = registry.submissions.last().second
        results["rsa_aa"] = facts(verified)
    }

    @Test
    fun b_ecdsaNoAaAnswersWithoutChipAuthentication() {
        val info = open("ecdsa_noaa", "request_ecdsa_noaa")
        assertEquals(Query.NATIONALITY or Query.AGE or Query.NOT_EXPIRED, info.query.mask)
        val chip = readChip("ecdsa_noaa", info)
        assertTrue("the document has no Active Authentication", chip.activeAuth is ActiveAuthOutcome.NotSupported)
        val before = prover.proved.size
        val verified = run(info, chip)
        assertEquals(listOf("reg_dsc_p384_sha384", "reg_sod_p256_sha256", "reg_dg_sha256", "request_noaa"), prover.proved.drop(before))
        assertFacts(verified, ChipAuth.NONE_UNSUPPORTED)
        results["ecdsa_noaa"] = facts(verified)
    }

    @Test
    fun c_aRequestThatRequiresActiveAuthenticationIsRefusedBeforeProving() {
        val info = open("ecdsa_noaa, require-aa", "request_ecdsa_require_aa")
        assertTrue(info.query.requiresChipAuth)
        val chip = readChip("ecdsa_noaa", info)
        val proofs = prover.proved.size
        val writes = registry.registrations.size + registry.submissions.size
        val refused = assertThrows(FlowException::class.java) { timings.step("proof flow (refused)") { flow().run(info, chip, remember = false) {} } }
        assertTrue(refused.message!!, refused.message!!.contains("cannot give it"))
        assertEquals("no proof was made", proofs, prover.proved.size)
        assertEquals("nothing was sent", writes, registry.registrations.size + registry.submissions.size)
        assertEquals("the request is still open", "Open", registry.requestInfo(info.requestId)!!.status)
        results["ecdsa_noaa_require_aa"] = mapOf("refused_before_proving" to refused.message, "proofs_made" to prover.proved.size - proofs)
    }

    @Test
    fun d_aProofIsAcceptedOnlyOnce() {
        timings.scenario = "replay"
        val proof = requireNotNull(rsaProof) { "needs the proof of a_rsaAa..." }
        val answered = settings["request_rsa_aa"].toLong()
        val same = assertThrows(RegistryRefusedException::class.java) {
            timings.step("submit_proof: the same proof to its request again") { client.submitProof(answered, proof) }
        }
        val other = settings["request_rebind"].toLong()
        val rebound = assertThrows(RegistryRefusedException::class.java) {
            timings.step("submit_proof: the same proof to another request of the same scope") { client.submitProof(other, proof) }
        }
        assertEquals("the other request is still open", "Open", registry.requestInfo(other)!!.status)
        println("  refused: \"${same.message}\" and \"${rebound.message}\"")
        results["replay"] = mapOf("same_request" to same.message, "other_request" to rebound.message)
    }
}
