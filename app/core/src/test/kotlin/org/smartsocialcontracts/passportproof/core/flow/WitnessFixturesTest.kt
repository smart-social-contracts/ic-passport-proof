package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.crypto.CscaTree
import org.smartsocialcontracts.passportproof.core.crypto.MerkleTree
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.answeredChip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.chip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.expectedJson
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.requestInfo
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.salt
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.File
import java.math.BigInteger

/**
 * The inputs of every circuit, built by the app from the chip files of the synthetic documents, compared with the inputs
 * the Python reference fed the circuits to make circuits/fixtures: the same parameters, in the same order, with the same
 * values, as the same bytes of JSON. The reference's `Prover.toml` files are the expected output; the registry's state
 * (trust anchors, tree, request) is rebuilt from the same documents and the fixtures' manifests.
 */
class WitnessFixturesTest {
    private val root = WitnessTestSupport.root
    private val fixtures = File(root, "circuits/fixtures")

    /** The registry of the scenario: the CSCAs of both profiles, ordered by the hash of their certificates. */
    private val anchors: List<CscaEntry> by lazy { WitnessTestSupport.trustAnchors(listOf("rsa_aa", "ecdsa_noaa")) }

    /** The registry's trust anchors in the fixtures' scenario, for other tests. */
    fun anchorsForTests(): List<CscaEntry> = anchors

    private fun manifest(profile: String) = MiniJson.parse(File(fixtures, "$profile.json").readText()) as Map<*, *>

    private fun registrationFile(profile: String, circuit: String) = File(fixtures, "$profile/$circuit.inputs.toml")

    private fun check(profile: String, registrationIds: List<String>, requestCircuits: List<String>) {
        val manifest = manifest(profile)
        val registrationTomls = registrationIds.map { registrationFile(profile, it) }
        val salt1 = salt(registrationTomls[0], "salt_1")
        val salt2 = salt(registrationTomls[1], "salt_2")
        val leafSalt = salt(registrationTomls[2], "leaf_salt")
        val plain = chip(profile, null)
        val opening = DocumentOpening.from(plain, leafSalt)
        assertEquals(BigInteger(manifest["leaf"] as String, 16), opening.leaf)

        val salts = ArrayDeque(listOf(salt1, salt2))
        val calls = NoirWitnessBuilder { salts.removeFirst() }.registration(plain, opening, anchors)
        assertEquals(registrationIds, calls.map { it.circuitId })
        calls.forEachIndexed { i, call -> assertEquals(registrationIds[i], expectedJson(registrationTomls[i]), call.inputsJson) }

        // The tree of the scenario holds this document alone.
        val requests = manifest["requests"] as List<*>
        requests.forEachIndexed { i, entry ->
            entry as Map<*, *>
            val spec = entry["request"] as Map<*, *>
            val toml = File(fixtures, entry["inputs"] as String)
            val aaAnswer = if (requestCircuits[i] == "request_aa_rsa") {
                val key = SignerKey.fromDg15(plain.dg15!!) as SignerKey.Rsa
                toml.readLines().first { it.startsWith("aa_signature = ") }.substringAfter("= [").substringBefore("]").split(", ")
                    .map { it.toInt().toByte() }.toByteArray().takeLast(key.size).toByteArray()
            } else null
            val info = requestInfo(spec)
            val leaves = listOf(opening.leaf)
            val path = MerkleTree.path(leaves, 0)
            val material = RequestMaterial(info, MerkleTree.root(leaves, MerkleTree.DOCUMENT_TREE_DEPTH), 0, path, (spec["current_date"] as String).toInt())
            val call = NoirWitnessBuilder().request(chip(profile, aaAnswer), opening, material)
            assertEquals(requestCircuits[i], call.circuitId)
            assertEquals("${entry["name"]} of $profile", expectedJson(toml), call.inputsJson)
        }
    }

    @Test
    fun rsaDocumentWithActiveAuthentication() {
        check(
            "rsa_aa",
            registrationIds = listOf("reg_dsc_rsa4096_sha256", "reg_sod_rsa2048_sha256", "reg_dg_sha256"),
            requestCircuits = listOf("request_aa_rsa", "request_noaa"),
        )
    }

    @Test
    fun ecdsaDocumentWithoutActiveAuthentication() {
        check(
            "ecdsa_noaa",
            registrationIds = listOf("reg_dsc_p384_sha384", "reg_sod_p256_sha256", "reg_dg_sha256"),
            requestCircuits = listOf("request_noaa", "request_noaa"),
        )
    }

    @Test
    fun aDocumentWhoseAuthorityTheRegistryDoesNotListIsRefusedWithAReason() {
        val plain = chip("rsa_aa", null)
        val opening = DocumentOpening.from(plain, BigInteger.ONE)
        val e = assertThrows(ProverException::class.java) { NoirWitnessBuilder().registration(plain, opening, emptyList()) }
        assertTrue(e.message!!.contains("certificate authority"))
        val onlyOther = anchors.filter { CscaTree.leaf("UTO", it.publicKey, it.notAfter, BigInteger(1, it.fingerprint)).let { l -> BigInteger(1, it.leaf) == l } }
        assertEquals(2, onlyOther.size)
    }

    private fun material(mask: Int) = RequestMaterial(TestRequests.build(mask = mask), BigInteger.ONE, 0, List(24) { BigInteger.ZERO }, 20261129)

    @Test
    fun theCircuitOfARequestFollowsTheKeyOfTheChip() {
        // The three kinds of chip key the request circuits take; the second and third answer with an ECDSA signature and name the hash it used
        for ((profile, circuit) in listOf("rsa_aa" to "request_aa_rsa", "ecdsa_aa" to "request_aa_ecdsa_p256", "brainpool_aa" to "request_aa_ecdsa_brainpoolp256r1")) {
            val answered = answeredChip(profile)
            val opening = DocumentOpening(BigInteger.ONE, answered.dg1, BigInteger.TWO, answered.dg15)
            val call = NoirWitnessBuilder().request(answered, opening, material(Query.CHIP_AUTH))
            assertEquals(profile, circuit, call.circuitId)
            assertEquals(profile, circuit.contains("ecdsa"), call.inputsJson.contains("\"aa_hash_size\":\"32\""))
        }
    }

    @Test
    fun aChipKeyThatNoCircuitCoversIsNamedWhenTheRequestNeedsItsSignature() {
        // A P-384 Active Authentication key: the circuits take P-256 and brainpoolP256r1 only
        val pair = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp384r1")) }.generateKeyPair()
        val spki = pair.public.encoded
        val dg15 = byteArrayOf(0x6F, spki.size.toByte()) + spki
        val plain = chip("rsa_aa")
        val chipWithEcKey = ChipData(plain.com, plain.sod, plain.dg1, dg15, AccessMethod.PACE, ActiveAuthOutcome.Done(ByteArray(8), ByteArray(96)))
        val opening = DocumentOpening(BigInteger.ONE, plain.dg1, BigInteger.TWO, dg15)
        val e = assertThrows(ProverException::class.java) { NoirWitnessBuilder().request(chipWithEcKey, opening, material(Query.CHIP_AUTH)) }
        assertTrue(e.message!!, e.message!!.contains("P-384"))
        // A request that does not ask for the chip's signature is answered without it: aa_skipped
        assertEquals("request_noaa", NoirWitnessBuilder().request(chipWithEcKey, opening, material(3)).circuitId)
    }

    @Test
    fun theJsonIsCompactAndOrderedAndEscaped() {
        val json = NoirInputs().number("a", 5).text("b", "UT\"O").bytes("c", byteArrayOf(1, -1)).numbers("d", listOf(BigInteger.ZERO, BigInteger.TEN)).toJson()
        assertEquals("{\"a\":\"5\",\"b\":\"UT\\\"O\",\"c\":[1,255],\"d\":[\"0\",\"10\"]}", json)
        assertThrows(IllegalArgumentException::class.java) { NoirInputs().number("a", 1).number("a", 2) }
        assertThrows(IllegalArgumentException::class.java) { NoirInputs().number("a", -1) }
    }
}
