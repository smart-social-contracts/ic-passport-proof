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
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import org.smartsocialcontracts.passportproof.core.protocol.Protocol
import org.smartsocialcontracts.passportproof.core.protocol.Query
import org.smartsocialcontracts.passportproof.core.protocol.RequestInfo
import org.smartsocialcontracts.passportproof.core.prover.ProverException
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * The inputs of every circuit, built by the app from the chip files of the synthetic documents, compared with the inputs
 * the Python reference fed the circuits to make circuits/fixtures: the same parameters, in the same order, with the same
 * values, as the same bytes of JSON. The reference's `Prover.toml` files are the expected output; the registry's state
 * (trust anchors, tree, request) is rebuilt from the same documents and the fixtures' manifests.
 */
class WitnessFixturesTest {
    private val root = File(requireNotNull(System.getProperty("repo.root")))
    private val fixtures = File(root, "circuits/fixtures")

    /** The registry of the scenario: the CSCAs of both profiles, ordered by the hash of their certificates. */
    private val anchors: List<CscaEntry> by lazy {
        val certificates = listOf("rsa_aa", "ecdsa_noaa").map { File(root, "tools/synthetic-passport/documents/$it/csca.der").readBytes() }
        certificates.sortedBy { MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { b -> "%02x".format(b) } }.mapIndexed { index, der ->
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            val keyBytes = when (val key = certificate.publicKey) {
                is RSAPublicKey -> SignerKey.fixed(key.modulus, (key.modulus.bitLength() + 7) / 8)
                is ECPublicKey -> SignerKey.fixed(key.w.affineX, 48) + SignerKey.fixed(key.w.affineY, 48)
                else -> error("unexpected key")
            }
            val fingerprint = CscaTree.fingerprint(der)
            val notAfter = certificate.notAfter.time / 1000
            val leaf = CscaTree.leaf("UTO", keyBytes, notAfter, fingerprint)
            CscaEntry(index.toLong(), SignerKey.fixed(leaf, 32), "UTO", notAfter, SignerKey.fixed(fingerprint, 32), keyBytes)
        }
    }

    private class Profile(val name: String, val dir: File, val manifest: Map<*, *>) {
        fun file(name: String) = File(dir, "documents/$name".let { "../../../tools/synthetic-passport/$it" }).takeIf { it.isFile }
    }

    private fun manifest(profile: String) = MiniJson.parse(File(fixtures, "$profile.json").readText()) as Map<*, *>

    /** A `Prover.toml` of the reference as the JSON the app writes: parameters in file order, values as the app formats them. */
    private fun expectedJson(toml: File): String {
        val out = StringBuilder("{")
        for (line in toml.readLines().filter { it.isNotBlank() }) {
            val (name, value) = line.split(" = ", limit = 2)
            if (out.length > 1) out.append(',')
            out.append('"').append(name).append("\":").append(value.replace(", ", ","))
        }
        return out.append('}').toString()
    }

    private fun chip(profile: String, aaAnswer: ByteArray?): ChipData {
        fun read(name: String) = File(root, "tools/synthetic-passport/documents/$profile/$name").takeIf { it.isFile }?.readBytes()
        val dg15 = read("EF.DG15.bin")
        val outcome = when {
            dg15 == null -> ActiveAuthOutcome.NotSupported
            aaAnswer == null -> ActiveAuthOutcome.Skipped
            else -> ActiveAuthOutcome.Done(ByteArray(8), aaAnswer)
        }
        return ChipData(read("EF.COM.bin")!!, read("EF.SOD.bin")!!, read("EF.DG1.bin")!!, dg15, AccessMethod.PACE, outcome)
    }

    private fun salt(toml: File, name: String): BigInteger =
        BigInteger(toml.readLines().first { it.startsWith("$name = ") }.substringAfter(" = ").trim('"'))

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

    private fun requestInfo(spec: Map<*, *>): RequestInfo {
        val registry = Principal((spec["registry"] as String).hexToBytes())
        val requester = Principal((spec["requester"] as String).hexToBytes())
        val query = Query((spec["mask"] as String).toInt(), (spec["min_age"] as String).toInt())
        val scopeId = Protocol.scopeId(registry, requester, spec["scope"] as String)
        val nonce = (spec["nonce"] as String).hexToBytes()
        val expires = (spec["expires_at_ns"] as String).toLong()
        val requestId = (spec["request_id"] as String).toLong()
        val binding = Protocol.binding(registry, requestId, nonce, scopeId, requester, expires, Protocol.queryHash(query.mask, query.minAge))
        assertEquals(spec["binding"], binding.joinToString("") { "%02x".format(it) })
        return RequestInfo(registry, requestId, requester, spec["scope"] as String, query, expires, nonce, scopeId, binding, Protocol.aaChallenge(binding), "Open", "test")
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

    @Test
    fun aDocumentThatNeedsACircuitThatDoesNotExistIsRefusedByName() {
        // A chip with an ECDSA Active Authentication key needs request_aa_ecdsa_p256, which does not exist yet.
        val pair = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val spki = pair.public.encoded
        val dg15 = byteArrayOf(0x6F, 0x82.toByte(), (spki.size shr 8).toByte(), spki.size.toByte()) + spki
        val plain = chip("rsa_aa", null)
        val chipWithEcKey = ChipData(plain.com, plain.sod, plain.dg1, dg15, AccessMethod.PACE, ActiveAuthOutcome.Done(ByteArray(8), ByteArray(64)))
        val opening = DocumentOpening(BigInteger.ONE, plain.dg1, BigInteger.TWO, dg15)
        val material = RequestMaterial(requestInfoForTests(), BigInteger.ONE, 0, List(24) { BigInteger.ZERO }, 20261129)
        val e = assertThrows(ProverException::class.java) { NoirWitnessBuilder().request(chipWithEcKey, opening, material) }
        assertTrue(e.message!!, e.message!!.contains("request_aa_ecdsa_p256"))
    }

    private fun requestInfoForTests() = TestRequests.build()

    @Test
    fun theJsonIsCompactAndOrderedAndEscaped() {
        val json = NoirInputs().number("a", 5).text("b", "UT\"O").bytes("c", byteArrayOf(1, -1)).numbers("d", listOf(BigInteger.ZERO, BigInteger.TEN)).toJson()
        assertEquals("{\"a\":\"5\",\"b\":\"UT\\\"O\",\"c\":[1,255],\"d\":[\"0\",\"10\"]}", json)
        assertThrows(IllegalArgumentException::class.java) { NoirInputs().number("a", 1).number("a", 2) }
        assertThrows(IllegalArgumentException::class.java) { NoirInputs().number("a", -1) }
    }
}
