package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.teletrust.TeleTrusTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.chip.AccessMethod
import org.smartsocialcontracts.passportproof.core.chip.ActiveAuthOutcome
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.flow.SignatureAlgorithm.Kind
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.answeredChip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.chip
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.dg14
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.ecKey
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.tlv
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.protocol.CscaEntry
import java.io.File
import java.math.BigInteger

/**
 * Which circuit each document gets: the one the reference registers it with, for every synthetic profile; and, for what no
 * circuit covers, a refusal that names it and no other circuit in its place.
 */
class CircuitSelectionTest {
    private val profiles = WitnessTestSupport.vectors.listFiles { file -> file.name.endsWith(".json") }!!.map { it.name.removeSuffix(".json") }.sorted()

    @Test
    fun theAppKnowsExactlyTheCircuitsOfTheRepository() {
        val circuits = File(WitnessTestSupport.root, "circuits/bin").listFiles { file -> file.isDirectory }!!.map { it.name }.toSet()
        assertEquals(circuits, CircuitSelection.ALL)
        assertEquals(48, CircuitSelection.ALL.size)
    }

    @Test
    fun everySyntheticDocumentGetsTheCircuitsOfTheReference() {
        assertEquals(30, profiles.size)
        val used = mutableSetOf<String>()
        for (profile in profiles) {
            val manifest = WitnessTestSupport.manifest(profile)
            val data = chip(profile)
            val sod = SodParts.parse(data.sod)
            val csca = SignatureCheck.findCsca(WitnessTestSupport.trustAnchors(listOf(profile)), sod.signer)
            val expected = (manifest["registration"] as List<*>).map { (it as Map<*, *>)["circuit_id"] as String }
            val registration = CircuitSelection.registration(sod, csca, data.dg15).all
            assertEquals(profile, expected, registration)
            used += registration

            for (entry in (manifest["requests"] as List<*>).map { it as Map<*, *> }) {
                val spec = entry["request"] as Map<*, *>
                val answered = chip(profile, (entry["aa_response"] as String?)?.hexToBytes(), (spec["aa_challenge"] as String).hexToBytes())
                val requiresChipAuth = (spec["mask"] as String).toInt() and 8 != 0
                assertEquals("${entry["name"]} of $profile", entry["circuit_id"], CircuitSelection.request(answered, requiresChipAuth))
                used += entry["circuit_id"] as String
            }
        }
        assertEquals("a circuit without a synthetic document is one the tests never run", CircuitSelection.ALL, used)
    }

    // What no circuit covers: the refusal names it.

    private val document = "rsa_aa"
    private val sod = SodParts.parse(chip(document).sod)
    private val csca = SignatureCheck.findCsca(WitnessTestSupport.trustAnchors(listOf(document)), sod.signer)

    private fun SodParts.copy(
        digestAlgorithm: String = this.digestAlgorithm,
        dataGroupHash: String = this.dataGroupHash,
        signatureAlgorithm: SignatureAlgorithm = this.signatureAlgorithm,
        signer: DocumentSigner = this.signer,
    ) = SodParts(eContent, signedAttributes, rawSignature, digestAlgorithm, dataGroupHash, signatureAlgorithm, signer)

    private fun DocumentSigner.copy(tbs: ByteArray = this.tbs, signatureAlgorithm: SignatureAlgorithm = this.signatureAlgorithm, key: SignerKey = this.key) =
        DocumentSigner(der, tbs, signature, signatureAlgorithm, key)

    private fun refusal(block: () -> Unit): String = assertThrows(UnsupportedDocumentException::class.java, block).message!!

    private fun rsaKey(bits: Int) = SignerKey.Rsa(BigInteger.ONE.shiftLeft(bits - 1).add(BigInteger.ONE), BigInteger.valueOf(65537))

    private fun cscaOf(key: CscaKey, exponent: BigInteger?) = CscaMatch(CscaEntry(0, ByteArray(32), "UTO", 0, ByteArray(32), ByteArray(0)), key, exponent)

    @Test
    fun aDocumentSignerCertificateOver1200BytesIsRefused() {
        val message = refusal { CircuitSelection.registration(sod.copy(signer = sod.signer.copy(tbs = ByteArray(1201))), csca, null) }
        assertTrue(message, message.contains("1201 bytes") && message.contains("1200"))
        CircuitSelection.registration(sod.copy(signer = sod.signer.copy(tbs = ByteArray(1200))), csca, null)
    }

    @Test
    fun sha224IsNamedWhereverItAppears() {
        val sha224 = SignatureAlgorithm(Kind.RSA, "sha224")
        assertTrue(refusal { CircuitSelection.registration(sod.copy(signer = sod.signer.copy(signatureAlgorithm = sha224)), csca, null) }.contains("SHA-224"))
        assertTrue(refusal { CircuitSelection.registration(sod.copy(signatureAlgorithm = sha224), csca, null) }.contains("SHA-224"))
        val allSha224 = sod.copy(digestAlgorithm = "sha224", dataGroupHash = "sha224")
        assertTrue(refusal { CircuitSelection.registration(allSha224, csca, null) }.contains("SHA-224"))
    }

    @Test
    fun anRsa1024KeyIsNamed() {
        val signedByRsa1024 = sod.copy(signer = sod.signer.copy(key = rsaKey(1024)))
        assertTrue(refusal { CircuitSelection.registration(signedByRsa1024, csca, null) }.contains("RSA-1024"))
        val csca1024 = cscaOf(CscaKey.Rsa(BigInteger.ONE.shiftLeft(1023), 128), BigInteger.valueOf(65537))
        assertTrue(refusal { CircuitSelection.registration(sod, csca1024, null) }.contains("RSA-1024"))
    }

    @Test
    fun anEllipticCurveWithoutACircuitIsNamedWhereTheKeyIsRead() {
        val point = ECNamedCurveTable.getByName("brainpoolP224r1").g.getEncoded(false)
        val message = assertThrows(UnsupportedDocumentException::class.java) { SignerKey.parse(ecKey(TeleTrusTObjectIdentifiers.brainpoolP224r1, point)) }.message!!
        assertTrue(message, message.contains("brainpoolP224r1"))
    }

    @Test
    fun aCombinationOfAlgorithmsNoCircuitCoversIsNamedAsItIs() {
        val p384 = Curves.byOid("1.3.132.0.34")!!
        val x = ByteArray(p384.size)
        val withSha1 = sod.copy(signer = sod.signer.copy(signatureAlgorithm = SignatureAlgorithm(Kind.ECDSA, "sha1")))
        val message = refusal { CircuitSelection.registration(withSha1, cscaOf(CscaKey.Ec(p384, x, x), null), null) }
        assertTrue(message, message.contains("ECDSA on P-384 with SHA-1 to sign its document signer certificate"))

        val rsa2048 = cscaOf(CscaKey.Rsa(BigInteger.ONE.shiftLeft(2047), 256), BigInteger.valueOf(65537))
        assertTrue(refusal { CircuitSelection.registration(sod, rsa2048, null) }.contains("RSA-2048 (PKCS#1 v1.5) with SHA-256 to sign its document signer certificate"))

        // Exponent 3 has circuits for SHA-1 and for PSS only
        val e3 = cscaOf(CscaKey.Rsa(BigInteger.ONE.shiftLeft(4095), 512), BigInteger.valueOf(3))
        assertTrue(refusal { CircuitSelection.registration(sod, e3, null) }.contains("RSA-4096 with exponent 3 (PKCS#1 v1.5) with SHA-256"))
    }

    @Test
    fun aDocumentSignerWhoseKeyAndSignatureDisagreeIsRefused() {
        val ecdsaOverRsa = sod.copy(signatureAlgorithm = SignatureAlgorithm(Kind.ECDSA, "sha256"))
        assertTrue(refusal { CircuitSelection.registration(ecdsaOverRsa, csca, null) }.contains("RSA-2048"))
    }

    @Test
    fun dataGroupsAndSignedAttributesMayUseTwoHashes() {
        // The document is SHA-256 throughout; the circuit follows the hash of the LDS Security Object, then the SignerInfo's
        assertEquals("reg_dg_sha256", CircuitSelection.registration(sod, csca, null).dg)
        assertEquals("reg_dg_sha1_sa_sha256", CircuitSelection.registration(sod.copy(dataGroupHash = "sha1"), csca, null).dg)
        assertEquals("reg_dg_sha256_sa_sha384", CircuitSelection.registration(sod.copy(digestAlgorithm = "sha384"), csca, null).dg)
    }

    @Test
    fun everyPairOfTheFourHashesHasACircuit() {
        val hashes = listOf("sha1", "sha256", "sha384", "sha512")
        val chosen = hashes.flatMap { dataGroups ->
            hashes.map { eContent -> CircuitSelection.registration(sod.copy(digestAlgorithm = eContent, dataGroupHash = dataGroups), csca, null).dg }
        }
        assertEquals(16, chosen.size)
        assertEquals(CircuitSelection.REG_DG, chosen.toSet())
    }

    @Test
    fun aHashOutsideTheFourIsNamedOnWhicheverSideItIs() {
        for (altered in listOf(sod.copy(dataGroupHash = "sha224"), sod.copy(digestAlgorithm = "sha224"))) {
            val message = refusal { CircuitSelection.registration(altered, csca, null) }
            assertTrue(message, message.contains("the hash SHA-224"))
        }
    }

    // The request circuit follows the chip's key.

    private fun spki(key: SignerKey.Rsa) = SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE), RSAPublicKey(key.modulus, key.exponent)).encoded

    private fun answered(dg15: ByteArray, dg14: ByteArray? = null): ChipData {
        val plain = chip(document)
        return ChipData(plain.com, plain.sod, plain.dg1, dg15, AccessMethod.PACE, ActiveAuthOutcome.Done(ByteArray(8), ByteArray(256)), dg14)
    }

    @Test
    fun aChipKeyThatNoRequestCircuitCoversIsRefusedOnlyWhenItsSignatureIsAsked() {
        val rsa3072 = answered(tlv(0x6F, spki(rsaKey(3072))))
        assertTrue(refusal { CircuitSelection.request(rsa3072, true) }.contains("RSA-3072"))
        assertEquals("request_noaa", CircuitSelection.request(rsa3072, false))

        val exponent17 = answered(tlv(0x6F, spki(SignerKey.Rsa(BigInteger.ONE.shiftLeft(2047).add(BigInteger.ONE), BigInteger.valueOf(17)))))
        assertTrue(refusal { CircuitSelection.request(exponent17, true) }.contains("exponent 17"))

        for (bits in listOf(1024, 1536, 2048)) assertEquals("request_aa_rsa", CircuitSelection.request(answered(tlv(0x6F, spki(rsaKey(bits)))), true))
    }

    @Test
    fun theHashOfAnEcdsaChipIsFoundByVerifyingItsAnswerNotByReadingDg14() {
        val real = answeredChip("ecdsa_aa")
        fun chipWith(dg14: ByteArray?, response: ByteArray = (real.activeAuth as ActiveAuthOutcome.Done).response) =
            ChipData(real.com, real.sod, real.dg1, real.dg15, AccessMethod.PACE, ActiveAuthOutcome.Done((real.activeAuth as ActiveAuthOutcome.Done).challenge, response), dg14)

        // The answer verifies, whatever DG14 says or leaves out
        for (dg14 in listOf(real.dg14, null, dg14("0.4.0.127.0.7.1.1.4.1.4"))) assertEquals("request_aa_ecdsa_p256", CircuitSelection.request(chipWith(dg14), true))

        // An answer that does not verify cannot be proven: refused when asked for, skipped otherwise, and DG14 may say why
        val damaged = (real.activeAuth as ActiveAuthOutcome.Done).response.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }
        assertTrue(refusal { CircuitSelection.request(chipWith(real.dg14, damaged), true) }.contains("neither SHA-1 nor SHA-256"))
        assertTrue(refusal { CircuitSelection.request(chipWith(dg14("0.4.0.127.0.7.1.1.4.1.4"), damaged), true) }.contains("SHA-384"))
        assertEquals("request_noaa", CircuitSelection.request(chipWith(real.dg14, damaged), false))
    }
}
