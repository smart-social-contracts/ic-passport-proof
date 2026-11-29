package org.smartsocialcontracts.passportproof.core.chip

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.jmrtd.lds.icao.DG15File
import org.smartsocialcontracts.passportproof.core.crypto.MiniJson
import org.smartsocialcontracts.passportproof.core.flow.DocumentOpening
import org.smartsocialcontracts.passportproof.core.flow.SodParts
import org.smartsocialcontracts.passportproof.core.mrz.MrzKey
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.security.MessageDigest

/**
 * The documents of tools/synthetic-passport, made by an independent implementation (Python, hand-written DER). The
 * app's parsers, the SOD hash checks and the AA verifier must accept what it produced. These are in addition to the
 * documents made in the tests: the tool's Active Authentication answer is built from ICAO's formula with header 0x6A,
 * where BouncyCastle's signer writes 0x4A.
 */
class SyntheticToolDocumentsTest {
    private val root = File(requireNotNull(System.getProperty("repo.root")), "tools/synthetic-passport/documents")

    private class Document(val dir: File) {
        val json = MiniJson.parse(File(dir, "passport.json").readText()) as Map<*, *>
        fun file(name: String) = File(dir, name).takeIf { it.isFile }?.readBytes()
        val key: MrzKey get() = (json["access_key"] as Map<*, *>).let {
            MrzKey.fromFields(it["document_number"] as String, it["date_of_birth"] as String, it["date_of_expiry"] as String)
        }
    }

    private fun chip(document: Document, aa: ActiveAuthOutcome): ChipData = ChipData(
        document.file("EF.COM.bin")!!, document.file("EF.SOD.bin")!!, document.file("EF.DG1.bin")!!, document.file("EF.DG15.bin"),
        AccessMethod.PACE, aa,
    )

    @Test
    fun theRsaDocumentPassesTheChecksAndAnswersAa() {
        val document = Document(File(root, "rsa_aa"))
        val privateKey = (document.json["active_authentication"] as Map<*, *>)["private_key"] as Map<*, *>
        val n = BigInteger((privateKey["n"] as String).removePrefix("0x"), 16)
        val d = BigInteger((privateKey["d"] as String).removePrefix("0x"), 16)
        val challenge = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)

        // The chip's answer by ICAO's formula: F = 6A || M1 || SHA-1(M1 || challenge) || BC, signed with the private key.
        val length = n.bitLength() / 8
        val m1 = ByteArray(length - 22) { (it * 7).toByte() }
        val f = byteArrayOf(0x6A) + m1 + MessageDigest.getInstance("SHA-1").digest(m1 + challenge) + byteArrayOf(0xBC.toByte())
        val signature = BigInteger(1, f).modPow(d, n).let { s -> if (s > n.subtract(s)) n.subtract(s) else s }
        val answer = signature.toByteArray().dropWhile { it.toInt() == 0 }.toByteArray().let { ByteArray(length - it.size) + it }

        val data = chip(document, ActiveAuthOutcome.Done(challenge, answer))
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
        assertTrue(ActiveAuthVerifier.verify(DG15File(ByteArrayInputStream(data.dg15)).publicKey, challenge, answer))
        // Another challenge, or a flipped bit, must not verify.
        assertTrue(!ActiveAuthVerifier.verify(DG15File(ByteArrayInputStream(data.dg15)).publicKey, byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1), answer))
        assertTrue(ChipChecks.problems(chip(document, ActiveAuthOutcome.Done(challenge, answer.copyOf().also { it[10] = (it[10].toInt() xor 4).toByte() }))).isNotEmpty())
    }

    @Test
    fun theRsaDocumentOpensALeaf() {
        val document = Document(File(root, "rsa_aa"))
        val data = chip(document, ActiveAuthOutcome.Skipped)
        val parts = SodParts.parse(data.sod)
        assertEquals("RSA-2048 signature of the document signer", 256, parts.signature.size)
        val opening = DocumentOpening.from(data)
        assertTrue(opening.leaf.signum() > 0)
        assertEquals(opening.leaf, DocumentOpening.decode(opening.encode()).leaf)
    }

    @Test
    fun theEcdsaDocumentHasNoAaAndAnEcdsaSodSignature() {
        val document = Document(File(root, "ecdsa_noaa"))
        assertNull(document.file("EF.DG15.bin"))
        val data = chip(document, ActiveAuthOutcome.NotSupported)
        assertEquals(emptyList<String>(), ChipChecks.problems(data))
        // ECDSA P-256: r || s, 32 bytes each, s in the lower half of the group order.
        val parts = SodParts.parse(data.sod)
        assertEquals(64, parts.signature.size)
        val s = BigInteger(1, parts.signature.copyOfRange(32, 64))
        val order = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
        assertTrue(s <= order.shiftRight(1))
        assertEquals(document.key.documentNumber, "X0000000B")
    }
}
