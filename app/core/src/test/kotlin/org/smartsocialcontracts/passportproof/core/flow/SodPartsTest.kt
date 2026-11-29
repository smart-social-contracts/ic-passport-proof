package org.smartsocialcontracts.passportproof.core.flow

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.jmrtd.Util
import org.smartsocialcontracts.passportproof.core.chip.ChipData
import org.smartsocialcontracts.passportproof.core.chip.ReplayChipReader
import org.smartsocialcontracts.passportproof.core.chip.ToolPassport
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec

class SodPartsTest {
    private fun ecKey(curve: String): ECPublicKey =
        KeyPairGenerator.getInstance("EC", Util.getBouncyCastleProvider()).apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair().public as ECPublicKey

    private fun der(r: BigInteger, s: BigInteger): ByteArray {
        fun integer(v: BigInteger) = v.toByteArray().let { byteArrayOf(0x02, it.size.toByte()) + it }
        val body = integer(r) + integer(s)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    @Test
    fun anRsaSignatureHasTheLengthOfTheModulus() {
        val passport = ToolPassport.rsaAa()
        val chip = ReplayChipReader(passport).read(passport.key, null) {}
        val sod = org.jmrtd.lds.SODFile(ByteArrayInputStream(chip.sod))
        val key = sod.docSigningCertificate.publicKey as RSAPublicKey
        val parts = SodParts.parse(chip.sod)
        assertEquals((key.modulus.bitLength() + 7) / 8, parts.signature.size)
        // Opening the signature with the public key gives a PKCS#1 block that ends in the digest of the signed data.
        val block = BigInteger(1, parts.signature).modPow(key.publicExponent, key.modulus).toByteArray()
        assertEquals(0x01, block[if (block[0].toInt() == 0) 1 else 0].toInt())
        // JMRTD's "eContent" is what the signature covers, the signed attributes; the circuits' e_content is the LDS
        // Security Object inside it, which JMRTD calls the contents of the signed data.
        assertArrayEquals(sod.eContent, parts.signedAttributes)
        assertEquals(0x30, parts.eContent[0].toInt())
    }

    @Test
    fun shortRsaSignaturesAreLeftPadded() {
        val key = ToolPassport.rsaAa().aaPublic!!.let { SignerKey.Rsa(it.modulus, it.publicExponent) }
        val padded = SodParts.rsaSignature(byteArrayOf(0, 0, 5, 6), key.size)
        assertEquals(key.modulus.bitLength() / 8, padded.size)
        assertEquals("0506", padded.takeLast(2).toByteArray().toHex())
        assertTrue(padded.dropLast(2).all { it.toInt() == 0 })
        assertThrows(SodException::class.java) { SodParts.rsaSignature(ByteArray(200) { 1 }, key.size) }
    }

    @Test
    fun anEcdsaSignatureIsRAndSWithSInTheLowerHalf() {
        for (curve in listOf("secp256r1", "secp384r1", "brainpoolP256r1")) {
            val key = ecKey(curve)
            val order = key.params.order
            val width = (key.params.curve.field.fieldSize + 7) / 8
            val r = BigInteger.valueOf(0x1234)
            val high = order.subtract(BigInteger.valueOf(5))
            val result = SodParts.ecdsaSignature(der(r, high), order, width)
            assertEquals(2 * width, result.size)
            assertEquals(r, BigInteger(1, result.copyOfRange(0, width)))
            assertEquals("$curve: s becomes n - s", BigInteger.valueOf(5), BigInteger(1, result.copyOfRange(width, 2 * width)))
            // A signature that is already low stays as it is.
            assertEquals(result.toHex(), SodParts.ecdsaSignature(der(r, BigInteger.valueOf(5)), order, width).toHex())
        }
    }

    @Test
    fun malformedEcdsaSignaturesAreRejected() {
        val key = ecKey("secp256r1")
        for (bad in listOf("", "3000", "300602010102", "3006020101020100", "3007020101020201", "30060201010301ff", "3105020101020101")) {
            assertThrows(bad, SodException::class.java) { SodParts.ecdsaSignature(bad.hexToBytes(), key.params.order, 32) }
        }
        assertThrows(SodException::class.java) { SodParts.ecdsaSignature(der(BigInteger.ONE.shiftLeft(300), BigInteger.ONE), key.params.order, 32) }
    }

    @Test
    fun garbageIsReportedAsASodProblem() {
        assertThrows(SodException::class.java) { SodParts.parse(ByteArray(50)) }
    }

    @Test
    fun theOpeningRoundTripsAndKnowsItsDocument() {
        val passport = ToolPassport.rsaAa()
        val chip = ReplayChipReader(passport).read(passport.key, null) {}
        val opening = DocumentOpening.from(chip)
        val again = DocumentOpening.decode(opening.encode())
        assertEquals(opening.leaf, again.leaf)
        assertEquals(opening.salt, again.salt)
        assertTrue(opening.isFor(chip))
        val other = ToolPassport.noAa()
        assertTrue(!opening.isFor(ReplayChipReader(other).read(other.key, null) {}))
        assertThrows(IllegalArgumentException::class.java) { DocumentOpening.decode(opening.encode() + byteArrayOf(0)) }
        assertThrows(IllegalArgumentException::class.java) { DocumentOpening.decode(byteArrayOf(9)) }
    }

    @Test
    fun theSaltIsRandomAndBelowTheFieldModulus() {
        val passport = ToolPassport.noAa()
        val chip: ChipData = ReplayChipReader(passport).read(passport.key, null) {}
        val salts = List(5) { DocumentOpening.from(chip).salt }
        assertEquals(5, salts.toSet().size)
        assertTrue(salts.all { it < org.smartsocialcontracts.passportproof.core.crypto.Poseidon2.FIELD_MODULUS })
        // Different salts, different leaves; the private nullifier does not change.
        val a = DocumentOpening.from(chip)
        val b = DocumentOpening.from(chip)
        assertEquals(a.privateNullifier, b.privateNullifier)
        assertTrue(a.leaf != b.leaf)
        assertEquals(MessageDigest.getInstance("SHA-256").digest(a.dg1).toHex(), MessageDigest.getInstance("SHA-256").digest(chip.dg1).toHex())
    }
}
