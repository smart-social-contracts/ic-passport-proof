package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.WitnessTestSupport.ecKey
import java.io.File
import java.math.BigInteger

class SignerKeyTest {
    private fun cscaKey(profile: String) =
        Certificate.getInstance(File(WitnessTestSupport.root, "tools/synthetic-passport/documents/$profile/csca.der").readBytes()).subjectPublicKeyInfo

    @Test
    fun aCurveThatACertificateSpellsOutIsFoundByItsParameters() {
        // These CSCAs spell their curve out, as most real ones do
        for ((profile, curve) in listOf("ecdsa_aa" to "p384", "p521" to "p521", "brainpool512" to "brainpoolp512r1")) {
            val info = cscaKey(profile)
            assertTrue(info.algorithm.parameters is org.bouncycastle.asn1.ASN1Sequence)
            val key = SignerKey.parse(info) as SignerKey.Ec
            assertEquals(curve, key.algorithm)
            assertArrayEquals(info.publicKeyData.bytes, byteArrayOf(4) + key.x + key.y)
        }
    }

    @Test
    fun theSameCurveNamedOrSpelledOutIsTheSameKey() {
        for (curve in Curves.ALL) {
            val parameters = ECNamedCurveTable.getByOID(org.bouncycastle.asn1.ASN1ObjectIdentifier(curve.oid))
            val point = parameters.g.getEncoded(false)
            val named = SignerKey.parse(ecKey(org.bouncycastle.asn1.ASN1ObjectIdentifier(curve.oid), point)) as SignerKey.Ec
            val spelledOut = SignerKey.parse(ecKey(parameters, point)) as SignerKey.Ec
            assertEquals(curve.id, named.algorithm)
            assertEquals(curve.id, spelledOut.algorithm)
            assertArrayEquals(named.x, spelledOut.x)
        }
    }

    @Test
    fun aSpelledOutCurveWithoutACircuitIsRefused() {
        val parameters = ECNamedCurveTable.getByName("secp256k1")
        val message = assertThrows(UnsupportedDocumentException::class.java) { SignerKey.parse(ecKey(parameters, parameters.g.getEncoded(false))) }.message!!
        assertTrue(message, message.contains("none of the six"))
    }

    @Test
    fun aPointOfTheWrongWidthIsRefused() {
        val p256 = ECNamedCurveTable.getByName("secp256r1")
        val oid = org.bouncycastle.asn1.ASN1ObjectIdentifier(Curves.ALL.first { it.id == "p256" }.oid)
        assertThrows(SodException::class.java) { SignerKey.parse(ecKey(oid, p256.g.getEncoded(true))) }
    }

    @Test
    fun aKeyRestrictedToPssIsAnRsaKey() {
        val rsa = RSAPublicKey(BigInteger.ONE.shiftLeft(2047).add(BigInteger.ONE), BigInteger.valueOf(65537))
        val info = SubjectPublicKeyInfo(AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, DERNull.INSTANCE), rsa)
        assertEquals("rsa2048", SignerKey.parse(info).algorithm)
    }
}
