package org.smartsocialcontracts.passportproof.core.flow

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.flow.SignatureAlgorithm.Kind

class SignatureAlgorithmTest {
    private val sha256 = AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE)
    private val sha384 = AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384, DERNull.INSTANCE)

    private fun pss(hash: AlgorithmIdentifier, maskHash: AlgorithmIdentifier, salt: Long, trailer: Long = 1) = AlgorithmIdentifier(
        PKCSObjectIdentifiers.id_RSASSA_PSS,
        RSASSAPSSparams(hash, AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, maskHash), ASN1Integer(salt), ASN1Integer(trailer)),
    )

    private fun refusal(identifier: AlgorithmIdentifier, digest: String? = null) =
        assertThrows(UnsupportedDocumentException::class.java) { SignatureAlgorithm.of(identifier, digest) }.message!!

    @Test
    fun pssNamesItsHashAndItsSalt() {
        val algorithm = SignatureAlgorithm.of(pss(sha384, sha384, 48))
        assertEquals(Kind.RSA_PSS, algorithm.kind)
        assertEquals("sha384", algorithm.hash)
        assertEquals(48, algorithm.saltLength)
    }

    @Test
    fun pssWithoutParametersMeansSha1AndASaltOf20Bytes() {
        val algorithm = SignatureAlgorithm.of(AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS))
        assertEquals("sha1", algorithm.hash)
        assertEquals(20, algorithm.saltLength)
    }

    @Test
    fun pssThatNoCircuitVerifiesIsRefused() {
        assertTrue(refusal(pss(sha256, sha384, 32)).contains("another hash than SHA-256"))
        assertTrue(refusal(pss(sha256, sha256, 65)).contains("65 bytes"))
        assertTrue(refusal(pss(sha256, sha256, 32, trailer = 2)).contains("trailer"))
    }

    @Test
    fun pkcs1AndEcdsaNameTheirHash() {
        assertEquals(Kind.RSA to "sha256", SignatureAlgorithm.of(AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE)).let { it.kind to it.hash })
        assertEquals(Kind.ECDSA to "sha384", SignatureAlgorithm.of(AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384)).let { it.kind to it.hash })
        assertEquals("sha224", SignatureAlgorithm.of(AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA224)).hash)
    }

    @Test
    fun aSignerInfoThatSaysOnlyRsaLeavesTheHashToItsDigestAlgorithm() {
        val rsa = AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE)
        assertEquals("sha512", SignatureAlgorithm.of(rsa, "sha512").hash)
        assertTrue(refusal(rsa).contains("names no hash"))
    }

    @Test
    fun anAlgorithmOfAnotherKindIsNamedByItsIdentifier() {
        assertTrue(refusal(AlgorithmIdentifier(ASN1ObjectIdentifier("1.3.101.112"))).contains("1.3.101.112"))
    }
}
