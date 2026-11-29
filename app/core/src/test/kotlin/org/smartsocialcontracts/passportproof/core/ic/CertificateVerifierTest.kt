package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * A real certificate from IC mainnet (2022, taken from the dfinity agent-rs and icp-js-core test data, Apache-2.0).
 * It is signed by a subnet that the root key delegated to, so a pass proves the whole chain: hash tree, delegation,
 * canister range and the BLS12-381 signature check against the mainnet root key.
 */
class CertificateVerifierTest {
    private val certificate = javaClass.getResource("/mainnet-certificate-2022.hex")!!.readText().trim().hexToBytes()
    private val canister = Principal.fromText("ivg37-qiaaa-aaaab-aaaga-cai")
    private val verifier = CertificateVerifier(RootKey.MAINNET)

    @Test
    fun verifiesARealMainnetCertificate() {
        val verified = verifier.verify(certificate, canister)
        // The time stated in the certificate: 2022-02-23T07:38:00.652Z.
        assertEquals(1645601880652L, verified.timeNs.toLong() / 1_000_000L)
    }

    @Test
    fun rejectsACanisterTheDelegatedSubnetDoesNotServe() {
        // The delegation covers 0x00000000002000000101 to 0x00000000002FFFFF0101.
        verifier.verify(certificate, Principal("00000000002000000101".hexToBytes()))
        verifier.verify(certificate, Principal("00000000002FFFFF0101".hexToBytes()))
        for (outside in listOf("00000000000000020101", "00000000003000020101")) {
            assertThrows(outside, CertificateException::class.java) { verifier.verify(certificate, Principal(outside.hexToBytes())) }
        }
    }

    @Test
    fun rejectsAnyChangeToTheSignedData() {
        // Flipping one bit anywhere in the signatures or in a leaf of the tree must fail, never pass.
        val indices = certificate.indices step 7
        val failures = indices.count { index ->
            val tampered = certificate.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            try {
                verifier.verify(tampered, canister)
                false
            } catch (e: CertificateException) {
                true
            }
        }
        assertEquals("every tampered copy must be rejected", indices.count(), failures)
    }

    @Test
    fun rejectsTheWrongRootKey() {
        val other = RootKey.MAINNET.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertThrows(CertificateException::class.java) { CertificateVerifier(other).verify(certificate, canister) }
    }
}
