package org.smartsocialcontracts.passportproof.core.chip

import org.jmrtd.Util
import java.math.BigInteger
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey

/**
 * Checks a chip's Active Authentication answer on the phone before the expensive proof starts. The proof circuit checks
 * the same thing again, inside the proof (docs/design/protocol.md section 4). A mismatch here means the proof would fail.
 *
 * RSA: ISO/IEC 9796-2 scheme 1, F = 0x6A (or 0x4A) || M1 || H(M1 || challenge) || trailer (ICAO Doc 9303 part 11, 6.1.2.2).
 * ECDSA: the plain r || s signature of the hash of the challenge (6.1.2.3).
 */
object ActiveAuthVerifier {
    fun verify(publicKey: PublicKey, challenge: ByteArray, response: ByteArray): Boolean = when (publicKey) {
        is RSAPublicKey -> verifyRsa(publicKey, challenge, response)
        is ECPublicKey -> verifyEcdsa(publicKey, challenge, response)
        else -> false
    }

    private fun verifyRsa(key: RSAPublicKey, challenge: ByteArray, response: ByteArray): Boolean {
        val n = key.modulus
        // Real AA keys have a length that is a multiple of eight bits (1024, 1536, 2048, ...).
        if (n.bitLength() % 8 != 0) return false
        val length = n.bitLength() / 8
        val signature = BigInteger(1, response)
        if (response.size > length || signature >= n) return false
        val recovered = signature.modPow(key.publicExponent, n)
        // The signer sends the smaller of F^d and n - F^d, so the recovered value is F or n - F.
        return listOf(recovered, n.subtract(recovered)).any { formatMatches(fixedLength(it, length), challenge) }
    }

    private fun formatMatches(block: ByteArray, challenge: ByteArray): Boolean {
        val last = block.last().toInt() and 0xFF
        val (algorithm, trailerLength) = when {
            last == 0xBC -> "SHA-1" to 1
            last == 0xCC -> when (block[block.size - 2].toInt() and 0xFF) {
                0x33 -> "SHA-1"
                0x34 -> "SHA-256"
                0x35 -> "SHA-512"
                0x36 -> "SHA-384"
                0x38 -> "SHA-224"
                else -> return false
            } to 2
            else -> return false
        }
        val digest = MessageDigest.getInstance(algorithm)
        val hashEnd = block.size - trailerLength
        val hashStart = hashEnd - digest.digestLength
        // ICAO says 0x6A; ISO 9796-2 itself uses 0x4A when part of the message is not recovered, and JMRTD accepts both.
        if ((block[0].toInt() and 0xFF) !in listOf(0x6A, 0x4A) || hashStart < 1) return false
        val m1 = block.copyOfRange(1, hashStart)
        val expected = digest.digest(m1 + challenge)
        return MessageDigest.isEqual(expected, block.copyOfRange(hashStart, hashEnd))
    }

    private fun verifyEcdsa(key: ECPublicKey, challenge: ByteArray, response: ByteArray): Boolean =
        // DG14 names the hash; without reading it, accept the one that verifies. Hashes of 160 to 512 bits are all in use.
        listOf("SHA256", "SHA384", "SHA512", "SHA224", "SHA1").any { hash ->
            try {
                Signature.getInstance("${hash}withPLAIN-ECDSA", Util.getBouncyCastleProvider()).run {
                    initVerify(key)
                    update(challenge)
                    verify(response)
                }
            } catch (e: java.security.GeneralSecurityException) {
                false
            }
        }

    private fun fixedLength(value: BigInteger, length: Int): ByteArray {
        val raw = value.toByteArray().let { if (it.size > 1 && it[0].toInt() == 0) it.copyOfRange(1, it.size) else it }
        return ByteArray(maxOf(0, length - raw.size)) + raw
    }
}
