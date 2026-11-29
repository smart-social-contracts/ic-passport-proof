package org.smartsocialcontracts.passportproof.core.crypto

import java.math.BigInteger
import java.security.MessageDigest

/**
 * The trust-anchor tree exactly as the CSCA to DSC circuits open it (crypto-py/ipp_crypto/csca.py, from the reused
 * ZKPassport circuit code, leaf version 1):
 *
 *     leaf = Poseidon2(0, 0, 0, int(u8(1) || country[3] || u32be(not_after)), fingerprint, *pack_be_31(public_key))
 *
 * `public_key` is what the circuits verify the DSC signature with: the RSA modulus in exactly key-size bytes, or
 * X || Y of an EC key, each left-padded to the field size.
 */
object CscaTree {
    private const val CERT_TYPE_CSCA = 1

    /** The fingerprint the registry puts in a leaf: the first 31 bytes of SHA-256 of the certificate DER. */
    fun fingerprint(certificateDer: ByteArray): BigInteger = Packing.field31(MessageDigest.getInstance("SHA-256").digest(certificateDer))

    fun leaf(country: String, publicKey: ByteArray, notAfter: Long, fingerprint: BigInteger): BigInteger {
        val countryBytes = country.toByteArray(Charsets.US_ASCII)
        require(countryBytes.size == 3 && country.length == 3) { "Country is three ASCII letters" }
        require(notAfter in 0..0xFFFFFFFFL) { "not_after is a 32-bit Unix time" }
        val meta = byteArrayOf(CERT_TYPE_CSCA.toByte()) + countryBytes + byteArrayOf(
            (notAfter shr 24).toByte(), (notAfter shr 16).toByte(), (notAfter shr 8).toByte(), notAfter.toByte(),
        )
        val zero = BigInteger.ZERO
        return Poseidon2.hash(listOf(zero, zero, zero, BigInteger(1, meta), Poseidon2.checkField(fingerprint)) + Packing.packBe31(publicKey))
    }

    fun root(leaves: List<BigInteger>): BigInteger = MerkleTree.root(leaves, MerkleTree.CSCA_TREE_DEPTH)

    /** The hash path of leaf [index], for the `reg_dsc_*` circuits. */
    fun path(leaves: List<BigInteger>, index: Int): List<BigInteger> = MerkleTree.path(leaves, index, MerkleTree.CSCA_TREE_DEPTH)
}
