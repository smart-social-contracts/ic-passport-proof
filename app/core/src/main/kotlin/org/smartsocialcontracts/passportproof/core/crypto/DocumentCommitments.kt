package org.smartsocialcontracts.passportproof.core.crypto

import java.math.BigInteger

/**
 * What the registration circuits commit to: the chain commitments, the private nullifier and the document leaf
 * (crypto-py/ipp_crypto/document.py, which mirrors the Noir code). The registry never computes these; the phone does,
 * to open a leaf in a request proof and to check what its own registration proofs output.
 *
 * Byte strings are passed unpadded; the circuits hold them zero-padded to the sizes below.
 */
object DocumentCommitments {
    const val DG1_SIZE = 95
    const val E_CONTENT_SIZE = 700
    const val SIGNED_ATTRIBUTES_SIZE = 256
    const val TBS_CERTIFICATE_SIZE = 1200
    const val DG15_SIZE = 640

    private fun countryField(country: String): BigInteger {
        require(country.length == 3 && country.all { it.code < 128 }) { "Country is three ASCII letters" }
        return BigInteger(1, country.toByteArray(Charsets.US_ASCII))
    }

    /** Output of `reg_dsc_*`, input of `reg_sod_*`. */
    fun comm1(salt: BigInteger, country: String, tbsCertificate: ByteArray): BigInteger =
        Poseidon2.hash(listOf(salt, countryField(country)) + Packing.packBe31(Packing.pad(tbsCertificate, TBS_CERTIFICATE_SIZE)))

    /**
     * The document's secret identifier, from data only the chip holds. [sodSignature] is the SOD signature as the
     * circuit verifies it: the RSA signature in key-size bytes, or r || s for ECDSA with s reduced to the lower half
     * of the group order.
     */
    fun privateNullifier(dg1: ByteArray, eContent: ByteArray, sodSignature: ByteArray): BigInteger =
        Poseidon2.hash(
            Packing.packBe31(Packing.pad(dg1, DG1_SIZE)) + Packing.packBe31(Packing.pad(eContent, E_CONTENT_SIZE)) + Packing.packBe31(sodSignature),
        )

    /** Output of `reg_sod_*`, input of `reg_dg_*`. */
    fun comm2(salt: BigInteger, country: String, signedAttributes: ByteArray, dg1: ByteArray, eContent: ByteArray, privateNullifier: BigInteger): BigInteger =
        Poseidon2.hash(
            listOf(salt, countryField(country)) +
                Packing.packBe31(Packing.pad(signedAttributes, SIGNED_ATTRIBUTES_SIZE)) +
                listOf(BigInteger.valueOf(signedAttributes.size.toLong())) +
                Packing.packBe31(Packing.pad(dg1, DG1_SIZE)) +
                Packing.packBe31(Packing.pad(eContent, E_CONTENT_SIZE)) +
                listOf(privateNullifier),
        )

    /** Commitment to the DG15 file (the Active Authentication key), or 0 for a document without DG15. */
    fun dg15Hash(dg15: ByteArray?): BigInteger {
        if (dg15 == null || dg15.isEmpty()) return BigInteger.ZERO
        return Poseidon2.hash(listOf(BigInteger.valueOf(dg15.size.toLong())) + Packing.packBe31(Packing.pad(dg15, DG15_SIZE)))
    }

    /** The leaf `reg_dg_*` outputs and the registry appends to the document tree. [dg15] is null if the SOD lists none. */
    fun documentLeaf(salt: BigInteger, dg1: ByteArray, privateNullifier: BigInteger, dg15: ByteArray?): BigInteger =
        Poseidon2.hash(
            listOf(salt) + Packing.packBe31(Packing.pad(dg1, DG1_SIZE)) + listOf(privateNullifier, dg15Hash(dg15)),
        )

    /** One identifier per document and scope (protocol section 3). */
    fun scopedNullifier(privateNullifier: BigInteger, scopeId: BigInteger): BigInteger = Poseidon2.hash(privateNullifier, scopeId)
}
