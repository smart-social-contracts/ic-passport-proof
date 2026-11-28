package org.smartsocialcontracts.passportproof.core.ic

import java.math.BigInteger

class CertificateException(message: String) : Exception(message)

/** The root of trust: the IC's root public key, DER encoded (133 bytes). */
object RootKey {
    /** The key of the IC mainnet. It is hard-coded: a client must never fetch it from the network it is checking. */
    val MAINNET: ByteArray = (
        "308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100814c0e6ec71fab583b08bd81373c255c3c371b2e" +
            "84863c98a4f1e08b74235d14fb5d9c0cd546d9685f913a0c0b2cc5341583bf4b4392e467db96d65b9bb4cb717112f8472e0d5a4d14505ffd7" +
            "484b01291091c5f87b98883463f98091a0baaae"
        ).hexToBytes()

    /** The fixed DER header in front of the 96-byte BLS key (OIDs 1.3.6.1.4.1.44668.5.3.1.2.1 and .2.1). */
    private val DER_PREFIX = MAINNET.copyOfRange(0, MAINNET.size - Bls.PUBLIC_KEY_LENGTH)

    fun rawKey(der: ByteArray): ByteArray {
        if (der.size != DER_PREFIX.size + Bls.PUBLIC_KEY_LENGTH || !der.copyOfRange(0, DER_PREFIX.size).contentEquals(DER_PREFIX)) {
            throw CertificateException("Not a DER encoded IC BLS public key")
        }
        return der.copyOfRange(DER_PREFIX.size, der.size)
    }
}

/** A certificate whose signature chain has been checked against the root key, and the time it states. */
class VerifiedCertificate(val tree: HashTree, val timeNs: BigInteger)

/**
 * Checks a certificate as IC interface spec "Certification" describes: the tree's root hash is signed by a subnet
 * key, which the root key delegates to (at most one delegation), and the delegation covers the canister asked about.
 */
class CertificateVerifier(
    private val rootKey: ByteArray,
    private val verifyBls: (publicKey: ByteArray, signature: ByteArray, message: ByteArray) -> Boolean = Bls::verify,
) {
    private val rawRootKey = RootKey.rawKey(rootKey)

    /** Returns the tree if every check passes. Throws [CertificateException], and nothing else, if one does not. */
    fun verify(certificate: ByteArray, effectiveCanisterId: Principal): VerifiedCertificate {
        try {
            val parsed = parse(certificate)
            val signerKey = checkDelegation(parsed, effectiveCanisterId)
            checkSignature(parsed, signerKey)
            val time = parsed.tree.lookup(listOf("time".toByteArray()))
                ?: throw CertificateException("Certificate has no time")
            return VerifiedCertificate(parsed.tree, Leb128.decode(time))
        } catch (e: IllegalArgumentException) {
            throw CertificateException("Malformed certificate: ${e.message}")
        }
    }

    /** Returns the key that must have signed [cert]: the root key, or the subnet key the delegation names. */
    private fun checkDelegation(cert: Parsed, canister: Principal): ByteArray {
        val delegation = cert.delegation ?: return rawRootKey
        val inner = parse(delegation.certificate)
        if (inner.delegation != null) throw CertificateException("A delegation certificate must not have a delegation")
        checkSignature(inner, rawRootKey)
        val subnetKey = inner.tree.lookup(listOf("subnet".toByteArray(), delegation.subnetId, "public_key".toByteArray()))
            ?: throw CertificateException("Delegation certificate has no key for the subnet")
        if (!coversCanister(inner.tree, delegation.subnetId, canister)) {
            throw CertificateException("The delegated subnet is not responsible for canister ${canister.toText()}")
        }
        return RootKey.rawKey(subnetKey)
    }

    private fun checkSignature(cert: Parsed, key: ByteArray) {
        val message = DOMAIN_STATE_ROOT + cert.tree.rootHash()
        if (!verifyBls(key, cert.signature, message)) throw CertificateException("Certificate signature is not valid")
    }

    /** Looks for the canister in the subnet's ranges, in the sharded layout and in the older single-blob layout. */
    private fun coversCanister(tree: HashTree, subnetId: ByteArray, canister: Principal): Boolean {
        val shards = tree.subtree(listOf("canister_ranges".toByteArray(), subnetId))?.labeledChildren().orEmpty()
            .mapNotNull { (it.subtree as? HashTree.Leaf)?.value }
        val legacy = tree.lookup(listOf("subnet".toByteArray(), subnetId, "canister_ranges".toByteArray()))
        return (shards + listOfNotNull(legacy)).any { rangesContain(it, canister) }
    }

    private fun rangesContain(encoded: ByteArray, canister: Principal): Boolean {
        val ranges = (CborCodec.decode(encoded) as? Cbor.Array)?.items ?: throw CertificateException("Bad canister ranges")
        return ranges.any { range ->
            val pair = (range as? Cbor.Array)?.items?.map { (it as? Cbor.Bytes)?.value }
            if (pair == null || pair.size != 2 || pair.any { it == null }) throw CertificateException("Bad canister range")
            RequestId.compareUnsigned(pair[0]!!, canister.bytes) <= 0 && RequestId.compareUnsigned(canister.bytes, pair[1]!!) <= 0
        }
    }

    private class Delegation(val subnetId: ByteArray, val certificate: ByteArray)
    private class Parsed(val tree: HashTree, val signature: ByteArray, val delegation: Delegation?)

    private fun parse(bytes: ByteArray): Parsed {
        try {
            val map = CborCodec.decode(bytes) as? Cbor.Map ?: throw CertificateException("Certificate is not a map")
            val tree = HashTree.fromCbor(map["tree"] ?: throw CertificateException("Certificate has no tree"))
            val signature = (map["signature"] as? Cbor.Bytes)?.value ?: throw CertificateException("Certificate has no signature")
            val delegation = (map["delegation"] as? Cbor.Map)?.let {
                Delegation(
                    (it["subnet_id"] as? Cbor.Bytes)?.value ?: throw CertificateException("Delegation has no subnet id"),
                    (it["certificate"] as? Cbor.Bytes)?.value ?: throw CertificateException("Delegation has no certificate"),
                )
            }
            return Parsed(tree, signature, delegation)
        } catch (e: CborException) {
            throw CertificateException("Certificate is not valid CBOR: ${e.message}")
        }
    }

    private companion object {
        /** The domain separator: a length byte, then the text. */
        val DOMAIN_STATE_ROOT = byteArrayOf(13) + "ic-state-root".toByteArray()
    }
}
