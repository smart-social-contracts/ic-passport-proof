package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.RequestId
import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * The identifiers of protocol v1, section 3 (docs/design/protocol.md). The app recomputes them from the request's
 * own fields and refuses a request whose canister-supplied values differ, so what the user approves is what the proof
 * will be bound to.
 */
object Protocol {
    /** `field31(sha256("ipp/v1/scope" || lp(registry) || lp(requester) || lp(utf8(scope))))`, always below the field order. */
    fun scopeId(registry: Principal, requester: Principal, scope: String): BigInteger {
        val hash = sha256("ipp/v1/scope".toByteArray(), lp(registry.bytes), lp(requester.bytes), lp(scope.toByteArray(Charsets.UTF_8)))
        return BigInteger(1, hash.copyOfRange(0, 31))
    }

    fun queryHash(mask: Int, minAge: Int): ByteArray =
        sha256("ipp/v1/query".toByteArray(), byteArrayOf(mask.toByte()), byteArrayOf(minAge.toByte()))

    fun binding(
        registry: Principal,
        requestId: Long,
        nonce: ByteArray,
        scopeId: BigInteger,
        requester: Principal,
        expiresAtNs: Long,
        queryHash: ByteArray,
    ): ByteArray {
        require(nonce.size == 32) { "The request nonce has 32 bytes" }
        return sha256(
            "ipp/v1/binding".toByteArray(), lp(registry.bytes), u64be(requestId), nonce,
            u256be(scopeId), lp(requester.bytes), u64be(expiresAtNs), queryHash,
        )
    }

    /** The 8-byte challenge the chip signs in Active Authentication. */
    fun aaChallenge(binding: ByteArray): ByteArray = binding.copyOfRange(0, 8)

    /** The binding as the two public inputs `binding_hi` and `binding_lo`, each below 2^128. */
    fun bindingHalves(binding: ByteArray): Pair<BigInteger, BigInteger> =
        BigInteger(1, binding.copyOfRange(0, 16)) to BigInteger(1, binding.copyOfRange(16, 32))

    fun u256be(value: BigInteger): ByteArray {
        require(value.signum() >= 0 && value.bitLength() <= 256) { "Does not fit in 32 bytes" }
        val raw = value.toByteArray().let { if (it.size > 1 && it[0].toInt() == 0) it.copyOfRange(1, it.size) else it }
        return ByteArray(32 - raw.size) + raw
    }

    fun u64be(value: Long): ByteArray = ByteArray(8) { (value shr (56 - 8 * it)).toByte() }

    fun u32be(value: Int): ByteArray = ByteArray(4) { (value shr (24 - 8 * it)).toByte() }

    /** Length-prefixed: a 4-byte big-endian length, then the bytes. */
    fun lp(bytes: ByteArray): ByteArray = u32be(bytes.size) + bytes

    private fun sha256(vararg parts: ByteArray): ByteArray {
        val all = ByteArrayOutputStream()
        parts.forEach { all.write(it) }
        return RequestId.sha256(all.toByteArray())
    }
}
