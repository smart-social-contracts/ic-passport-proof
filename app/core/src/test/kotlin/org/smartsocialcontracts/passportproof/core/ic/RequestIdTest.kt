package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class RequestIdTest {
    @Test
    fun matchesTheInterfaceSpecificationExample() {
        val content = mapOf<String, Any>(
            "request_type" to "call",
            "sender" to byteArrayOf(4),
            "ingress_expiry" to 1685570400000000000L,
            "canister_id" to "00000000000004D2".hexToBytes(),
            "method_name" to "hello",
            "arg" to "4449444c00fd2a".hexToBytes(),
        )
        assertEquals("1d1091364d6bb8a6c16b203ee75467d59ead468f523eb058880ae8ec80e2b101", RequestId.of(content).toHex())
    }

    @Test
    fun anyChangeToTheContentChangesTheId() {
        val base = mapOf<String, Any>("request_type" to "call", "arg" to byteArrayOf(1), "ingress_expiry" to 5L)
        val id = RequestId.of(base).toHex()
        assertNotEquals(id, RequestId.of(base + ("arg" to byteArrayOf(2))).toHex())
        assertNotEquals(id, RequestId.of(base + ("ingress_expiry" to 6L)).toHex())
        assertNotEquals(id, RequestId.of(base + ("nonce" to byteArrayOf(0))).toHex())
    }

    @Test
    fun arraysHashTheirElements() {
        // The spec's example hash_of_map({ "reply": { "arg": "DIDL\x00\x00" } }) uses nested maps, which we do not need;
        // for arrays the hash of [a, b] is H(H(a) . H(b)).
        val a = byteArrayOf(1)
        val b = byteArrayOf(2)
        val expected = RequestId.sha256(RequestId.sha256(a) + RequestId.sha256(b))
        val viaMap = RequestId.of(mapOf("paths" to listOf(a, b)))
        val direct = RequestId.sha256(RequestId.sha256("paths".toByteArray()) + expected)
        assertEquals(direct.toHex(), viaMap.toHex())
    }
}
