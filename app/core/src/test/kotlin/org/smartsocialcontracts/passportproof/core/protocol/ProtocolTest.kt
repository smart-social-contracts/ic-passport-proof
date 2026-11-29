package org.smartsocialcontracts.passportproof.core.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.Principal
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.math.BigInteger

class ProtocolTest {
    // The expected values were computed with an independent Python script that follows docs/design/protocol.md section 3.
    private val registry = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val requester = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")
    private val nonce = ByteArray(32) { it.toByte() }

    @Test
    fun scopeIdQueryHashBindingAndChallenge() {
        val scopeId = Protocol.scopeId(registry, requester, "age-gate")
        assertEquals("0055a57e4dd5ec5e2239f81dfead9bdc9dd0e961cd90172191404199bc9a9e09", Protocol.u256be(scopeId).toHex())
        val queryHash = Protocol.queryHash(mask = 3, minAge = 18)
        assertEquals("2fde298f3948f5f2e5611a1a83373e2630807ba6200dcf12ec73d62386b72250", queryHash.toHex())
        val binding = Protocol.binding(registry, 7, nonce, scopeId, requester, 1_800_000_000_000_000_000L, queryHash)
        assertEquals("2e5c47443cf838206a6edb2400415d8e5eceade45f75becfd677393f1151ea1f", binding.toHex())
        assertEquals("2e5c47443cf83820", Protocol.aaChallenge(binding).toHex())
        val (hi, lo) = Protocol.bindingHalves(binding)
        assertEquals(BigInteger("61623624574557423777008278431793765774"), hi)
        assertEquals(BigInteger("126020571707066172873171805334808947231"), lo)
    }

    @Test
    fun scopesDependOnTheRequester() {
        val other = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
        assertTrue(Protocol.scopeId(registry, requester, "x") != Protocol.scopeId(registry, other, "x"))
        assertTrue(Protocol.scopeId(registry, requester, "x") != Protocol.scopeId(registry, requester, "y"))
    }

    @Test
    fun scopeIdIsBelowTheFieldOrder() {
        val order = BigInteger("21888242871839275222246405745257275088548364400416034343698204186575808495617")
        repeat(50) { assertTrue(Protocol.scopeId(registry, requester, "scope-$it") < order) }
    }

    @Test
    fun parsesRequestLinks() {
        val ref = RequestRef.parse("  ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=42 ")!!
        assertEquals(registry, ref.canister)
        assertEquals(42L, ref.requestId)
        assertEquals(9_223_372_036_854_775_807L, RequestRef.parse("ipp://request?r=9223372036854775807&c=ryjl3-tyaaa-aaaaa-aaaba-cai")!!.requestId)
    }

    @Test
    fun rejectsOtherLinks() {
        for (link in listOf(
            "", "https://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1", "ipp://other?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1",
            "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai", "ipp://request?r=1", "ipp://request?c=nonsense&r=1",
            "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=-1", "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=1x",
            "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=9223372036854775808", "ipp://request?c=ryjl3-tyaaa-aaaaa-aaaba-cai&r=",
        )) {
            assertNull(link, RequestRef.parse(link))
        }
    }

    @Test
    fun u256beOfSmallAndLargeValues() {
        assertEquals("00".repeat(31) + "ff", Protocol.u256be(BigInteger.valueOf(255)).toHex())
        assertEquals("ff".repeat(32), Protocol.u256be(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)).toHex())
        assertEquals("00".repeat(32), Protocol.u256be(BigInteger.ZERO).toHex())
        assertEquals(32, "ff".hexToBytes().let { Protocol.u256be(BigInteger(1, it)) }.size)
    }
}
