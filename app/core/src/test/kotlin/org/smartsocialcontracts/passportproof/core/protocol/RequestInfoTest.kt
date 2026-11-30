package org.smartsocialcontracts.passportproof.core.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.CandidValue
import org.smartsocialcontracts.passportproof.core.ic.Principal
import java.math.BigInteger

class RequestInfoTest {
    private val registry = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val requester = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")
    private val nonce = ByteArray(32) { it.toByte() }
    private val expires = 1_800_000_000_000_000_000L

    private fun reply(
        mask: Long = 3,
        minAge: Long = 18,
        scope: String = "age-gate",
        status: String? = "Open",
        environment: String = "production",
        tamper: (MutableMap<String, CandidValue>) -> Unit = {},
    ): List<CandidValue> {
        val scopeId = Protocol.scopeId(registry, requester, scope)
        val binding = Protocol.binding(registry, 7, nonce, scopeId, requester, expires, Protocol.queryHash(mask.toInt(), minAge.toInt()))
        val fields = mutableMapOf(
            "requester" to CandidValue.Principal(requester),
            "scope" to CandidValue.Text(scope),
            "mask" to CandidValue.nat(mask),
            "min_age" to CandidValue.nat(minAge),
            "expires_at_ns" to CandidValue.nat(expires),
            "nonce" to CandidValue.Blob(nonce),
            "scope_id" to CandidValue.Blob(Protocol.u256be(scopeId)),
            "binding" to CandidValue.Blob(binding),
            "aa_challenge" to CandidValue.Blob(Protocol.aaChallenge(binding)),
        )
        if (status != null) fields["status"] = CandidValue.Variant(org.smartsocialcontracts.passportproof.core.ic.Candid.idHash(status), CandidValue.Null)
        fields["environment"] = CandidValue.Text(environment)
        tamper(fields)
        return listOf(CandidValue.Opt(CandidValue.Record(fields.mapKeys { org.smartsocialcontracts.passportproof.core.ic.Candid.idHash(it.key) })))
    }

    private fun parse(reply: List<CandidValue>) = RequestInfo.fromCandid(registry, 7, reply)

    @Test
    fun parsesAConsistentRequest() {
        val info = parse(reply())!!
        assertEquals(requester, info.requester)
        assertEquals("age-gate", info.scope)
        assertEquals(3, info.query.mask)
        assertEquals(18, info.query.minAge)
        assertEquals("Open", info.status)
        assertEquals(expires, info.expiresAtNs)
    }

    @Test
    fun acceptsAScopeIdSentAsANumber() {
        val info = parse(reply { it["scope_id"] = CandidValue.Num(Protocol.scopeId(registry, requester, "age-gate")) })
        assertNotNull(info)
    }

    @Test
    fun noRequestMeansNull() {
        assertNull(parse(listOf(CandidValue.Opt(null))))
    }

    @Test
    fun rejectsEveryInconsistency() {
        val tampers = mapOf<String, (MutableMap<String, CandidValue>) -> Unit>(
            "scope id" to { it["scope_id"] = CandidValue.Blob(Protocol.u256be(BigInteger.ONE)) },
            "binding" to { it["binding"] = CandidValue.Blob(ByteArray(32)) },
            "challenge" to { it["aa_challenge"] = CandidValue.Blob(ByteArray(8)) },
            "nonce size" to { it["nonce"] = CandidValue.Blob(ByteArray(16)) },
            "expiry" to { it["expires_at_ns"] = CandidValue.nat(expires + 1) },
            "mask" to { it["mask"] = CandidValue.nat(1) },
            "min age" to { it["min_age"] = CandidValue.nat(21) },
            "scope" to { it["scope"] = CandidValue.Text("other") },
            "requester" to { it["requester"] = CandidValue.Principal(registry) },
            "missing field" to { it.remove("nonce") },
            "missing status" to { it.remove("status") },
            "unknown status" to { it["status"] = CandidValue.Variant(org.smartsocialcontracts.passportproof.core.ic.Candid.idHash("Closed"), CandidValue.Null) },
            "wrong type" to { it["mask"] = CandidValue.Text("1") },
            "mask out of range" to { it["mask"] = CandidValue.nat(256) },
        )
        for ((name, tamper) in tampers) {
            assertThrows(name, RequestException::class.java) { parse(reply(tamper = tamper)) }
        }
        assertThrows(RequestException::class.java) { parse(emptyList()) }
        assertThrows(RequestException::class.java) { parse(listOf(CandidValue.Text("x"))) }
    }

    @Test
    fun theReturnLinkIsTakenOnlyIfItPassesTheAppsOwnCheck() {
        fun link(value: CandidValue?) = parse(reply { fields -> value?.let { fields["return_url"] = it } })!!.returnLink
        val given = link(CandidValue.Opt(CandidValue.Text("https://service.example/done?r=7")))
        assertEquals("service.example", given?.host)
        assertEquals("https://service.example/done?r=7", given?.url)
        // A request without one, a registry from before the field, and a link the registry should never have stored.
        assertNull(link(CandidValue.Opt(null)))
        assertNull(link(null))
        for (bad in listOf("http://service.example/", "https://service.example@evil.example/", "https://127.0.0.1/", "https://service.example/#x")) {
            assertNull(bad, link(CandidValue.Opt(CandidValue.Text(bad))))
        }
        assertNull("not text", link(CandidValue.Opt(CandidValue.nat(1))))
    }

    @Test
    fun consentCarriesWhatIsAskedAndNothingElse() {
        val consent = Consent.of(parse(reply(mask = 1 or 2 or 4 or 8, minAge = 21))!!, nowMs = 0)
        assertTrue(consent.query.nationality && consent.query.ageAtLeast && consent.query.notExpired && consent.query.requiresChipAuth)
        assertEquals(21, consent.query.minAge)
        assertEquals(requester, consent.requester)
        assertEquals(registry, consent.registry)
        assertEquals(expires / 1_000_000L, consent.expiresAtMs)
        assertNull(consent.blocked)

        val none = Consent.of(parse(reply(mask = 0, minAge = 0))!!, nowMs = 0)
        assertEquals("uniqueness is the only thing asked", 0, none.query.mask)
    }

    @Test
    fun aTestRegistryIsFlaggedAndAnythingButProductionCounts() {
        assertEquals(false, Consent.of(parse(reply())!!, nowMs = 0).testRegistry)
        assertEquals(true, Consent.of(parse(reply(environment = "test"))!!, nowMs = 0).testRegistry)
        assertEquals(true, Consent.of(parse(reply(environment = "staging"))!!, nowMs = 0).testRegistry)
    }

    @Test
    fun consentBlocksWhatItMustNotApprove() {
        assertEquals(Blocked.UNKNOWN_QUESTION, Consent.of(parse(reply(mask = 16))!!, nowMs = 0).blocked)
        assertEquals(Blocked.EXPIRED, Consent.of(parse(reply())!!, nowMs = expires / 1_000_000L).blocked)
        for (status in RequestInfo.statusNames - "Open") {
            assertEquals(status, Blocked.NOT_OPEN, Consent.of(parse(reply(status = status))!!, nowMs = 0).blocked)
        }
        assertNull(Consent.of(parse(reply(status = "Open"))!!, nowMs = 0).blocked)
    }
}
