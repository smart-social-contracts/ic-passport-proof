package org.smartsocialcontracts.passportproof.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.Principal

class RegistryPolicyTest {
    private val mine = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val other = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")

    @Test
    fun withNoRegistryConfiguredEveryRequestIsRefusedAndTheAppSaysSo() {
        val reason = RegistryPolicy(emptyList()).refusal(mine, anyRegistry = false)
        assertNotNull(reason)
        assertTrue(reason!!, reason.startsWith("No registry is configured"))
    }

    @Test
    fun theCommittedListIsEmptyUntilARegistryIsDeployedAndHoldsValidIds() {
        val ids = KnownRegistries.canisterIds
        assertEquals("no duplicates", ids.size, ids.toSet().size)
        for (id in ids) {
            val principal = Principal.fromText(id)
            assertTrue("$id is a canister id, not the anonymous principal", principal.bytes.size == 10)
        }
        // what a release build does today
        val committed = RegistryPolicy().refusal(mine, anyRegistry = false)
        assertEquals(ids.isEmpty(), committed != null && committed.startsWith("No registry is configured"))
    }

    @Test
    fun onlyAListedRegistryIsAnswered() {
        val policy = RegistryPolicy(listOf(mine))
        assertNull(policy.refusal(mine, anyRegistry = false))
        val reason = policy.refusal(other, anyRegistry = false)!!
        assertTrue(reason, other.toText() in reason)
        assertTrue(reason, "Nothing was sent" in reason)
    }

    @Test
    fun aDebugBuildOnALocalReplicaAnswersTheRegistryOfTheLink() {
        assertNull(RegistryPolicy(emptyList()).refusal(other, anyRegistry = true))
        assertNull(RegistryPolicy(listOf(mine)).refusal(other, anyRegistry = true))
    }
}
