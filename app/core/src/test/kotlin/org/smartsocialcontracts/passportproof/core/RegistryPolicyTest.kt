package org.smartsocialcontracts.passportproof.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.ic.Principal

class RegistryPolicyTest {
    private val mine = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val other = Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai")

    @Test
    fun withNoRegistryConfiguredEveryRequestIsRefusedAndTheAppSaysSo() {
        assertEquals(RegistryRefusal.NONE_CONFIGURED, RegistryPolicy(emptyList()).refusal(mine, anyRegistry = false))
    }

    @Test
    fun theCommittedListHoldsValidIds() {
        val ids = KnownRegistries.canisterIds
        assertEquals("no duplicates", ids.size, ids.toSet().size)
        for (id in ids) {
            val principal = Principal.fromText(id)
            assertTrue("$id is a canister id, not the anonymous principal", principal.bytes.size == 10)
        }
        // what a release build does today
        assertEquals(ids.isEmpty(), RegistryPolicy().refusal(mine, anyRegistry = false) == RegistryRefusal.NONE_CONFIGURED)
    }

    @Test
    fun aReleaseBuildAnswersTheMainnetRegistry() {
        val mainnet = Principal.fromText("p7rgz-myaaa-aaaac-qhraa-cai")
        assertNull(RegistryPolicy().refusal(mainnet, anyRegistry = false))
        assertEquals(RegistryRefusal.NOT_LISTED, RegistryPolicy().refusal(other, anyRegistry = false))
    }

    @Test
    fun onlyAListedRegistryIsAnswered() {
        val policy = RegistryPolicy(listOf(mine))
        assertNull(policy.refusal(mine, anyRegistry = false))
        assertEquals(RegistryRefusal.NOT_LISTED, policy.refusal(other, anyRegistry = false))
    }

    @Test
    fun aDebugBuildOnALocalReplicaAnswersTheRegistryOfTheLink() {
        assertNull(RegistryPolicy(emptyList()).refusal(other, anyRegistry = true))
        assertNull(RegistryPolicy(listOf(mine)).refusal(other, anyRegistry = true))
    }
}
