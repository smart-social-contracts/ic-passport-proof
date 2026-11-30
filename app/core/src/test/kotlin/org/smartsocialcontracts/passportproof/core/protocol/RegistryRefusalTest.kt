package org.smartsocialcontracts.passportproof.core.protocol

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RegistryRefusalTest {
    @Test
    fun aPassportThatAlreadyAnsweredIsRecognisedByTheRegistrysWords() {
        // The text of the registry's Err for a nullifier that was used in this scope (canisters/registry core.py).
        val refusal = RegistryRefusedException("this document has already answered a request in this scope (nullifier used)")
        assertTrue(refusal.alreadyAnswered)
    }

    @Test
    fun otherRefusalsAreNotTakenForIt() {
        for (text in listOf("request already answered", "request expired", "unknown circuit", "")) {
            assertFalse(text, RegistryRefusedException(text).alreadyAnswered)
        }
    }
}
