package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PrincipalTest {
    private val known = mapOf(
        "aaaaa-aa" to "",
        "2vxsx-fae" to "04",
        "ryjl3-tyaaa-aaaaa-aaaba-cai" to "00000000000000020101",
        "rwlgt-iiaaa-aaaaa-aaaaa-cai" to "00000000000000000101",
        "rrkah-fqaaa-aaaaa-aaaaq-cai" to "00000000000000010101",
    )

    @Test
    fun convertsKnownPrincipalsBothWays() {
        for ((text, hex) in known) {
            assertEquals(text, Principal(hex.hexToBytes()).toText())
            assertArrayEquals(text, hex.hexToBytes(), Principal.fromText(text).bytes)
        }
    }

    @Test
    fun anonymousIsTheSingleByteFour() {
        assertEquals("2vxsx-fae", Principal.ANONYMOUS.toText())
    }

    @Test
    fun rejectsBadText() {
        for (text in listOf("", "ryjl3-tyaaa-aaaaa-aaaba-caj", "RYJL3-TYAAA-AAAAA-AAABA-CAI", "ryjl3tyaaaaaaaaaaabacai", "ryjl3-tyaaa-aaaaa-aaaba-ca1")) {
            assertThrows(text, IllegalArgumentException::class.java) { Principal.fromText(text) }
        }
        assertThrows(IllegalArgumentException::class.java) { Principal(ByteArray(30)) }
    }
}
