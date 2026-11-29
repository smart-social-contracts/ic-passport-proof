package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class CborCodecTest {
    private fun encoded(value: Cbor) = CborCodec.encode(value, selfDescribe = false).toHex()

    @Test
    fun encodesTheRfc8949Examples() {
        assertEquals("00", encoded(Cbor.UInt(0)))
        assertEquals("1818", encoded(Cbor.UInt(24)))
        assertEquals("1a000f4240", encoded(Cbor.UInt(1_000_000)))
        assertEquals("1b000000e8d4a51000", encoded(Cbor.UInt(1_000_000_000_000)))
        assertEquals("29", encoded(Cbor.NInt(-10)))
        assertEquals("6449455446", encoded(Cbor.Text("IETF")))
        assertEquals("4401020304", encoded(Cbor.Bytes(byteArrayOf(1, 2, 3, 4))))
        assertEquals("83010203", encoded(Cbor.Array(listOf(Cbor.UInt(1), Cbor.UInt(2), Cbor.UInt(3)))))
        assertEquals("a161616161", encoded(Cbor.Map(listOf(Cbor.Text("a") to Cbor.Text("a")))))
    }

    @Test
    fun selfDescribeTagIsAddedAndRemoved() {
        val bytes = CborCodec.encode(Cbor.UInt(7))
        assertEquals("d9d9f707", bytes.toHex())
        assertEquals(Cbor.UInt(7), CborCodec.decode(bytes))
    }

    @Test
    fun roundTripsNestedValues() {
        val value = Cbor.Map(
            listOf(
                Cbor.Text("tree") to Cbor.Array(listOf(Cbor.UInt(3), Cbor.Bytes(ByteArray(300) { it.toByte() }))),
                Cbor.Text("n") to Cbor.UInt(Long.MAX_VALUE),
                Cbor.Text("t") to Cbor.Tag(5, Cbor.Simple(21)),
            ),
        )
        assertEquals(value, CborCodec.decode(CborCodec.encode(value)))
    }

    @Test
    fun rejectsMalformedInput() {
        val bad = mapOf(
            "trailing bytes" to "0000",
            "truncated" to "1a0000",
            "length beyond the input" to "5affffffff00",
            "huge array" to "9b00000000ffffffff",
            "indefinite length" to "9fff",
            "float" to "fb3ff0000000000000",
            "integer beyond 63 bits" to "1bffffffffffffffff",
        )
        for ((name, hex) in bad) {
            assertThrows(name, CborException::class.java) { CborCodec.decode(hex.hexToBytes()) }
        }
        val deep = ByteArray(200) { 0x81.toByte() } + byteArrayOf(0)
        assertThrows(CborException::class.java) { CborCodec.decode(deep) }
    }
}
