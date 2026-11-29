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
            "array without its break byte" to "9f01",
            "a break byte on its own" to "ff",
            "map key without a value" to "bf6161ff",
            "indefinite-length byte string" to "5f4101ff",
            "indefinite-length text string" to "7f6161ff",
            "float" to "fb3ff0000000000000",
            "integer beyond 63 bits" to "1bffffffffffffffff",
        )
        for ((name, hex) in bad) {
            assertThrows(name, CborException::class.java) { CborCodec.decode(hex.hexToBytes()) }
        }
        val deep = ByteArray(200) { 0x81.toByte() } + byteArrayOf(0)
        assertThrows(CborException::class.java) { CborCodec.decode(deep) }
        val deepIndefinite = ByteArray(200) { 0x9f.toByte() } + ByteArray(200) { 0xff.toByte() }
        assertThrows(CborException::class.java) { CborCodec.decode(deepIndefinite) }
    }

    @Test
    fun readsIndefiniteLengthArraysAndMaps() {
        val list = Cbor.Array(listOf(Cbor.UInt(1), Cbor.UInt(2)))
        assertEquals(list, CborCodec.decode("9f0102ff".hexToBytes()))
        assertEquals(Cbor.Map(listOf(Cbor.Text("a") to list)), CborCodec.decode("bf61619f0102ffff".hexToBytes()))
        assertEquals(Cbor.Array(listOf(Cbor.Array(emptyList()))), CborCodec.decode("9f9fffff".hexToBytes()))
    }

    /**
     * A query reply exactly as a replica sends it (PocketIC 16.1.0's gateway, `document_tree` of a fresh registry,
     * 29 Nov 2026): the replica encodes it as an indefinite-length map. Boundary nodes pass these bytes on unchanged.
     */
    @Test
    fun readsAReplicasQueryReply() {
        val reply = (
            "d9d9f7bf66737461747573677265706c696564657265706c79a16361726758484449444c036c03adf4e54d01a2dcbbdd0402" +
            "c1c1cee204786d026d7b010000200e1a6b7d63a6e5a9e54e8f391dd4e9d49cdfedcbc87f02cd34d4641d2eb3049100000000" +
            "000000006a7369676e61747572657381a36974696d657374616d701b18ec64ebb6fea607697369676e617475726558407a50" +
            "ad525492d566a9022ef75eeaaaf6911048fc0f6e32cf1936d8f11c7e45258d5eacfe7c05674ce55263954a92b552f432913b" +
            "176b0913598734debbea8c03686964656e74697479581d8cecee7ea7d274546b2e3f81a9d705341748cdd32891e069aaebc1" +
            "c002ff"
            ).hexToBytes()
        val map = CborCodec.decode(reply) as Cbor.Map
        assertEquals(Cbor.Text("replied"), map["status"])
        val arg = ((map["reply"] as Cbor.Map)["arg"] as Cbor.Bytes).value
        assertEquals("DIDL", String(arg.copyOfRange(0, 4), Charsets.US_ASCII))
        assertEquals(1, (map["signatures"] as Cbor.Array).items.size)
    }
}
