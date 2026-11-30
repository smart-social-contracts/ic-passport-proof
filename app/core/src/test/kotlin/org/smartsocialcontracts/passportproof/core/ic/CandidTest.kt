package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class CandidTest {
    private fun encode(type: CandidType, value: CandidValue) = CandidEncoder.encode(listOf(type to value)).toHex()

    @Test
    fun fieldNamesHashLikeTheCandidSpecification() {
        assertEquals(5_097_222L, Candid.idHash("foo"))
        assertEquals(4_895_187L, Candid.idHash("bar"))
        assertEquals(97L, Candid.idHash("a"))
    }

    @Test
    fun encodesPrimitives() {
        assertEquals("4449444c0001710568656c6c6f", encode(CandidType.Text, CandidValue.Text("hello")))
        assertEquals("4449444c0001782a00000000000000", encode(CandidType.Nat64, CandidValue.nat(42)))
        assertEquals("4449444c00017b ff".replace(" ", ""), encode(CandidType.Nat8, CandidValue.nat(255)))
        assertEquals("4449444c000179 78563412".replace(" ", ""), encode(CandidType.Nat32, CandidValue.nat(0x12345678)))
        assertEquals("4449444c016d7b010003010203", encode(CandidType.Blob, CandidValue.Blob(byteArrayOf(1, 2, 3))))
        assertEquals("4449444c0000", CandidEncoder.encode(emptyList()).toHex())
    }

    @Test
    fun encodesRecordsInFieldHashOrder() {
        val type = CandidType.Record(listOf("b" to CandidType.Nat8, "a" to CandidType.Nat8))
        val value = CandidValue.record("b" to CandidValue.nat(2), "a" to CandidValue.nat(1))
        assertEquals("4449444c016c02617b627b01000102", encode(type, value))
    }

    @Test
    fun encodesATupleAsARecordOfNumberedFields() {
        // record { text; text }: two fields, 0 and 1, both text (0x71); then "ab" and "c".
        val pair = CandidType.Tuple(listOf(CandidType.Text, CandidType.Text))
        val value = CandidValue.Record(mapOf(0L to CandidValue.Text("ab"), 1L to CandidValue.Text("c")))
        assertEquals("4449444c016c020071017101000261620163", encode(pair, value))
        // vec record { text; text }, empty: the list of headers the app sends with a request for a file.
        assertEquals("4449444c026c02007101716d00010100", encode(CandidType.Vec(pair), CandidValue.Vec(emptyList())))
        assertThrows(CandidException::class.java) { encode(pair, CandidValue.Record(mapOf(0L to CandidValue.Text("ab")))) }
    }

    @Test
    fun readsPastAFunctionTypeButTakesNoFunctionValue() {
        // Types: 0 = func (text) -> (nat8) query, 1 = opt 0, 2 = record { 1 : nat8; 2 : opt func }. As in the registry's
        // HttpResponse, whose streaming strategy names a callback: the table has the type, the value is null.
        val table = "4449444c" + "03" + "6a0171017b0101" + "6e00" + "6c02017b0201"
        val decoded = CandidDecoder.decode((table + "0102" + "2a" + "00").hexToBytes()).single() as CandidValue.Record
        assertEquals(CandidValue.nat(42), decoded.fields[1L])
        assertEquals(CandidValue.Opt(null), decoded.fields[2L])
        // The same record with a function in it: a value the app has no use for.
        assertThrows(CandidException::class.java) { CandidDecoder.decode((table + "0102" + "2a" + "01" + "01" + "00" + "0161").hexToBytes()) }
        // A function type that says it has more arguments than the message has bytes.
        assertThrows(CandidException::class.java) { CandidDecoder.decode("4449444c016a7f".hexToBytes()) }
    }

    @Test
    fun rejectsValuesThatDoNotFit() {
        assertThrows(CandidException::class.java) { encode(CandidType.Nat8, CandidValue.nat(256)) }
        assertThrows(CandidException::class.java) { encode(CandidType.Nat64, CandidValue.Num(BigInteger.ONE.shiftLeft(64))) }
        assertThrows(CandidException::class.java) { encode(CandidType.Nat8, CandidValue.nat(-1)) }
        assertThrows(CandidException::class.java) { encode(CandidType.Text, CandidValue.nat(1)) }
    }

    @Test
    fun decodesWhatItEncodes() {
        val proof = CandidType.Record(
            listOf("circuit_id" to CandidType.Text, "proof" to CandidType.Blob, "public_inputs" to CandidType.Blob),
        )
        val value = CandidValue.record(
            "circuit_id" to CandidValue.Text("request_noaa"),
            "proof" to CandidValue.Blob(ByteArray(40) { it.toByte() }),
            "public_inputs" to CandidValue.Blob(ByteArray(32)),
        )
        val bytes = CandidEncoder.encode(listOf(CandidType.Nat64 to CandidValue.nat(7), CandidType.Vec(proof) to CandidValue.Vec(listOf(value))))
        val decoded = CandidDecoder.decode(bytes)
        assertEquals(CandidValue.nat(7), decoded[0])
        assertEquals(CandidValue.Vec(listOf(value)), decoded[1])
        assertEquals(CandidValue.Text("request_noaa"), ((decoded[1] as CandidValue.Vec).items[0] as CandidValue.Record)["circuit_id"])
    }

    /** `variant { Ok : nat64; Err : text }`, written by hand from the Candid binary format. */
    private fun result(case: String, payload: ByteArray): ByteArray {
        val ok = Candid.idHash("Ok")
        val err = Candid.idHash("Err")
        val fields = listOf(ok to Candid.NAT64, err to Candid.TEXT).sortedBy { it.first }
        val table = byteArrayOf(0x6b, fields.size.toByte()) +
            fields.fold(ByteArray(0)) { a, (id, t) -> a + Leb128.encode(id) + Candid.sleb(t) }
        val index = if (case == "Ok") fields.indexOfFirst { it.first == ok } else fields.indexOfFirst { it.first == err }
        return "DIDL".toByteArray() + byteArrayOf(1) + table + byteArrayOf(1, 0) + byteArrayOf(index.toByte()) + payload
    }

    @Test
    fun decodesAVariantResult() {
        val ok = CandidDecoder.decode(result("Ok", byteArrayOf(9, 0, 0, 0, 0, 0, 0, 0)))[0] as CandidValue.Variant
        assertTrue(ok.isCase("Ok"))
        assertEquals(CandidValue.nat(9), ok.value)
        val err = CandidDecoder.decode(result("Err", byteArrayOf(2, 'n'.code.toByte(), 'o'.code.toByte())))[0] as CandidValue.Variant
        assertTrue(err.isCase("Err"))
        assertEquals(CandidValue.Text("no"), err.value)
    }

    @Test
    fun decodesOptionsAndPrincipals() {
        // (opt principal): table [opt principal], one value: present, principal 0x04 (anonymous).
        val bytes = "DIDL".toByteArray() + byteArrayOf(1, 0x6e, 0x68, 1, 0, 1, 1, 1, 4)
        val opt = CandidDecoder.decode(bytes)[0] as CandidValue.Opt
        assertEquals(Principal.ANONYMOUS, (opt.value as CandidValue.Principal).value)
        val none = CandidDecoder.decode("DIDL".toByteArray() + byteArrayOf(1, 0x6e, 0x68, 1, 0, 0))[0]
        assertEquals(CandidValue.Opt(null), none)
    }

    @Test
    fun rejectsMalformedMessages() {
        val malformed = mapOf(
            "no magic" to "4449444d0000",
            "truncated text" to "4449444c000171056865",
            "text length beyond input" to "4449444c000171ff7f00",
            "vec length beyond input" to "4449444c016d7b0100ffff03",
            "type index out of range" to "4449444c0001050000",
            "float" to "4449444c00017300000000",
            "trailing bytes" to "4449444c00017100ff",
            "forged table count" to "4449444cffff0f00",
        )
        for ((name, hex) in malformed) {
            assertThrows(name, CandidException::class.java) { CandidDecoder.decode(hex.hexToBytes()) }
        }
    }
}
