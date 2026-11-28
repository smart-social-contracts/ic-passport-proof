package org.smartsocialcontracts.passportproof.core.ic

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class IcAgentTest {
    private val canister = Principal.fromText("ryjl3-tyaaa-aaaaa-aaaba-cai")
    private val now = 1_700_000_000_000_000_000L

    /** A boundary node that answers with a script and remembers what it was sent. */
    private class FakeNode(val answer: (url: String, body: ByteArray, sent: Int) -> HttpResponse) : HttpTransport {
        val requests = mutableListOf<Pair<String, ByteArray>>()
        override fun post(url: String, body: ByteArray): HttpResponse {
            requests.add(url to body)
            return answer(url, body, requests.size)
        }
    }

    private fun agent(node: HttpTransport, signatureOk: Boolean = true) = IcAgent(
        baseUrl = "https://icp-api.io",
        transport = node,
        verifier = CertificateVerifier(RootKey.MAINNET) { _, _, _ -> signatureOk },
        clock = { now },
        pollIntervalMs = 0,
        pollAttempts = 3,
        sleep = {},
    )

    /** The `content` map of a request, as the node received it. */
    private fun content(body: ByteArray): Map<String, Any> {
        val envelope = CborCodec.decode(body) as Cbor.Map
        assertEquals("only content: a request without a sender signature", 1, envelope.entries.size)
        return (envelope["content"] as Cbor.Map).entries.associate { (k, v) ->
            (k as Cbor.Text).value to when (v) {
                is Cbor.Text -> v.value
                is Cbor.Bytes -> v.value
                is Cbor.UInt -> v.value
                is Cbor.Array -> v.items.map { item -> (item as Cbor.Array).items.map { (it as Cbor.Bytes).value } }
                else -> error("unexpected $v")
            }
        }
    }

    private fun requestIdOf(body: ByteArray) = RequestId.of(content(body))

    @Test
    fun callReturnsTheReplyOfACertifiedResponse() {
        val node = FakeNode { _, body, _ ->
            val certificate = TestCertificates.requestStatus(requestIdOf(body), "replied", reply = "DIDL".toByteArray())
            HttpResponse(200, TestCertificates.callResponse(certificate))
        }
        val reply = agent(node).call(canister, "request_info", byteArrayOf(1, 2))
        assertArrayEquals("DIDL".toByteArray(), reply)

        val (url, body) = node.requests.single()
        assertEquals("https://icp-api.io/api/v4/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/call", url)
        val sent = content(body)
        assertEquals("call", sent["request_type"])
        assertArrayEquals(byteArrayOf(4), sent["sender"] as ByteArray)
        assertArrayEquals(canister.bytes, sent["canister_id"] as ByteArray)
        assertEquals("request_info", sent["method_name"])
        assertArrayEquals(byteArrayOf(1, 2), sent["arg"] as ByteArray)
        assertTrue("expires in the future, within five minutes", (sent["ingress_expiry"] as Long) in (now + 1)..(now + 300_000_000_000L))
        assertEquals(16, (sent["nonce"] as ByteArray).size)
    }

    @Test
    fun noncesDiffer() {
        val node = FakeNode { _, body, _ ->
            HttpResponse(200, TestCertificates.callResponse(TestCertificates.requestStatus(requestIdOf(body), "replied", reply = ByteArray(0))))
        }
        val agent = agent(node)
        agent.call(canister, "m", ByteArray(0))
        agent.call(canister, "m", ByteArray(0))
        val (a, b) = node.requests.map { (it.second).let(::content)["nonce"] as ByteArray }
        assertTrue(!a.contentEquals(b))
    }

    @Test
    fun fallsBackToV3WhenTheNodeHasNoV4Endpoint() {
        val node = FakeNode { url, body, _ ->
            if ("/api/v4/" in url) HttpResponse(404, ByteArray(0))
            else HttpResponse(200, TestCertificates.callResponse(TestCertificates.requestStatus(requestIdOf(body), "replied", reply = byteArrayOf(5))))
        }
        assertArrayEquals(byteArrayOf(5), agent(node).call(canister, "m", ByteArray(0)))
        assertEquals(listOf("v4", "v3"), node.requests.map { it.first.substringAfter("/api/").substringBefore("/") })
    }

    @Test
    fun pollsReadStateAfterA202() {
        var requestId = ByteArray(0)
        val node = FakeNode { url, body, sent ->
            when {
                url.endsWith("/call") -> { requestId = requestIdOf(body); HttpResponse(202, ByteArray(0)) }
                sent == 2 -> HttpResponse(200, TestCertificates.readStateResponse(TestCertificates.requestStatus(requestId, "processing")))
                else -> HttpResponse(200, TestCertificates.readStateResponse(TestCertificates.requestStatus(requestId, "replied", reply = byteArrayOf(7))))
            }
        }
        assertArrayEquals(byteArrayOf(7), agent(node).call(canister, "m", ByteArray(0)))
        val readState = node.requests.last()
        assertTrue(readState.first.endsWith("/read_state"))
        val paths = (CborCodec.decode(readState.second) as Cbor.Map).let { (it["content"] as Cbor.Map)["paths"] as Cbor.Array }
        assertEquals(Cbor.Bytes("request_status".toByteArray()), ((paths.items[0] as Cbor.Array).items[0]))
        assertEquals(Cbor.Bytes(requestId), ((paths.items[0] as Cbor.Array).items[1]))
    }

    @Test
    fun givesUpWhenTheCallNeverFinishes() {
        var requestId = ByteArray(0)
        val node = FakeNode { url, body, _ ->
            if (url.endsWith("/call")) {
                requestId = requestIdOf(body)
                HttpResponse(202, ByteArray(0))
            } else {
                HttpResponse(200, TestCertificates.readStateResponse(TestCertificates.requestStatus(requestId, "processing")))
            }
        }
        assertThrows(IOException::class.java) { agent(node).call(canister, "m", ByteArray(0)) }
        assertEquals("one call and three polls", 4, node.requests.size)
    }

    @Test
    fun aReplyForAnotherRequestIsNotAccepted() {
        val node = FakeNode { _, _, _ ->
            val other = TestCertificates.requestStatus(ByteArray(32) { 9 }, "replied", reply = "forged".toByteArray())
            HttpResponse(200, TestCertificates.callResponse(other))
        }
        // The replayed certificate is valid, but it answers a different request, so it is ignored and the call times out.
        assertThrows(IOException::class.java) { agent(node).call(canister, "m", ByteArray(0)) }
    }

    @Test
    fun aCertificateWithABadSignatureIsRejected() {
        val node = FakeNode { _, body, _ ->
            HttpResponse(200, TestCertificates.callResponse(TestCertificates.requestStatus(requestIdOf(body), "replied", reply = "forged".toByteArray())))
        }
        assertThrows(CertificateException::class.java) { agent(node, signatureOk = false).call(canister, "m", ByteArray(0)) }
    }

    @Test
    fun reportsRejections() {
        val rejected = FakeNode { _, body, _ ->
            HttpResponse(200, TestCertificates.callResponse(TestCertificates.requestStatus(requestIdOf(body), "rejected", rejectCode = 4, rejectMessage = "boom")))
        }
        val e = assertThrows(IcRejectedException::class.java) { agent(rejected).call(canister, "m", ByteArray(0)) }
        assertEquals(4L, e.code)
        assertTrue(e.message!!.contains("boom"))

        val early = FakeNode { _, _, _ ->
            val body = Cbor.Map(
                listOf(
                    Cbor.Text("status") to Cbor.Text("non_replicated_rejection"),
                    Cbor.Text("reject_code") to Cbor.UInt(3),
                    Cbor.Text("reject_message") to Cbor.Text("no such method"),
                ),
            )
            HttpResponse(200, CborCodec.encode(body))
        }
        assertEquals(3L, assertThrows(IcRejectedException::class.java) { agent(early).call(canister, "m", ByteArray(0)) }.code)
    }

    @Test
    fun serverErrorsAreIoErrors() {
        assertThrows(IOException::class.java) { agent(FakeNode { _, _, _ -> HttpResponse(503, ByteArray(0)) }).call(canister, "m", ByteArray(0)) }
        assertThrows(IcProtocolException::class.java) { agent(FakeNode { _, _, _ -> HttpResponse(200, byteArrayOf(0x1f)) }).call(canister, "m", ByteArray(0)) }
    }

    @Test
    fun queryReturnsTheReplyArgument() {
        val node = FakeNode { _, _, _ ->
            val reply = Cbor.Map(listOf(Cbor.Text("arg") to Cbor.Bytes(byteArrayOf(1, 2, 3))))
            HttpResponse(200, CborCodec.encode(Cbor.Map(listOf(Cbor.Text("status") to Cbor.Text("replied"), Cbor.Text("reply") to reply))))
        }
        assertArrayEquals(byteArrayOf(1, 2, 3), agent(node).query(canister, "leaves", ByteArray(0)))
        val (url, body) = node.requests.single()
        assertEquals("https://icp-api.io/api/v3/canister/ryjl3-tyaaa-aaaaa-aaaba-cai/query", url)
        assertEquals("query", content(body)["request_type"])
    }

    @Test
    fun queryRejectionsAreReported() {
        val node = FakeNode { _, _, _ ->
            HttpResponse(200, CborCodec.encode(Cbor.Map(listOf(Cbor.Text("status") to Cbor.Text("rejected"), Cbor.Text("reject_code") to Cbor.UInt(5)))))
        }
        assertEquals(5L, assertThrows(IcRejectedException::class.java) { agent(node).query(canister, "m", ByteArray(0)) }.code)
    }
}
