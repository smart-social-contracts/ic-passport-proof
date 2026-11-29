package org.smartsocialcontracts.passportproof.core.ic

import java.io.IOException
import java.security.SecureRandom

/** The canister (or the system) rejected the call. */
class IcRejectedException(val code: Long, message: String, val errorCode: String? = null) : Exception("Rejected ($code): $message")

/** The boundary node's answer was not what the protocol allows, or its certificate did not verify. */
class IcProtocolException(message: String) : Exception(message)

/** The two ways to call a canister, so that the registry client can be tested without a network. */
interface CanisterCalls {
    /** A certified (replicated) call: the reply is the subnet's, whatever the boundary node says. */
    fun call(canister: Principal, method: String, arg: ByteArray): ByteArray

    /** An uncertified query, for data that something else pins. */
    fun query(canister: Principal, method: String, arg: ByteArray): ByteArray
}

/**
 * A minimal IC client for anonymous callers: update calls with a verified certificate, and plain queries.
 * Update calls use the synchronous endpoint (v4, falling back to v3), then poll `read_state` if the node answers 202.
 *
 * Use [call] for anything the app shows the user or acts on: a replicated call is answered by the subnet and its
 * certificate is checked against the root key, so a boundary node cannot change it. [query] is not certified; use it
 * only for data the proof itself pins, where a wrong answer makes the proof fail.
 */
class IcAgent(
    private val baseUrl: String,
    private val transport: HttpTransport,
    private val verifier: CertificateVerifier,
    private val clock: () -> Long = { System.currentTimeMillis() * 1_000_000L },
    private val random: SecureRandom = SecureRandom(),
    private val pollIntervalMs: Long = 500,
    private val pollAttempts: Int = 60,
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
) : CanisterCalls {
    /** A certified (replicated) call. Returns the reply bytes, or throws [IcRejectedException]. */
    override fun call(canister: Principal, method: String, arg: ByteArray): ByteArray {
        val content = content("call", canister, method, arg)
        val requestId = RequestId.of(content)
        var certificate = submitCall(canister, envelope(content))
        for (attempt in 0..pollAttempts) {
            if (certificate != null) {
                replyFrom(verifier.verify(certificate, canister).tree, requestId)?.let { return it }
            }
            if (attempt < pollAttempts) {
                sleep(pollIntervalMs)
                certificate = readRequestStatus(canister, requestId)
            }
        }
        throw IOException("The call did not finish in time")
    }

    /** An uncertified query. */
    override fun query(canister: Principal, method: String, arg: ByteArray): ByteArray {
        val body = envelope(content("query", canister, method, arg))
        val response = postWithFallback(listOf("v3", "v2").map { "$baseUrl/api/$it/canister/${canister.toText()}/query" }, body)
        val map = decodeMap(response.body)
        return when ((map["status"] as? Cbor.Text)?.value) {
            "replied" -> ((map["reply"] as? Cbor.Map)?.get("arg") as? Cbor.Bytes)?.value ?: throw IcProtocolException("Query reply has no arg")
            "rejected" -> throw rejection(map)
            else -> throw IcProtocolException("Unexpected query status")
        }
    }

    /** Sends the call. Returns the certificate if the node already has a terminal state, or null if it answered 202. */
    private fun submitCall(canister: Principal, body: ByteArray): ByteArray? {
        val response = postWithFallback(listOf("v4", "v3").map { "$baseUrl/api/$it/canister/${canister.toText()}/call" }, body, acceptEmpty = true)
        if (response.status == 202) return null
        val map = decodeMap(response.body)
        return when ((map["status"] as? Cbor.Text)?.value) {
            "replied" -> (map["certificate"] as? Cbor.Bytes)?.value ?: throw IcProtocolException("Call response has no certificate")
            "non_replicated_rejection" -> throw rejection(map)
            else -> throw IcProtocolException("Unexpected call status")
        }
    }

    private fun readRequestStatus(canister: Principal, requestId: ByteArray): ByteArray {
        val path = Cbor.Array(listOf(Cbor.Bytes("request_status".toByteArray()), Cbor.Bytes(requestId)))
        val content = Cbor.Map(
            listOf(
                Cbor.Text("request_type") to Cbor.Text("read_state"),
                Cbor.Text("sender") to Cbor.Bytes(Principal.ANONYMOUS.bytes),
                Cbor.Text("paths") to Cbor.Array(listOf(path)),
                Cbor.Text("ingress_expiry") to Cbor.UInt(clock() + INGRESS_EXPIRY_NS),
            ),
        )
        val body = CborCodec.encode(Cbor.Map(listOf(Cbor.Text("content") to content)))
        val response = postWithFallback(listOf("v3", "v2").map { "$baseUrl/api/$it/canister/${canister.toText()}/read_state" }, body)
        return (decodeMap(response.body)["certificate"] as? Cbor.Bytes)?.value
            ?: throw IcProtocolException("read_state response has no certificate")
    }

    /** The reply of a finished call, null while it is still running, or an exception if it was rejected. */
    private fun replyFrom(tree: HashTree, requestId: ByteArray): ByteArray? {
        fun leaf(name: String) = tree.lookup(listOf("request_status".toByteArray(), requestId, name.toByteArray()))
        return when (leaf("status")?.toString(Charsets.UTF_8)) {
            "replied" -> leaf("reply") ?: throw IcProtocolException("Replied call has no reply")
            "rejected" -> throw IcRejectedException(
                leaf("reject_code")?.let { Leb128.decode(it).toLong() } ?: 0,
                leaf("reject_message")?.toString(Charsets.UTF_8) ?: "",
                leaf("error_code")?.toString(Charsets.UTF_8),
            )
            "done" -> throw IcProtocolException("The reply is no longer available")
            else -> null
        }
    }

    private fun content(type: String, canister: Principal, method: String, arg: ByteArray): Map<String, Any> = mapOf(
        "request_type" to type,
        "sender" to Principal.ANONYMOUS.bytes,
        "canister_id" to canister.bytes,
        "method_name" to method,
        "arg" to arg,
        "ingress_expiry" to clock() + INGRESS_EXPIRY_NS,
        "nonce" to ByteArray(16).also(random::nextBytes),
    )

    private fun envelope(content: Map<String, Any>): ByteArray {
        val entries = content.map { (name, value) ->
            Cbor.Text(name) to when (value) {
                is String -> Cbor.Text(value)
                is ByteArray -> Cbor.Bytes(value)
                is Long -> Cbor.UInt(value)
                else -> throw IllegalArgumentException("Cannot encode ${value::class.simpleName}")
            }
        }
        return CborCodec.encode(Cbor.Map(listOf(Cbor.Text("content") to Cbor.Map(entries))))
    }

    /** Tries each URL in turn and moves on only when the node does not know the endpoint (404). */
    private fun postWithFallback(urls: List<String>, body: ByteArray, acceptEmpty: Boolean = false): HttpResponse {
        var last: HttpResponse? = null
        for (url in urls) {
            val response = transport.post(url, body)
            last = response
            if (response.status == 404) continue
            if (response.status == 200 || (acceptEmpty && response.status == 202)) return response
            throw IOException("Boundary node answered HTTP ${response.status}")
        }
        throw IOException("Boundary node answered HTTP ${last?.status}")
    }

    private fun decodeMap(body: ByteArray): Cbor.Map = try {
        CborCodec.decode(body) as? Cbor.Map ?: throw IcProtocolException("Response is not a CBOR map")
    } catch (e: CborException) {
        throw IcProtocolException("Response is not valid CBOR: ${e.message}")
    }

    private fun rejection(map: Cbor.Map) = IcRejectedException(
        (map["reject_code"] as? Cbor.UInt)?.value ?: 0,
        (map["reject_message"] as? Cbor.Text)?.value ?: "",
        (map["error_code"] as? Cbor.Text)?.value,
    )

    private companion object {
        /** Requests are valid for four minutes; the IC accepts up to five. */
        const val INGRESS_EXPIRY_NS = 240_000_000_000L
    }
}
