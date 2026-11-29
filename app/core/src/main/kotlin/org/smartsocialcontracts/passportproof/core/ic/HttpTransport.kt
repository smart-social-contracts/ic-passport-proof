package org.smartsocialcontracts.passportproof.core.ic

import java.io.IOException

class HttpResponse(val status: Int, val body: ByteArray)

/** Sends one POST. The IC client depends on this interface so tests can answer without a network. */
interface HttpTransport {
    @Throws(IOException::class)
    fun post(url: String, body: ByteArray): HttpResponse
}
