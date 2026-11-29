package org.smartsocialcontracts.passportproof.core.ic

import org.smartsocialcontracts.passportproof.core.HostPolicy
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * The only class in the app that opens a network connection (R2). It refuses any host that [HostPolicy] does not
 * allow, does not follow redirects (a redirect could lead to another host), and sends no cookies or identifiers.
 */
class IcHttpTransport(
    private val allowLocal: Boolean,
    private val timeoutMs: Int = 30_000,
    private val maxResponseBytes: Int = 8 * 1024 * 1024,
) : HttpTransport {
    override fun post(url: String, body: ByteArray): HttpResponse {
        val uri = HostPolicy.requireAllowed(url, allowLocal)
        val connection = URL(uri.toString()).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.doOutput = true
            connection.useCaches = false
            connection.setRequestProperty("Content-Type", "application/cbor")
            connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            return HttpResponse(status, stream?.use { readLimited(it) } ?: ByteArray(0))
        } finally {
            connection.disconnect()
        }
    }

    private fun readLimited(stream: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) return out.toByteArray()
            out.write(buffer, 0, n)
            if (out.size() > maxResponseBytes) throw IOException("Response is larger than $maxResponseBytes bytes")
        }
    }
}
