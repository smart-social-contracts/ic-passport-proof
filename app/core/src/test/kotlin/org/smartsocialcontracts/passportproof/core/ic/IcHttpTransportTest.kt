package org.smartsocialcontracts.passportproof.core.ic

import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress

class IcHttpTransportTest {
    private lateinit var server: HttpServer
    private var received: Pair<String?, ByteArray>? = null
    private val base get() = "http://127.0.0.1:${server.address.port}"

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        server.createContext("/echo") { exchange ->
            received = exchange.requestHeaders.getFirst("Content-Type") to exchange.requestBody.readBytes()
            exchange.sendResponseHeaders(200, 3)
            exchange.responseBody.use { it.write(byteArrayOf(1, 2, 3)) }
        }
        server.createContext("/redirect") { exchange ->
            exchange.responseHeaders.add("Location", "https://example.com/")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/big") { exchange ->
            exchange.sendResponseHeaders(200, 2000)
            exchange.responseBody.use { it.write(ByteArray(2000)) }
        }
        server.createContext("/fail") { exchange ->
            exchange.sendResponseHeaders(503, -1)
            exchange.close()
        }
        server.start()
    }

    @After
    fun stop() = server.stop(0)

    @Test
    fun postsCborAndReturnsTheBody() {
        val response = IcHttpTransport(allowLocal = true).post("$base/echo", byteArrayOf(9, 8))
        assertEquals(200, response.status)
        assertArrayEquals(byteArrayOf(1, 2, 3), response.body)
        assertEquals("application/cbor", received!!.first)
        assertArrayEquals(byteArrayOf(9, 8), received!!.second)
    }

    @Test
    fun reportsErrorStatusesWithoutThrowing() {
        assertEquals(503, IcHttpTransport(allowLocal = true).post("$base/fail", ByteArray(0)).status)
    }

    @Test
    fun doesNotFollowRedirectsToAnotherHost() {
        assertEquals(302, IcHttpTransport(allowLocal = true).post("$base/redirect", ByteArray(0)).status)
    }

    @Test
    fun refusesHostsOutsideThePolicy() {
        val transport = IcHttpTransport(allowLocal = false)
        assertThrows(IllegalArgumentException::class.java) { transport.post("$base/echo", ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { transport.post("https://example.com/", ByteArray(0)) }
    }

    @Test
    fun refusesResponsesLargerThanTheLimit() {
        assertThrows(IOException::class.java) { IcHttpTransport(allowLocal = true, maxResponseBytes = 1000).post("$base/big", ByteArray(0)) }
    }
}
