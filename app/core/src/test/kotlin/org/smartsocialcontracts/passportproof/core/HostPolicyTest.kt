package org.smartsocialcontracts.passportproof.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class HostPolicyTest {
    @Test
    fun acceptsBoundaryHostsOverHttps() {
        assertEquals("icp-api.io", HostPolicy.requireAllowed("https://icp-api.io/api/v4/canister/x/call", false).host)
        assertEquals("icp0.io", HostPolicy.requireAllowed("https://icp0.io/api/v3/canister/x/query", false).host)
        assertEquals("ic0.app", HostPolicy.requireAllowed("https://ic0.app", false).host)
    }

    /**
     * A canister's own host names carry its id where every network on the way can read it (DNS, the TLS server name).
     * The app asks for everything through the API hosts, so no host below them is reachable, the gateway's `raw` ones included.
     */
    @Test
    fun rejectsEveryHostBelowTheApiHosts() {
        for (url in listOf(
            "https://ryjl3-tyaaa-aaaaa-aaaba-cai.raw.icp0.io/files/request_noaa.json",
            "https://ryjl3-tyaaa-aaaaa-aaaba-cai.icp0.io/",
            "https://raw.icp0.io/",
            "https://abc.icp0.io/",
            "https://abc.ic0.app/",
            "https://abc.icp-api.io/",
        )) {
            assertThrows(url, IllegalArgumentException::class.java) { HostPolicy.requireAllowed(url, false) }
        }
    }

    @Test
    fun rejectsOtherHosts() {
        for (url in listOf(
            "https://example.com/",
            "https://icp0.io.evil.example/",
            "https://evilicp0.io/",
            "https://icp-api.io@evil.example/",
            "https://user:pw@icp-api.io/",
            "http://icp-api.io/",
            "ftp://icp-api.io/",
            "https://localhost/",
        )) {
            assertThrows(url, IllegalArgumentException::class.java) { HostPolicy.requireAllowed(url, false) }
        }
    }

    @Test
    fun localReplicaOnlyWhenAsked() {
        assertEquals("localhost", HostPolicy.requireAllowed("http://localhost:4943/", true).host)
        assertEquals("127.0.0.1", HostPolicy.requireAllowed("http://127.0.0.1:4943/", true).host)
        assertThrows(IllegalArgumentException::class.java) { HostPolicy.requireAllowed("http://localhost:4943/", false) }
        assertThrows(IllegalArgumentException::class.java) { HostPolicy.requireAllowed("http://192.168.1.5:4943/", true) }
    }
}
