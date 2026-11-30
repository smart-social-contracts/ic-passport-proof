package org.smartsocialcontracts.passportproof.core

import java.net.URI

/**
 * The only place that decides which hosts the app may talk to (R2).
 * Every network call goes through [requireAllowed], so a host that is not an IC boundary node cannot be reached
 * even by a code change that forgets the network security config.
 */
object HostPolicy {
    /**
     * The hosts of the IC's API, exactly: no host below them. A canister also has host names of its own under these
     * domains (`<canister id>.icp0.io`, `<canister id>.raw.icp0.io`), which put the canister id into DNS and the TLS
     * server name for every network on the way to read. The app needs none of them: what it wants from a canister,
     * the files it serves included, it asks through the API.
     */
    val boundaryHosts = listOf("icp-api.io", "icp0.io", "ic0.app")

    /** A local replica, for tests. Plain HTTP is accepted only for these. */
    val localHosts = listOf("localhost", "127.0.0.1")

    fun isBoundaryHost(host: String): Boolean = host in boundaryHosts

    fun isLocalHost(host: String): Boolean = host in localHosts

    /** Returns the parsed URI if it is HTTPS to a boundary host, or HTTP/HTTPS to a local host when [allowLocal]. */
    fun requireAllowed(url: String, allowLocal: Boolean): URI {
        val uri = try {
            URI(url)
        } catch (e: java.net.URISyntaxException) {
            throw IllegalArgumentException("Not a valid URL", e)
        }
        val host = uri.host?.lowercase() ?: throw IllegalArgumentException("URL has no host: $url")
        if (uri.userInfo != null) throw IllegalArgumentException("URL must not carry credentials: $url")
        val allowed = when (uri.scheme) {
            "https" -> isBoundaryHost(host) || (allowLocal && isLocalHost(host))
            "http" -> allowLocal && isLocalHost(host)
            else -> false
        }
        require(allowed) { "Host not allowed: $host" }
        return uri
    }
}
