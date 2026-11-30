package org.smartsocialcontracts.passportproof.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.smartsocialcontracts.passportproof.core.HostPolicy
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** R2: the app talks to IC boundary nodes only. These tests fail on any other host in code or configuration. */
class NetworkPolicyTest {
    private val xmlNamespaceHosts = setOf("schemas.android.com")
    private val urlHost = Regex("""(?i)\b(?:https?|wss?|ftp)://([^/\s"'<>:?#@]+)""")

    @Test
    fun shippedFilesNameOnlyBoundaryOrLocalHosts() {
        val offenders = Project.shippedFiles()
            .filter { it.extension in setOf("kt", "java", "xml", "pro", "json", "txt", "properties", "cfg", "html") }
            .flatMap { file ->
                urlHost.findAll(file.readText()).map { it.groupValues[1].lowercase() to file }.toList()
            }
            .filterNot { (host, _) -> host in xmlNamespaceHosts || HostPolicy.isBoundaryHost(host) || HostPolicy.isLocalHost(host) }
        assertTrue("Hosts outside the IC boundary nodes: ${offenders.map { it.first to it.second.name }}", offenders.isEmpty())
    }

    @Test
    fun releaseNetworkConfigAllowsOnlyBoundaryHostsOverHttps() {
        val config = domainConfigs(File(Project.appDir, "android/src/main/res/xml/network_security_config.xml"))
        val domains = config.flatMap { it.domains }
        assertEquals(HostPolicy.boundaryHosts.sorted(), domains.sorted())
        assertTrue("A host below an API host in the release config", config.none { it.withSubdomains })
        assertTrue("Cleartext in the release config", config.none { it.cleartext })
        assertTrue("base-config must forbid cleartext", baseCleartext(File(Project.appDir, "android/src/main/res/xml/network_security_config.xml")) == false)
    }

    @Test
    fun debugNetworkConfigAddsOnlyLocalHostsForCleartext() {
        val config = domainConfigs(File(Project.appDir, "android/src/debug/res/xml/network_security_config.xml"))
        val cleartextDomains = config.filter { it.cleartext }.flatMap { it.domains }
        assertEquals(HostPolicy.localHosts.sorted(), cleartextDomains.sorted())
        val tlsDomains = config.filterNot { it.cleartext }.flatMap { it.domains }
        assertEquals(HostPolicy.boundaryHosts.sorted(), tlsDomains.sorted())
        assertTrue("A host below a listed host in the debug config", config.none { it.withSubdomains })
    }

    @Test
    fun onlyTheIcTransportOpensConnections() {
        // Every connection must go through HostPolicy, and the transport is the one file that does so.
        val entryPoints = Regex("""\b(openConnection|Socket\(|HttpClient|HttpsURLConnection|WebView|DatagramSocket)""")
        val allowed = setOf("IcHttpTransport.kt")
        val offenders = Project.shippedFiles()
            .filter { it.extension in setOf("kt", "java") && it.name !in allowed && entryPoints.containsMatchIn(it.readText()) }
        assertTrue("Network entry points outside IcHttpTransport: ${offenders.map { it.name }}", offenders.isEmpty())
    }

    private class DomainConfig(val cleartext: Boolean, val domains: List<String>, val withSubdomains: Boolean)

    private fun parse(file: File) = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).documentElement

    private fun domainConfigs(file: File): List<DomainConfig> {
        val root = parse(file)
        val nodes = root.getElementsByTagName("domain-config")
        return (0 until nodes.length).map { i ->
            val node = nodes.item(i) as org.w3c.dom.Element
            val domains = node.getElementsByTagName("domain")
            DomainConfig(
                cleartext = node.getAttribute("cleartextTrafficPermitted") == "true",
                domains = (0 until domains.length).map { domains.item(it).textContent.trim() },
                withSubdomains = (0 until domains.length).any { (domains.item(it) as org.w3c.dom.Element).getAttribute("includeSubdomains") != "false" },
            )
        }
    }

    private fun baseCleartext(file: File): Boolean? =
        (parse(file).getElementsByTagName("base-config").item(0) as? org.w3c.dom.Element)
            ?.getAttribute("cleartextTrafficPermitted")?.let { it == "true" }
}
