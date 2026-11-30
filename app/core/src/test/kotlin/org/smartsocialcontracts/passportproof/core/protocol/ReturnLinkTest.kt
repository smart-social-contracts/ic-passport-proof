package org.smartsocialcontracts.passportproof.core.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The app checks a return link itself, with the registry's rules. The registry's own examples are read from
 * canisters/registry/src/return_url.rs, so a rule that changes there fails here until the app follows.
 */
class ReturnLinkTest {
    @Test
    fun theHostIsShownExactlyAsItStandsInTheLink() {
        for ((url, host) in listOf(
            "https://example.com" to "example.com",
            "https://app.example.co.uk:8443/path/to/page" to "app.example.co.uk",
            "https://a-b.example.com?x=1" to "a-b.example.com",
            // A name in another script stays punycode: it is never decoded for the eye.
            "https://xn--bcher-kva.example/" to "xn--bcher-kva.example",
            "https://EXAMPLE.com/Done" to "EXAMPLE.com",
            "https://example.com/path@not-the-host" to "example.com",
        )) {
            val link = ReturnLink.of(url)
            assertEquals(url, host, link?.host)
            assertEquals("the link that is opened is the link that was stored", url, link?.url)
        }
    }

    @Test
    fun whatCouldShowTheUserAnotherHostIsNoLink() {
        for (url in listOf(
            "http://example.com/", "HTTPS://example.com/", "ipp://request?c=x&r=1", "javascript:alert(1)", "", "https://",
            "https://user@example.com/", "https://example.com@evil.example/", "https://evil.example\\@example.com/",
            "https://example.com/#done", "https://exa mple.com/", "https://example.com/\n", "https://b\u00fccher.example/", "https://\u0430pple.example/",
            "https://[::1]/", "https://127.0.0.1/", "https://2130706433/", "https://0x7f.1/", "https://0X7F000001/", "https://1.1/",
            "https://example..com/", "https://-example.com/", "https://exa_mple.com/",
            "https://example.com:/", "https://example.com:0/", "https://example.com:65536/", "https://example.com:+80/", "https://example.com:1:2/",
        )) {
            assertNull(url, ReturnLink.of(url))
        }
    }

    @Test
    fun theLengthLimitIs512Bytes() {
        val atLimit = "https://example.com/".padEnd(ReturnLink.MAX_BYTES, 'a')
        assertNotNull(ReturnLink.of(atLimit))
        assertNull(ReturnLink.of(atLimit + "a"))
        assertNull("a label of 64", ReturnLink.of("https://${"a".repeat(64)}.example.com/"))
        assertNull("a host of 304", ReturnLink.of("https://${List(5) { "a".repeat(60) }.joinToString(".")}/"))
    }

    @Test
    fun theAppAgreesWithEveryExampleOfTheRegistry() {
        val rust = File(requireNotNull(System.getProperty("repo.root")), "canisters/registry/src/return_url.rs").readText()
        val accepted = literals(body(rust, "fn links_to_a_service_are_accepted"))
        // Each refused example is a pair ("link", "reason"): the link is the first literal of its line.
        val refused = body(rust, "fn what_could_show_the_user_another_host_is_refused").lines().mapNotNull { literals(it).firstOrNull() }
        assertTrue("the registry's examples were not found: ${accepted.size} accepted, ${refused.size} refused", accepted.size >= 9 && refused.size >= 40)
        for (url in accepted) assertNotNull("the registry accepts $url", ReturnLink.of(url))
        for (url in refused) assertNull("the registry refuses $url", ReturnLink.of(url))
    }

    /** The list of examples of one Rust test: from its name to the end of its `[...]`. */
    private fun body(rust: String, test: String): String = rust.substringAfter(test).substringAfter("[\n").substringBefore("\n        ] {")

    /** The string literals of Rust source, unescaped: `\\`, `\n`, `\"` and `\u{..}` are the escapes the examples use. */
    private fun literals(rust: String): List<String> = Regex(""""((?:[^"\\]|\\.)*)"""").findAll(rust).map { match ->
        Regex("""\\(u\{([0-9a-fA-F]+)\}|.)""").replace(match.groupValues[1]) { escape ->
            when (val code = escape.groupValues[1]) {
                "n" -> "\n"
                "\\", "\"" -> code
                else -> String(Character.toChars(escape.groupValues[2].toInt(16)))
            }
        }
    }.toList()
}
