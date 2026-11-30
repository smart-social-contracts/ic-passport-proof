package org.smartsocialcontracts.passportproof.core.protocol

import java.math.BigInteger

/**
 * A request's return link (protocol section 8, "The return link"): where the requester would like the user sent after an
 * answer. The registry only stores it: no proof depends on it and nothing vouches for it. So the app checks it again
 * itself, with the registry's rules (canisters/registry/src/return_url.rs), which leave no room for two readers to see
 * different hosts in one link. It shows [host] exactly as it stands in the link: ASCII, and a name in another script stays
 * punycode (`xn--...`), so that a look-alike letter cannot pass for another one. It opens [url] only after a verified
 * answer, and only when the user taps.
 */
class ReturnLink private constructor(val url: String, val host: String) {
    companion object {
        const val MAX_BYTES = 512
        private const val MAX_HOST_BYTES = 253
        private const val MAX_LABEL_BYTES = 63
        private const val SCHEME = "https://"
        private val PORTS = BigInteger.ONE..BigInteger.valueOf(65535)

        /** The link, if [url] passes every rule. One that fails any is not a link the app shows or opens. */
        fun of(url: String): ReturnLink? {
            // Printable ASCII only, so from here on a character is a byte.
            if (url.length > MAX_BYTES || !url.all { it in '!'..'~' }) return null
            if (!url.startsWith(SCHEME) || '\\' in url || '#' in url) return null
            val authority = url.removePrefix(SCHEME).substringBefore('/').substringBefore('?')
            // A user name would put another name in front of the real host, where the eye takes it for the host.
            if ('@' in authority) return null
            val host = authority.substringBefore(':')
            val portGiven = ':' in authority
            if (!isDnsName(host) || (portGiven && !isPort(authority.substringAfter(':')))) return null
            return ReturnLink(url, host)
        }

        /**
         * Labels of letters, digits and hyphens, and not an IP address: a browser reads a host whose last label is a
         * number as one (`2130706433`, `0x7f.1` and `1.1` are 127.0.0.1 and 1.0.0.1), however it is written.
         */
        private fun isDnsName(host: String): Boolean {
            val labels = host.split('.')
            val wellFormed = host.length <= MAX_HOST_BYTES && labels.all { label ->
                label.length in 1..MAX_LABEL_BYTES && label.all { it.isAsciiLetterOrDigit() || it == '-' } && !label.startsWith('-') && !label.endsWith('-')
            }
            val last = labels.last()
            return wellFormed && !last.all { it in '0'..'9' } && !last.startsWith("0x", ignoreCase = true)
        }

        private fun isPort(port: String) = port.isNotEmpty() && port.all { it in '0'..'9' } && BigInteger(port) in PORTS

        private fun Char.isAsciiLetterOrDigit() = this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'
    }
}
