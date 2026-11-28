package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.Principal

/** Which request on which registry canister: `ipp://request?c=<canister id>&r=<request id>` (protocol section 9). */
class RequestRef(val canister: Principal, val requestId: Long) {
    companion object {
        /** Parses a link typed, pasted or opened by the system. Returns null if it is not a valid request link. */
        fun parse(text: String): RequestRef? {
            val link = text.trim()
            val prefix = "ipp://request?"
            if (!link.startsWith(prefix)) return null
            val params = link.removePrefix(prefix).split("&").mapNotNull {
                val i = it.indexOf('=')
                if (i < 0) null else it.substring(0, i) to it.substring(i + 1)
            }.toMap()
            val canister = try {
                Principal.fromText(params["c"] ?: return null)
            } catch (e: IllegalArgumentException) {
                return null
            }
            val id = params["r"]?.takeIf { it.length in 1..19 && it.all(Char::isDigit) }?.toLongOrNull() ?: return null
            return RequestRef(canister, id)
        }
    }
}
