package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.Principal

/** Why a request must not be approved. The screen has a sentence for each, in every language. */
enum class Blocked {
    /** The request sets a bit this version of the app does not know. */
    UNKNOWN_QUESTION,
    EXPIRED,
    /** Already answered, superseded or closed. */
    NOT_OPEN,
}

/**
 * What the consent screen shows (R6). It is built only from the request fetched with a certified call. The screen writes
 * one plain sentence per set bit of [query]. [blocked] is set when the request must not be approved; the screen then
 * offers only to go back.
 */
class Consent(
    val requester: Principal,
    val registry: Principal,
    /** A label the requester chose. It is shown as given and marked as theirs, never trusted. */
    val scope: String,
    val query: Query,
    val expiresAtMs: Long,
    val blocked: Blocked?,
    /** The registry is in test mode: nothing it records is a real verification. Shown prominently. */
    val testRegistry: Boolean,
) {
    companion object {
        fun of(info: RequestInfo, nowMs: Long) = Consent(
            requester = info.requester,
            registry = info.registry,
            scope = info.scope,
            query = info.query,
            expiresAtMs = info.expiresAtNs / 1_000_000L,
            blocked = blocked(info, nowMs),
            testRegistry = info.isTestRegistry,
        )

        private fun blocked(info: RequestInfo, nowMs: Long): Blocked? = when {
            info.query.unknownBits != 0 -> Blocked.UNKNOWN_QUESTION
            info.expiresAtNs / 1_000_000L <= nowMs -> Blocked.EXPIRED
            info.status != "Open" -> Blocked.NOT_OPEN
            else -> null
        }
    }
}
