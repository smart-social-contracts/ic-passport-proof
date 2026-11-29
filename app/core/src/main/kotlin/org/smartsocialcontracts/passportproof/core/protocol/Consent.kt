package org.smartsocialcontracts.passportproof.core.protocol

import org.smartsocialcontracts.passportproof.core.ic.Principal

/**
 * What the consent screen says, in plain words (R6). It is built only from the request fetched with a certified call.
 * [blockedReason] is set when the request must not be approved; the screen then offers only to go back.
 */
class Consent(
    val requester: Principal,
    val registry: Principal,
    /** A label the requester chose. It is shown as given and marked as theirs, never trusted. */
    val scope: String,
    val asks: List<String>,
    val alwaysShared: String,
    val neverShared: String,
    val expiresAtMs: Long,
    val blockedReason: String?,
    /** The registry is in test mode: nothing it records is a real verification. Shown prominently. */
    val testRegistry: Boolean,
) {
    companion object {
        fun of(info: RequestInfo, nowMs: Long): Consent {
            val query = info.query
            val asks = buildList {
                if (query.nationality) add("Your nationality: the three-letter country code of your passport.")
                if (query.ageAtLeast) add("That you are at least ${query.minAge} years old. Your date of birth is not shared.")
                if (query.notExpired) add("That your passport has not expired. The expiry date is not shared.")
                if (query.requiresChipAuth) {
                    add("That your passport's chip was physically present for this request. If your document cannot show this, the request cannot be answered.")
                }
            }
            return Consent(
                requester = info.requester,
                registry = info.registry,
                scope = info.scope,
                asks = asks,
                alwaysShared = "A one-time identifier for this requester, so that each passport counts once for them. " +
                    "It is the same whenever you answer this requester, and it cannot be linked to your identifiers at other requesters.",
                neverShared = "Never shared: your name, document number, photo, date of birth, expiry date or any other chip data.",
                expiresAtMs = info.expiresAtNs / 1_000_000L,
                blockedReason = blockedReason(info, nowMs),
                testRegistry = info.isTestRegistry,
            )
        }

        private fun blockedReason(info: RequestInfo, nowMs: Long): String? = when {
            info.query.unknownBits != 0 ->
                "This request asks for something this version of the app does not know. Update the app before answering it."
            info.expiresAtNs / 1_000_000L <= nowMs -> "This request has expired. Ask the requester for a new one."
            info.status != "Open" -> "This request has already been answered or closed."
            else -> null
        }
    }
}
