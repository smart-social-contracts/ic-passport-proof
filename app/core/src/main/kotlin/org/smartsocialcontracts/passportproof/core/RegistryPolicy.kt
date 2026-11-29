package org.smartsocialcontracts.passportproof.core

import org.smartsocialcontracts.passportproof.core.ic.Principal

/**
 * Which registries the app answers requests for. A request link names a registry canister, and the app would prove a
 * passport fact to whichever one it names, so a link from anyone must not be enough: the registry has to be in the
 * committed [KnownRegistries] list. [anyRegistry] is for a debug build that was pointed at a local replica, where the
 * registry's id is made on the spot.
 */
class RegistryPolicy(private val known: List<Principal> = KnownRegistries.canisterIds.map(Principal::fromText)) {
    /** Null if the app answers requests of [canister]; otherwise what to tell the user. */
    fun refusal(canister: Principal, anyRegistry: Boolean): String? = when {
        anyRegistry || canister in known -> null
        known.isEmpty() -> "No registry is configured in this version of the app, so it cannot answer any request yet. Nothing was sent."
        else -> "This request is for the registry ${canister.toText()}, which this version of the app does not use. Nothing was sent."
    }
}
