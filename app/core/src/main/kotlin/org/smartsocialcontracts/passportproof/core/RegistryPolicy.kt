package org.smartsocialcontracts.passportproof.core

import org.smartsocialcontracts.passportproof.core.ic.Principal

/** Why the app does not answer a request's registry. The screen has a sentence for each, in every language. */
enum class RegistryRefusal {
    /** This build lists no registry at all. */
    NONE_CONFIGURED,

    /** The request is for a registry this build does not list. */
    NOT_LISTED,
}

/**
 * Which registries the app answers requests for. A request link names a registry canister, and the app would prove a
 * passport fact to whichever one it names, so a link from anyone must not be enough: the registry has to be in the
 * committed [KnownRegistries] list. [anyRegistry] is for a debug build that was pointed at a local replica, where the
 * registry's id is made on the spot.
 */
class RegistryPolicy(private val known: List<Principal> = KnownRegistries.canisterIds.map(Principal::fromText)) {
    /** Null if the app answers requests of [canister]; otherwise why not. */
    fun refusal(canister: Principal, anyRegistry: Boolean): RegistryRefusal? = when {
        anyRegistry || canister in known -> null
        known.isEmpty() -> RegistryRefusal.NONE_CONFIGURED
        else -> RegistryRefusal.NOT_LISTED
    }
}
