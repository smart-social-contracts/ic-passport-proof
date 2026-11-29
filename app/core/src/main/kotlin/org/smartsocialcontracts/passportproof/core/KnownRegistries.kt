package org.smartsocialcontracts.passportproof.core

/**
 * The registry canisters this build answers requests for, as principal text. A fork lists its own registry here and
 * nothing else; see app/README.md, "Your own registry". The list is part of the source, so every build of a tag is
 * the same. It is empty until a registry is deployed to the IC: the app then says that none is configured.
 * A debug build started against a local replica (AppConfig) accepts the registry named in the link instead.
 */
object KnownRegistries {
    val canisterIds: List<String> = listOf(
        // "aaaaa-aaaaa-aaaaa-aaaaa-cai",
    )
}
