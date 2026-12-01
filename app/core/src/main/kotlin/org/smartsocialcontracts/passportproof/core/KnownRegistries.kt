package org.smartsocialcontracts.passportproof.core

/**
 * The registry canisters this build answers requests for, as principal text. A fork lists its own registry here and
 * nothing else; see app/README.md, "Your own registry". The list is part of the source, so every build of a tag is
 * the same. With the list empty the app says that no registry is configured.
 * A debug build started against a local replica (AppConfig) accepts the registry named in the link instead.
 */
object KnownRegistries {
    val canisterIds: List<String> = listOf(
        // The registry on the IC mainnet, deployed 30 Nov 2026; its only controller is the maintainer's hardware key
        // (docs/STATUS.md, "On the IC mainnet").
        "p7rgz-myaaa-aaaac-qhraa-cai",
    )
}
