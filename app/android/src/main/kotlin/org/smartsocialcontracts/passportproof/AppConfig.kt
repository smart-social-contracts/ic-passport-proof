package org.smartsocialcontracts.passportproof

import android.content.Intent
import android.content.pm.ApplicationInfo
import org.smartsocialcontracts.passportproof.core.ic.RootKey
import org.smartsocialcontracts.passportproof.core.ic.hexToBytes

/**
 * Where the app talks to: IC mainnet, unless a debug build is told to use a local replica. [allowLocal] is true only
 * then, and it also lets a request link name any registry: on a local replica the registry's id is made on the spot,
 * so it cannot be in the committed list ([org.smartsocialcontracts.passportproof.core.KnownRegistries]).
 */
class AppConfig(val baseUrl: String, val rootKey: ByteArray, val allowLocal: Boolean) {
    companion object {
        const val MAINNET_URL = "https://icp-api.io"
        const val EXTRA_HOST = "ic_host"
        const val EXTRA_ROOT_KEY = "ic_root_key"

        /**
         * Release builds always use mainnet. A debuggable build may be started with intent extras
         * `ic_host` (for example `http://localhost:4943`) and `ic_root_key` (the replica's DER root key, hex), so tests
         * can run against a local replica. Nothing else can change the host or the root key.
         */
        fun from(appInfo: ApplicationInfo, intent: Intent?): AppConfig {
            val debuggable = appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
            val host = intent?.getStringExtra(EXTRA_HOST)
            val key = intent?.getStringExtra(EXTRA_ROOT_KEY)
            if (!debuggable || host == null || key == null) return AppConfig(MAINNET_URL, RootKey.MAINNET, allowLocal = false)
            return AppConfig(host.trimEnd('/'), key.hexToBytes(), allowLocal = true)
        }
    }
}
