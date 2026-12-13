package org.smartsocialcontracts.passportproof

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.smartsocialcontracts.passportproof.core.KnownRegistries
import org.smartsocialcontracts.passportproof.core.ic.toHex
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Which build of the app this is: what the Version screen shows and what its button copies, so a report can name the
 * exact build. It is about the app only, never about the phone, its user or a document.
 */
class BuildDetails(
    val version: String,
    val buildNumber: Int,
    /** Empty when the source it was built from had no git history. */
    val commit: String,
    /** The source held changes that are in no commit. */
    val changed: Boolean,
    val committedAt: Long,
    /** Null in a release, where it would change every build of the same commit (R10). */
    val builtAt: Long?,
    val debug: Boolean,
    /** The registries it answers, or null when it takes the one a request names (a debug build on a local replica). */
    val registries: List<String>?,
    /** SHA-256 of the certificate the installed APK is signed with, written as apksigner writes it. */
    val signer: String,
) {
    /** "0.1.0 (2)": the version with the number that tells two builds of it apart. */
    val shortVersion = "$version ($buildNumber)"

    /** Each detail as its name and its value, in the order shown. */
    fun rows(text: (Int) -> String): List<Pair<String, String>> {
        val unknown = text(R.string.version_unknown)
        return listOfNotNull(
            text(R.string.version_title) to version,
            text(R.string.version_build) to buildNumber.toString(),
            text(R.string.version_commit) to (commit.ifEmpty { unknown } + if (changed) "\n" + text(R.string.version_changed) else ""),
            text(R.string.version_committed) to if (commit.isEmpty()) unknown else utc(committedAt),
            builtAt?.let { text(R.string.version_built) to utc(it) },
            text(R.string.version_kind) to text(if (debug) R.string.version_debug else R.string.version_release),
            text(R.string.version_registry) to (registries?.joinToString("\n")?.ifEmpty { text(R.string.version_registry_none) } ?: text(R.string.version_registry_any)),
            text(R.string.version_signer) to signer,
        )
    }

    companion object {
        fun of(context: Context, config: AppConfig) = BuildDetails(
            version = BuildConfig.VERSION_NAME,
            buildNumber = BuildConfig.VERSION_CODE,
            commit = BuildConfig.COMMIT,
            changed = BuildConfig.CHANGED,
            committedAt = BuildConfig.COMMITTED_AT,
            builtAt = BuildConfig.BUILT_AT.takeIf { BuildConfig.DEBUG },
            debug = BuildConfig.DEBUG,
            registries = KnownRegistries.canisterIds.takeUnless { config.allowLocal },
            signer = signer(context),
        )

        /** The text the button copies: what the screen shows, a line for each detail. */
        fun asText(rows: List<Pair<String, String>>) = rows.joinToString("\n") { (name, value) -> "$name: " + value.replace("\n", ", ") }

        /** Seconds since 1970 as a date and time that mean the same to everyone who reads a report. */
        private fun utc(seconds: Long): String =
            SimpleDateFormat("yyyy-MM-dd, HH:mm:ss 'UTC'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(seconds * 1000))

        @Suppress("DEPRECATION") // Before API 28 there is only the older call; the app supports 24.
        private fun signer(context: Context): String {
            val packages = context.packageManager
            val certificates = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                packages.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
            } else {
                packages.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
            }
            return certificates.orEmpty().joinToString("\n") { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).toHex() }
        }
    }
}
