package org.smartsocialcontracts.passportproof.policy

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** R2, R3, R12, R13: no telemetry or Google dependencies, no AndroidX, exact versions, verified downloads. */
class SupplyChainPolicyTest {
    private val forbiddenPrefixes = listOf(
        // R3: no Google services.
        "com.google.android.gms", "com.google.firebase", "com.google.mlkit", "com.google.android.play",
        "com.google.android.datatransport", "com.google.android.libraries",
        // R2: no analytics, crash reporting or install referrer.
        "com.android.installreferrer", "io.sentry", "com.bugsnag", "ch.acra", "org.acra", "com.crashlytics",
        "io.fabric", "com.microsoft.appcenter", "com.amplitude", "com.mixpanel", "com.segment", "com.flurry",
        "com.adjust", "com.appsflyer", "com.facebook", "com.datadog", "com.newrelic", "com.onesignal",
        "com.posthog", "io.branch", "com.singular", "com.kochava",
        // R12: AndroidX ships prebuilt native libraries (CameraX, DataStore, Compose graphics).
        "androidx.",
    )

    @Test
    fun runtimeClasspathHasNoTelemetryGoogleOrAndroidxLibraries() {
        val modules = Project.dependencyList.readLines().filter { it.isNotBlank() }
        assertTrue("Dependency list is empty, the policy would check nothing", modules.size > 3)
        val offenders = modules.filter { module -> forbiddenPrefixes.any { module.startsWith(it) } }
        assertTrue("Forbidden dependencies: $offenders", offenders.isEmpty())
    }

    @Test
    fun noJitPackMavenLocalOrDynamicVersionsInBuildScripts() {
        val forbidden = listOf("jitpack", "mavenLocal", "latest.release", "latest.integration", "SNAPSHOT")
        val offenders = (Project.buildScripts() + File(Project.appDir, "settings.gradle.kts"))
            .flatMap { file ->
                val code = file.readLines().filterNot { it.trim().startsWith("//") || it.trim().startsWith("#") }.joinToString("\n")
                forbidden.filter { code.contains(it) }.map { file.name to it }
            }
        assertTrue("Forbidden repository or version in build scripts: $offenders", offenders.isEmpty())
    }

    @Test
    fun versionCatalogPinsExactVersions() {
        val catalog = File(Project.appDir, "gradle/libs.versions.toml").readLines()
        val versionLines = catalog.dropWhile { it.trim() != "[versions]" }.drop(1).takeWhile { !it.startsWith("[") }
            .filter { it.contains("=") }
        assertTrue(versionLines.isNotEmpty())
        val exact = Regex("""^\w[\w-]*\s*=\s*"\d+(\.\d+)*"$""")
        val offenders = versionLines.filterNot { exact.matches(it.trim()) }
        assertTrue("Versions that are not exact: $offenders", offenders.isEmpty())
    }

    @Test
    fun dependencyVerificationIsCommittedWithSha256() {
        val file = File(Project.appDir, "gradle/verification-metadata.xml")
        assertTrue("gradle/verification-metadata.xml is missing", file.isFile)
        val text = file.readText()
        assertTrue(text.contains("<verify-metadata>true</verify-metadata>"))
        assertTrue(text.contains("<sha256 value=\""))
        assertTrue("Blanket trust entries are not allowed", !text.contains("<trusted-artifacts>"))
    }
}
