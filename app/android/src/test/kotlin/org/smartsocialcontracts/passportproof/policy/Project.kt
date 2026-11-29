package org.smartsocialcontracts.passportproof.policy

import java.io.File

/** Where the policy tests look. Gradle passes the paths in (see android/build.gradle.kts). */
object Project {
    val repoRoot = File(requireNotNull(System.getProperty("policy.repoRoot")) { "policy.repoRoot not set" })
    val appDir = File(repoRoot, "app")
    val dependencyList = File(requireNotNull(System.getProperty("policy.dependencies")) { "policy.dependencies not set" })

    /**
     * Code and configuration that ends up in the APK. Tests and build tooling are not shipped. The licence texts are
     * shown to the user and never read by code that opens a connection; they quote the licensors' web addresses.
     */
    fun shippedFiles(): List<File> =
        listOf("android", "core", "openjpeg").flatMap { module ->
            File(appDir, "$module/src").listFiles { f -> f.isDirectory && f.name != "test" }.orEmpty().toList()
        }.flatMap { it.walkTopDown().filter(File::isFile).toList() }
            .filterNot { it.parentFile?.name == "licenses" && it.parentFile?.parentFile?.name == "assets" }

    fun buildScripts(): List<File> =
        appDir.walkTopDown()
            .onEnter { it.name != "build" && it.name != ".gradle" }
            .filter { it.isFile && (it.name.endsWith(".gradle.kts") || it.name == "libs.versions.toml" || it.name == "gradle.properties") }
            .toList()
}
