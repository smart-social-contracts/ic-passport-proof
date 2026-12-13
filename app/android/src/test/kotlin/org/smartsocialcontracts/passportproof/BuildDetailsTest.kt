package org.smartsocialcontracts.passportproof

import org.junit.Assert.assertEquals
import org.junit.Test
import org.smartsocialcontracts.passportproof.policy.Project
import java.io.File

class BuildDetailsTest {
    private val commit = "b9273a3f0c5e1d7a4b8862f95d13c7ae604f21bd"
    private val names = mapOf(
        R.string.version_title to "Version", R.string.version_build to "Build", R.string.version_commit to "Commit", R.string.version_changed to "changed",
        R.string.version_committed to "Committed", R.string.version_built to "Built", R.string.version_kind to "Type", R.string.version_debug to "debug",
        R.string.version_release to "release", R.string.version_registry to "Registry", R.string.version_registry_none to "none",
        R.string.version_registry_any to "any", R.string.version_signer to "Signer", R.string.version_unknown to "unknown",
    )

    private fun rows(commit: String = this.commit, changed: Boolean = false, builtAt: Long? = null, registries: List<String>? = listOf("aaaaa-aa")) =
        BuildDetails("0.1.0", 2, commit, changed, 1_796_128_373, builtAt, debug = builtAt != null, registries, "3f7a").rows(names::getValue)

    @Test
    fun aReleaseIsItsCommitAndSaysNothingOfWhenItWasBuilt() {
        val release = """
            Version: 0.1.0
            Build: 2
            Commit: $commit
            Committed: 2026-12-01, 12:32:53 UTC
            Type: release
            Registry: aaaaa-aa
            Signer: 3f7a
        """.trimIndent()
        assertEquals(release, BuildDetails.asText(rows()))
    }

    @Test
    fun aDebugBuildSaysWhenItWasBuiltAndThatItsSourceWasChanged() {
        val debug = rows(changed = true, builtAt = 1_797_156_120).toMap()
        assertEquals("2026-12-13, 10:02:00 UTC", debug["Built"])
        assertEquals("$commit\nchanged", debug["Commit"])
        assertEquals("debug", debug["Type"])
    }

    @Test
    fun whatIsNotKnownIsSaid() {
        val unknown = rows(commit = "", registries = emptyList()).toMap()
        assertEquals(listOf("unknown", "unknown", "none"), listOf("Commit", "Committed", "Registry").map(unknown::get))
        assertEquals("any", rows(registries = null).toMap()["Registry"])
    }

    @Test
    fun theBuildKnowsItsCommit() {
        val repository = Project.appDir.parentFile
        val expected = System.getenv("IPP_COMMIT") ?: if (File(repository, ".git").exists()) {
            ProcessBuilder("git", "rev-parse", "HEAD").directory(repository).start().inputStream.bufferedReader().readText().trim()
        } else {
            ""
        }
        assertEquals(expected, BuildConfig.COMMIT)
    }
}
