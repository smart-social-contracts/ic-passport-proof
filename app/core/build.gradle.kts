// Plain JVM module: the protocol, the IC client and the proof flow. No Android classes, so every test runs on the JVM.
plugins {
    alias(libs.plugins.kotlin.jvm)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

/**
 * Writes the pins of the compiled circuits into the app's code. The circuits are not in the APK: the app downloads them
 * from the registry canister and uses a file only if it is the pinned one. The pins are those of
 * canisters/registry/files.manifest.json, the manifest the canister is built with: for each program (`<circuit id>.json`)
 * its size, its sha256 and the sha256 of each chunk of 1 MiB. The manifest is committed, so every build of a commit pins
 * the same files.
 */
abstract class GenerateCircuitPins : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val manifest: RegularFileProperty

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun generate() {
        @Suppress("UNCHECKED_CAST")
        val parsed = groovy.json.JsonSlurper().parse(manifest.get().asFile) as Map<String, Any>
        if ((parsed["chunk_bytes"] as Number).toInt() != 1 shl 20) throw GradleException("The manifest's chunks are not 1 MiB, the size the app asks for")
        @Suppress("UNCHECKED_CAST")
        val programs = (parsed["files"] as List<Map<String, Any>>).filter { (it["id"] as String).endsWith(".json") }
        val sha256 = Regex("[0-9a-f]{64}")
        val pins = programs.joinToString("\n") { file ->
            val id = file["id"] as String
            @Suppress("UNCHECKED_CAST")
            val hashes = listOf(file["sha256"] as String) + file["chunks"] as List<String>
            // An id becomes a file name on the phone and a part of an address: nothing but a circuit's name may be one.
            if (!id.matches(Regex("[a-z0-9_]+\\.json")) || !hashes.all(sha256::matches)) throw GradleException("The manifest's entry $id is not a circuit program with sha256 hashes")
            "    FilePin(\"$id\", ${(file["bytes"] as Number).toLong()}L, \"${hashes.first()}\", listOf(${hashes.drop(1).joinToString { "\"$it\"" }})),"
        }
        output.get().asFile.resolve("org/smartsocialcontracts/passportproof/core/files").apply { mkdirs() }.resolve("GeneratedCircuitPins.kt").writeText(
            "// Written by the build (core/build.gradle.kts) from canisters/registry/files.manifest.json. Not committed.\n" +
                "package org.smartsocialcontracts.passportproof.core.files\n\n" +
                "internal val GENERATED_CIRCUIT_PINS: List<FilePin> = listOf(\n$pins\n)\n",
        )
    }
}

val generateCircuitPins by tasks.registering(GenerateCircuitPins::class) {
    manifest.set(rootProject.file("../canisters/registry/files.manifest.json"))
    output.set(layout.buildDirectory.dir("generated/circuit-pins"))
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        // Same bytecode on every JDK, and nothing that needs desugaring on API 24.
        freeCompilerArgs.add("-Xstring-concat=inline")
    }
    sourceSets.main { kotlin.srcDir(generateCircuitPins) }
}

dependencies {
    // Pairing and hash-to-curve for the BLS signature check on IC certificates.
    implementation(libs.bouncycastle.bcprov)
    // Reads the passport chip (BAC, PACE, files, Active Authentication). LGPL, used unmodified (docs/phase0/app-stack.md, 3.1).
    implementation(libs.jmrtd)
    implementation(libs.scuba.smartcards)
    // Decodes the QR code of a request link. Apache-2.0, pure Java (app/README.md, "Scanning a request").
    implementation(libs.zxing.core)
    testImplementation(libs.junit)
}

tasks.test {
    // Tests read the vectors of the reference implementation (crypto-py) and the synthetic documents from the repository.
    systemProperty("repo.root", rootProject.projectDir.parentFile.absolutePath)
    // LocalRegistryFilesTest downloads the circuits from a registry on a local IC, if the build names one; else it is skipped.
    systemProperty("ipp.localIc", providers.gradleProperty("ipp.localIc").getOrElse(""))
}
