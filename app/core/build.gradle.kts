// Plain JVM module: the protocol, the IC client and the proof flow. No Android classes, so every test runs on the JVM.
plugins {
    alias(libs.plugins.kotlin.jvm)
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        // Same bytecode on every JDK, and nothing that needs desugaring on API 24.
        freeCompilerArgs.add("-Xstring-concat=inline")
    }
}

dependencies {
    // Pairing and hash-to-curve for the BLS signature check on IC certificates.
    implementation(libs.bouncycastle.bcprov)
    // Reads the passport chip (BAC, PACE, files, Active Authentication). LGPL, used unmodified (docs/phase0/app-stack.md, 3.1).
    implementation(libs.jmrtd)
    implementation(libs.scuba.smartcards)
    testImplementation(libs.junit)
}

tasks.test {
    // Tests read the vectors of the reference implementation (crypto-py) and the synthetic documents from the repository.
    systemProperty("repo.root", rootProject.projectDir.parentFile.absolutePath)
    // The host end-to-end test needs a local IC and the prover library: e2e/run.sh runs it with e2eTest.
    exclude("**/core/e2e/**")
}

// e2e/run.sh: the core against a local IC (canisters/scripts/deploy-local.sh) and the host build of the prover library.
// Never part of `test` or `check`; it runs only when given its settings file, -Pipp.e2e=<file>.
tasks.register<Test>("e2eTest") {
    description = "Host end-to-end test against a local IC. Run e2e/run.sh."
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    include("**/core/e2e/**")
    systemProperty("repo.root", rootProject.projectDir.parentFile.absolutePath)
    systemProperty("ipp.e2e", providers.gradleProperty("ipp.e2e").getOrElse(""))
    outputs.upToDateWhen { false }
    testLogging {
        showStandardStreams = true
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
