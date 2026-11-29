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
    // Decodes the QR code of a request link. Apache-2.0, pure Java (app/README.md, "Scanning a request").
    implementation(libs.zxing.core)
    testImplementation(libs.junit)
}

tasks.test {
    // Tests read the vectors of the reference implementation (crypto-py) and the synthetic documents from the repository.
    systemProperty("repo.root", rootProject.projectDir.parentFile.absolutePath)
}
