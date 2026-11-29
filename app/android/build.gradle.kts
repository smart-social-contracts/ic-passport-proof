plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "org.smartsocialcontracts.passportproof"
    compileSdk = 35
    buildToolsVersion = "35.0.0"

    defaultConfig {
        applicationId = "org.smartsocialcontracts.passportproof.dev"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-dev"
        // Release builds are arm64 only (docs/phase0/app-stack.md, 7.3); the prover library is built for it.
        ndk { abiFilters += "arm64-v8a" }
    }

    sourceSets.getByName("main") {
        // Where the prover-native build puts libippprover.so: prover-native/out/jniLibs/arm64-v8a/libippprover.so.
        // It is built from source in our pipeline (R12); the directory does not exist until then.
        jniLibs.srcDir(rootProject.file("prover-native/out/jniLibs"))
    }

    buildTypes {
        release {
            // Unsigned on purpose: the maintainer signs the APK (R14), and CI compares unsigned builds (R10).
            isMinifyEnabled = true
            proguardFiles(file("proguard-rules.pro"))
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // These blocks sign or tag the APK with build-host data, which breaks bit-for-bit rebuilds.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    buildTypes.all { vcsInfo.include = false }

    // Libraries ship their licence files and build metadata under META-INF. Several of them use the same names, which
    // fails the merge. Their licence texts are reproduced in THIRD_PARTY_LICENSES (R19), not taken from here.
    packaging {
        // The library is stripped with the pinned NDK in its own build; AGP must not strip it again (docs/phase0/app-stack.md, 5).
        jniLibs.keepDebugSymbols += "**/*.so"
        resources.excludes += listOf(
            "META-INF/LICENSE*", "META-INF/NOTICE*", "META-INF/DEPENDENCIES", "META-INF/versions/**", "META-INF/maven/**",
            "META-INF/MANIFEST.MF", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "META-INF/INDEX.LIST", "OSGI-INF/**",
        )
    }

    // Lint downloads a large tool set; the policy tests below check the manifest and the APK instead.
    lint {
        checkReleaseBuilds = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
        freeCompilerArgs.add("-Xstring-concat=inline")
    }
}

dependencies {
    implementation(project(":core"))
    // The IsoDep adapter for scuba's CardService, so JMRTD can talk to the chip. An AAR with one class.
    implementation(libs.scuba.smartcards)
    implementation(libs.scuba.sc.android)
    testImplementation(libs.junit)
}

// The R2 test reads the resolved runtime dependencies, so it cannot miss one that arrives transitively.
val runtimeDependencyList by tasks.registering {
    val output = layout.buildDirectory.file("policy/runtime-dependencies.txt")
    outputs.file(output)
    val classpath = configurations.named("releaseRuntimeClasspath")
    doLast {
        val modules = classpath.get().incoming.resolutionResult.allComponents.map { it.id.displayName }.sorted()
        output.get().asFile.apply { parentFile.mkdirs() }.writeText(modules.joinToString("\n", postfix = "\n"))
    }
}

tasks.withType<Test>().configureEach {
    dependsOn(runtimeDependencyList)
    systemProperty("policy.repoRoot", rootProject.projectDir.parentFile.absolutePath)
    systemProperty("policy.dependencies", layout.buildDirectory.file("policy/runtime-dependencies.txt").get().asFile.absolutePath)
}
