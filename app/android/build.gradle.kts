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
