import java.awt.Color
import java.awt.RenderingHints
import java.awt.image.BufferedImage
import java.awt.image.IndexColorModel
import java.security.MessageDigest
import javax.imageio.ImageIO

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.paparazzi)
}

/**
 * Puts the compiled circuits into the APK's assets (`assets/circuits/<circuit id>.json`). They are built from source by
 * `circuits/scripts/build-app-assets` (nargo and bb at the versions of circuits/TOOLCHAIN) into a directory, by default
 * `app/circuit-assets`. Every file is checked against the committed manifest `circuits/app-assets.manifest.json`, so the
 * APK holds exactly the circuits the verifier canister has keys for, and nothing else. A release build without them
 * fails; a debug build only warns, so that the screens can be worked on without nargo.
 */
abstract class StageCircuitAssets : DefaultTask() {
    @get:InputFiles
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val circuitFiles: ConfigurableFileCollection

    @get:Input
    abstract val sourceDirectory: Property<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val manifest: RegularFileProperty

    @get:Input
    abstract val required: Property<Boolean>

    @get:OutputDirectory
    abstract val output: DirectoryProperty

    @TaskAction
    fun stage() {
        val source = File(sourceDirectory.get())
        val target = output.get().asFile.resolve("circuits").apply { deleteRecursively(); mkdirs() }
        if (!source.isDirectory) {
            val how = "Build them with circuits/scripts/build-app-assets $source (see circuits/README.md)."
            if (required.get()) throw GradleException("The circuit files are missing in $source. $how")
            logger.warn("No circuit files in $source: this build cannot prove. $how")
            return
        }
        @Suppress("UNCHECKED_CAST")
        val expected = (groovy.json.JsonSlurper().parse(manifest.get().asFile) as Map<String, Any>)["sha256"] as Map<String, String>
        val programs = expected.keys.filter { it.endsWith(".json") }.sorted()
        val present = source.listFiles { f -> f.name.endsWith(".json") && f.name != "manifest.json" }.orEmpty().map { it.name }.sorted()
        if (present != programs) {
            throw GradleException("The circuit files in $source are $present, but the committed manifest lists $programs")
        }
        for (name in programs) {
            val file = source.resolve(name)
            val actual = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }
            if (actual != expected.getValue(name)) {
                throw GradleException("$name in $source has sha256 $actual, the committed manifest says ${expected.getValue(name)}")
            }
            file.copyTo(target.resolve(name))
        }
    }
}

android {
    namespace = "org.smartsocialcontracts.passportproof"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    // The NDK that strips the native libraries when the APK is packed. Without this, AGP takes whichever NDK the machine has
    // (the GitHub runners come with their own), and the stripped libraries differ between machines.
    ndkVersion = "27.1.12297006"

    defaultConfig {
        applicationId = "org.smartsocialcontracts.passportproof.dev"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-rc.1"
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
        // The prover library is stripped by its own build (docs of app/prover-native), and AGP must not strip it again.
        // The Tesseract libraries are stripped here, with the pinned NDK: unstripped, they carry the path of the build
        // directory and differ from one machine to the next.
        jniLibs.keepDebugSymbols += "**/libippprover.so"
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

androidComponents {
    onVariants { variant ->
        val sourceDirectory = rootProject.file(providers.gradleProperty("ipp.circuitAssets").getOrElse("circuit-assets"))
        val stage = tasks.register<StageCircuitAssets>("stageCircuitAssets${variant.name.replaceFirstChar(Char::uppercase)}") {
            circuitFiles.from(fileTree(sourceDirectory) { include("*.json") })
            this.sourceDirectory.set(sourceDirectory.absolutePath)
            manifest.set(rootProject.file("../circuits/app-assets.manifest.json"))
            required.set(variant.buildType == "release")
            output.set(layout.buildDirectory.dir("generated/circuit-assets/${variant.name}"))
        }
        variant.sources.assets?.addGeneratedSourceDirectory(stage, StageCircuitAssets::output)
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
    implementation(project(":tesseract"))
    implementation(project(":openjpeg"))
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
    // ScreensTest draws some two hundred pictures of whole screens; the default half gigabyte is not enough for that.
    maxHeapSize = "2g"
}

/**
 * Keeps the pictures ScreensTest draws of every screen (the app's own window is FLAG_SECURE, so a phone cannot take
 * them). Paparazzi's record task writes them to src/test/snapshots; from there each goes by the set its name starts
 * with: "all" to docs/ui, "readme" to docs/ui/readme, the sets that are only looked at to build/ui. The palette is
 * greys only, so the pictures are stored as PNG of sixteen greys, a fraction of the size (the greys of the palette
 * come out a shade off). Nothing stays in src/test/snapshots: the pictures are documentation, not a test's expectation.
 */
val screenshots by tasks.registering {
    dependsOn("recordPaparazziDebug")
    val recorded = layout.projectDirectory.dir("src/test/snapshots").asFile
    val docs = rootProject.file("../docs/ui")
    val lookedAt = layout.buildDirectory.dir("ui").get().asFile
    val levels = ByteArray(16) { (it * 17).toByte() }
    val sixteenGreys = IndexColorModel(4, 16, levels, levels, levels)
    doLast {
        // A screen that no longer exists must not leave its picture behind.
        listOf(docs, File(docs, "readme")).forEach { folder -> folder.listFiles { f -> f.extension == "png" }.orEmpty().forEach { it.delete() } }
        for (file in File(recorded, "images").listFiles().orEmpty().sortedBy { it.name }) {
            val name = file.name.substringAfterLast('_') // "<set>.<screen>.png"
            val folder = when (val set = name.substringBefore('.')) {
                "all" -> docs
                "readme" -> File(docs, "readme")
                else -> File(lookedAt, set)
            }
            val picture = ImageIO.read(file)
            val grey = BufferedImage(picture.width, picture.height, BufferedImage.TYPE_BYTE_BINARY, sixteenGreys)
            grey.createGraphics().apply {
                setRenderingHint(RenderingHints.KEY_DITHERING, RenderingHints.VALUE_DITHER_DISABLE)
                drawImage(picture, 0, 0, Color.WHITE, null)
            }.dispose()
            ImageIO.write(grey, "png", File(folder.apply { mkdirs() }, name.substringAfter('.')))
        }
        recorded.deleteRecursively()
        // The page that shows them side by side when the folder is opened on GitHub.
        val screens = docs.list().orEmpty().filter { it.endsWith("-light.png") }.map { it.removeSuffix("-light.png") }.sorted()
        val rows = screens.joinToString("\n") { "| ${it.replace('-', ' ')} | <img src=\"$it-light.png\" width=\"240\"> | <img src=\"$it-dark.png\" width=\"240\"> |" }
        File(docs, "README.md").writeText(
            "# The app's screens\n\n" +
                "Every screen of the Android app in the states worth looking at, in the order of a request, light and dark. The app's\n" +
                "window cannot be photographed (`FLAG_SECURE`), so a test draws its screens on the JVM; the people, services and\n" +
                "documents in them are made up. Written by `tools/sandbox.sh tools/build.sh :android:screenshots` in `app/`; do not edit\n" +
                "(app/README.md, \"The screens\").\n\n" +
                "| Screen | Light | Dark |\n|---|---|---|\n$rows\n",
        )
    }
}
