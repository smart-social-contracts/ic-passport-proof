// Tesseract and Leptonica for reading the MRZ, built from source with the NDK: the sources of Tesseract4Android
// (Tesseract 5.5.1, Leptonica 1.85.0, libjpeg, libpng, the JNI glue and the Java API) at a pinned commit, fetched and
// checked by tools/fetch-tesseract.sh. No prebuilt library and no JitPack (R12, R13).
plugins {
    alias(libs.plugins.android.library)
}

val upstream = rootProject.file("third_party/tesseract4android/tesseract4android/src/main")
// What gets mapped to a fixed name in debug info and __FILE__, so the build does not depend on where it runs.
val checkout = rootProject.projectDir.parentFile.absolutePath

android {
    // Upstream's Java sources import cz.adaptech.tesseract4android.BuildConfig, so the module has its namespace.
    namespace = "cz.adaptech.tesseract4android"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "27.1.12297006"

    defaultConfig {
        minSdk = 24
        ndk { abiFilters += "arm64-v8a" }
        // Upstream's Java reads BuildConfig.FLAVOR, which its own build has from a product flavor; the standard (no OpenMP) one.
        buildConfigField("String", "FLAVOR", "\"standard\"")
        externalNativeBuild {
            cmake {
                val reproducible = "-ffile-prefix-map=$checkout=/src -fdebug-prefix-map=$checkout=/src " +
                    "-Wno-builtin-macro-redefined -D__DATE__=\"redacted\" -D__TIME__=\"redacted\""
                arguments(
                    "-DCMAKE_BUILD_TYPE=Release",
                    // 16 KB pages, as upstream does with NDK r27.
                    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                    "-DCMAKE_C_FLAGS=$reproducible",
                    "-DCMAKE_CXX_FLAGS=$reproducible",
                    // No build id: it is a hash of the output paths and would differ between machines otherwise.
                    "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,--build-id=none",
                )
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("$upstream/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    sourceSets.getByName("main") {
        java.srcDir("$upstream/java")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes.all { vcsInfo.include = false }
}

dependencies {
    compileOnly(libs.androidx.annotation)
}
