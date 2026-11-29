// OpenJPEG for reading the photo on a passport chip (JPEG 2000), built from source with the NDK: the sources of OpenJPEG at
// a pinned commit, fetched and checked by tools/fetch-openjpeg.sh, and a small JNI function (src/main/cpp/jpeg2000.c).
// No prebuilt library (R12, R13). Built the way :tesseract is, with the same flags for a build that does not depend on
// where it runs.
plugins {
    alias(libs.plugins.android.library)
}

// What gets mapped to a fixed name in debug info and __FILE__, so the build does not depend on where it runs.
val checkout = rootProject.projectDir.parentFile.absolutePath

android {
    namespace = "org.smartsocialcontracts.passportproof.jp2"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "27.1.12297006"

    defaultConfig {
        minSdk = 24
        ndk { abiFilters += "arm64-v8a" }
        externalNativeBuild {
            cmake {
                val reproducible = "-ffile-prefix-map=$checkout=/src -fdebug-prefix-map=$checkout=/src " +
                    "-Wno-builtin-macro-redefined -D__DATE__=\"redacted\" -D__TIME__=\"redacted\""
                arguments(
                    "-DCMAKE_BUILD_TYPE=Release",
                    // 16 KB pages, as for the Tesseract libraries.
                    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                    "-DCMAKE_C_FLAGS=$reproducible",
                )
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes.all { vcsInfo.include = false }
}
