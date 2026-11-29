# Reading the MRZ with the camera

**Status:** implemented in the Android app, not yet run on a phone (none was available). Written 29 Nov 2026.

R7 allows the camera for reading the machine readable zone only, and manual entry must keep working. The app has both:
the MRZ screen has the fields (and a way to type the zone lines), and a button that opens the camera. The camera fills
the fields; the user compares them with the document and presses Continue.

## What runs

```
Camera2 preview + ImageReader (YUV_420_888, <= 1920 x 1080, about two frames a second)
  -> FrameCrop: the centre band (92 % wide, 40 % high), turned upright, 8-bit grey          (core, unit tested)
  -> Tesseract 5.5.1, language "mrz", page segmentation "single block", whitelist A-Z 0-9 <   (native, :tesseract)
  -> MrzText: lines of the right length, letters in digit positions corrected, check digits   (core, unit tested)
  -> MrzScanner: the same key twice in a row                                                  (core, unit tested)
  -> the MRZ screen, fields filled
```

A candidate is accepted only if the check digits of the document number, the date of birth and the date of expiry hold
(and every other one when the zone is clean, which is what typed zone lines must satisfy). Random text passes that
far less often than once in 10^4 lines (a test runs 6,000 random lines through it and none passes), and the scanner then wants the same key in two
frames in a row. The camera is used for nothing else, only while the screen is shown, and no frame is stored or sent.
The CAMERA permission is asked when the user taps the button, and a refusal leaves manual entry as it was.

## What is built, from what

| Part | Source | Pinned by | Licence |
|---|---|---|---|
| Tesseract 5.5.1, Leptonica 1.85.0, libjpeg v9f, libpng 1.6.48, the JNI glue and the Java API | `adaptech-cz/Tesseract4Android` (the sources are vendored in that repository) | commit `15c534717b1cb58261b58d4e4c1200c7f81f668c`, verified after the fetch (`app/tools/fetch-tesseract.sh`) | Apache-2.0, BSD-style (Leptonica), IJG (libjpeg), libpng |
| `libtesseract.so`, `libleptonica.so`, `libjpeg.so`, `libpngx.so` | built by the `:tesseract` Gradle module with the NDK r27b (27.1.12297006) and CMake 3.22.1 | the toolchain checksums in `app/tools/fetch-toolchain.sh` | |
| `mrz.traineddata` | `DoubangoTelecom/tesseractMRZ`, `tessdata_best/mrz.traineddata` | commit `1e7adfecda5f3c9ae1fb12cf6b4b8c3958c63e46`, sha256 `e44f5b7a6bdd3f382ef3bfa84ee0057f5897946a84a094c26910e0a124f3a9bd`, 11,396,382 bytes; checked again by the app before first use | BSD 3-Clause |

The sources and the language data are not committed (they are 70 MB and 11 MB); `tools/build.sh` fetches and checks them.
No JitPack and no prebuilt library: JitPack's rebuild of Tesseract4Android failed on 2026-10-20, and the
`cz.adaptech.tesseract4android` coordinates named in its README are a JitPack alias (docs/phase0/app-stack.md, 4.3).
It is the file ZKPassport's app shipped (same blob), a trained model rather than code. We did
not retrain it; retraining from a documented synthetic OCR-B set (tesstrain) would make the model itself reproducible and
is a possible later step.

The build deviates from upstream's in four ways, all in `app/tesseract/build.gradle.kts`: one ABI (arm64-v8a), a release
build of the native code in every variant, the flags that remove build-host paths and times (`-ffile-prefix-map`,
`-fdebug-prefix-map`, `__DATE__` and `__TIME__`, `--build-id=none`), and `androidx.annotation` as a compile-time-only
dependency (the Java sources use its annotations; it does not reach the APK, and `android.useAndroidX` is set only because
Android Gradle Plugin insists on it). Only the standard flavour (no OpenMP) is built.

## What is not known

- **OCR accuracy on real documents.** Nothing here has been run on a camera frame. The crop band, the frame rate and the
  acceptance rules are guesses that the first phone test must tune; the text cleanup is tested on synthetic OCR errors
  (lookalike letters for digits, the filler read as letters, text around the zone), not on Tesseract's real output.
  The model is Doubango's own, trained on MRZ images; whether `tessdata_fast` (1.4 MB, faster) would do as well was not
  measured. If it does, the APK shrinks by 10 MB.
- **Orientation.** The camera screen locks the screen to landscape and rotates the frame by
  `(sensor orientation - display rotation)`; a passport held with its zone along the long side of the phone is expected.
- **The native build is reproducible** in the same sense as the rest: CI builds the unsigned release APK twice, on two
  runner images from two paths, and compares them byte for byte. The first runs of that comparison with the native libraries
  are the evidence; see the status of the pull request.
