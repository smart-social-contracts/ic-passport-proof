# Readable stack traces and diffs of the rebuilt APK; the source is open anyway (docs/phase0/app-stack.md, 7.3).
-dontobfuscate
# JNI finds a native method by its class and method name (prover/NativeProver.kt).
-keepclasseswithmembernames class * { native <methods>; }
