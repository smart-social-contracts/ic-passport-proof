# Readable stack traces and diffs of the rebuilt APK; the source is open anyway (docs/phase0/app-stack.md, 7.3).
-dontobfuscate

# BouncyCastle's security provider registers its algorithms by class name, which R8 cannot see, and JMRTD asks that
# provider for DES, AES, RSA, EC and Diffie-Hellman by name. Shrinking these would break reading a chip in ways no unit
# test on the JVM can show, so they are kept whole.
-keep class org.bouncycastle.** { *; }
-keep class org.jmrtd.** { *; }
-keep class net.sf.scuba.** { *; }
-keep class org.ejbca.cvc.** { *; }
-dontwarn javax.smartcardio.**
-dontwarn org.bouncycastle.**
# JNI finds a native method by its class and method name (prover/NativeProver.kt).
-keepclasseswithmembernames class * { native <methods>; }
