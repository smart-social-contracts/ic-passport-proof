package org.smartsocialcontracts.passportproof.prover;

/**
 * The native methods of the app's NativeProver.kt, declared again in Java so that the host test needs no Kotlin
 * compiler. JNI binds by class and method name, so the library cannot tell the two apart.
 */
public final class NativeProver {
    static {
        System.loadLibrary("ippprover");
    }

    public native String version();

    public native byte[] prove(byte[] circuitJson, String inputsJson, String srsPath, int threads);

    public native byte[] verificationKey(byte[] circuitJson, String srsPath);

    public native byte[] poseidon2Hash(byte[] inputs);

    public native byte[] merklePath(byte[] leaves, int index, int depth);
}
