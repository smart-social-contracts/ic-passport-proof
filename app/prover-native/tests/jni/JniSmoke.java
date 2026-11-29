import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.smartsocialcontracts.passportproof.prover.NativeProver;

/**
 * Calls the prover through JNI on this machine's JVM, the way the app calls it on the phone.
 *
 * <pre>java JniSmoke &lt;circuit.json&gt; &lt;inputs as JSON&gt; &lt;srs dir&gt; &lt;out dir&gt;</pre>
 *
 * Writes vk, proof and public_inputs into the out directory for test-host.sh to verify.
 */
public final class JniSmoke {
    public static void main(String[] args) throws Exception {
        byte[] circuit = Files.readAllBytes(Path.of(args[0]));
        String inputs = args[1];
        String srs = args[2];
        Path out = Path.of(args[3]);
        NativeProver prover = new NativeProver();

        require(prover.version().matches("bb [0-9.]+ / acvm [0-9.]+"), "version is " + prover.version());

        Files.write(out.resolve("vk"), prover.verificationKey(circuit, srs));

        byte[] framed = prover.prove(circuit, inputs, srs, 2);
        int proofLength = ByteBuffer.wrap(framed).getInt();
        require(proofLength > 0 && (framed.length - 4 - proofLength) % 32 == 0, "framing of " + framed.length + " bytes");
        Files.write(out.resolve("proof"), Arrays.copyOfRange(framed, 4, 4 + proofLength));
        Files.write(out.resolve("public_inputs"), Arrays.copyOfRange(framed, 4 + proofLength, framed.length));

        require(failure(() -> prover.prove(circuit, "{}", srs, 2)).startsWith("inputs: "), "missing inputs");
        require(failure(() -> prover.prove(circuit, inputs, srs, 0)).contains("threads"), "zero threads");
        require(failure(() -> prover.prove(new byte[] {'{'}, inputs, srs, 2)).startsWith("circuit JSON: "), "bad circuit");

        // The values themselves are checked in src/hash.rs; here, that they cross JNI whole.
        byte[] leaves = new byte[3 * 32];
        leaves[31] = 1;
        leaves[63] = 2;
        leaves[95] = 3;
        byte[] node = prover.poseidon2Hash(Arrays.copyOf(leaves, 64));
        byte[] path = prover.merklePath(leaves, 2, 24);
        require(node.length == 32 && path.length == 24 * 32, "hash and path lengths");
        require(Arrays.equals(Arrays.copyOfRange(path, 32, 64), node), "the second sibling of leaf 2 is hash(1, 2)");
        require(failure(() -> prover.merklePath(leaves, 3, 24)).equals("no such leaf"), "leaf out of range");
        System.out.println("JNI: " + prover.version() + ", proof of " + proofLength + " bytes");
    }

    /** The message of the RuntimeException the call must throw. */
    private static String failure(Runnable call) {
        try {
            call.run();
        } catch (RuntimeException expected) {
            return expected.getMessage();
        }
        throw new AssertionError("the call did not throw");
    }

    private static void require(boolean holds, String what) {
        if (!holds) {
            throw new AssertionError(what);
        }
    }
}
