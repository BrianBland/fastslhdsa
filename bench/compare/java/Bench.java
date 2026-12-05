// Bouncy Castle (low-level API) SLH-DSA-SHA2-128s: SLHDSASigner with a
// SecureRandom (hedged). WARMUP_RUNS untimed calls of each operation run first
// for the JIT. Prints every sample in the JSON format of c/harness.c.
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;

public class Bench {
    static final int MESSAGE_BYTES = 32;
    static final SecureRandom RANDOM = new SecureRandom();

    static int runsFromEnv(String name) {
        String text = System.getenv(name);
        if (text == null) throw new IllegalStateException(name + " is not set");
        int runs = Integer.parseInt(text);
        if (runs <= 0) throw new IllegalStateException(name + " must be positive");
        return runs;
    }

    static <T> List<Double> timeRuns(int runs, Supplier<T> operation) {
        List<Double> samples = new ArrayList<>();
        for (int run = 0; run < runs; run++) {
            long start = System.nanoTime();
            operation.get();
            samples.add((System.nanoTime() - start) / 1e6);
        }
        return samples;
    }

    static String samplesJson(List<Double> samples) {
        StringBuilder out = new StringBuilder("[");
        for (int index = 0; index < samples.size(); index++) {
            if (index > 0) out.append(',');
            out.append(String.format(Locale.ROOT, "%.6f", samples.get(index)));
        }
        return out.append(']').toString();
    }

    static AsymmetricCipherKeyPair keygen() {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        generator.init(new SLHDSAKeyGenerationParameters(RANDOM, SLHDSAParameters.sha2_128s));
        return generator.generateKeyPair();
    }

    public static void main(String[] arguments) {
        int keygenRuns = runsFromEnv("KEYGEN_RUNS"), signRuns = runsFromEnv("SIGN_RUNS");
        int verifyRuns = runsFromEnv("VERIFY_RUNS"), warmupRuns = runsFromEnv("WARMUP_RUNS");
        byte[] message = new byte[MESSAGE_BYTES];
        for (int index = 0; index < MESSAGE_BYTES; index++) message[index] = (byte) (index * 7 + 1);
        timeRuns(warmupRuns, Bench::keygen);
        List<Double> keygenSamples = timeRuns(keygenRuns, Bench::keygen);
        AsymmetricCipherKeyPair pair = keygen();
        Supplier<byte[]> sign = () -> {
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, new ParametersWithRandom(pair.getPrivate(), RANDOM));
            try {
                return signer.generateSignature(message);
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        };
        timeRuns(warmupRuns, sign);
        byte[][] last = new byte[1][];
        List<Double> signSamples = timeRuns(signRuns, () -> last[0] = sign.get());
        byte[] signature = last[0];
        if (signature.length != 7856) throw new IllegalStateException("signature length " + signature.length);
        Supplier<Boolean> verify = () -> {
            SLHDSASigner verifier = new SLHDSASigner();
            verifier.init(false, pair.getPublic());
            return verifier.verifySignature(message, signature);
        };
        timeRuns(warmupRuns * 20, verify);
        boolean[] verifyOk = {verify.get()};
        List<Double> verifySamples = timeRuns(verifyRuns, () -> verifyOk[0] &= verify.get());
        signature[100] ^= 1;
        boolean tamperRejected = !verify.get();
        signature[100] ^= 1;
        System.out.printf(Locale.ROOT, "{\"keygen_ms\":%s,\"sign_ms\":%s,\"verify_ms\":%s,\"verify_ok\":%b,\"tamper_rejected\":%b}%n",
            samplesJson(keygenSamples), samplesJson(signSamples), samplesJson(verifySamples), verifyOk[0], tamperRejected);
        if (!verifyOk[0] || !tamperRejected) System.exit(1);
    }
}
