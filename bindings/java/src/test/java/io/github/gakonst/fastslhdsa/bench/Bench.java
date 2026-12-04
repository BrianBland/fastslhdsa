package io.github.gakonst.fastslhdsa.bench;

import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.KeyPair;
import io.github.gakonst.fastslhdsa.ParameterSet;
import io.github.gakonst.fastslhdsa.Signature;
import io.github.gakonst.fastslhdsa.Signer;
import java.util.Arrays;

/**
 * Latency of SLH-DSA-SHA2-128s through the binding, matching src/test/c/cbench.c:
 *   bench <operation> <iterations>   operation: sign | signer1 | signer4 | verify
 * Prints "operation median_us min_us" after one untimed warm-up call.
 */
public final class Bench {
    private Bench() {}

    interface Operation {
        void run();
    }

    public static void main(String[] args) {
        String operation = args.length > 0 ? args[0] : "verify";
        int iterations = args.length > 1 ? Integer.parseInt(args[1]) : 50;
        byte[] seed = new byte[ParameterSet.SHA2_128S.seedBytes()];
        for (int index = 0; index < seed.length; index++) seed[index] = (byte) index;
        byte[] message = new byte[32];
        try (KeyPair keys = FastSlhDsa.keygenFromSeed(ParameterSet.SHA2_128S, seed)) {
            Signature signature = FastSlhDsa.signDeterministic(keys.secretKey(), message);
            switch (operation) {
                case "sign":
                    report(operation, iterations, () -> FastSlhDsa.sign(keys.secretKey(), message));
                    break;
                case "signer1":
                case "signer4":
                    try (Signer signer = Signer.create(keys.secretKey(), operation.equals("signer1") ? 1 : 4, Signer.CACHE_LAYERS_MAX)) {
                        report(operation, iterations, () -> signer.sign(message));
                    }
                    break;
                case "verify":
                    report(operation, iterations, () -> {
                        if (!FastSlhDsa.verify(keys.publicKey(), message, signature)) throw new AssertionError("verify");
                    });
                    break;
                default:
                    throw new IllegalArgumentException("operation: sign | signer1 | signer4 | verify");
            }
        }
    }

    private static void report(String name, int iterations, Operation operation) {
        operation.run();
        long[] nanos = new long[iterations];
        for (int index = 0; index < iterations; index++) {
            long start = System.nanoTime();
            operation.run();
            nanos[index] = System.nanoTime() - start;
        }
        Arrays.sort(nanos);
        System.out.printf("%s %.1f %.1f%n", name, nanos[iterations / 2] / 1000.0, nanos[0] / 1000.0);
    }
}
