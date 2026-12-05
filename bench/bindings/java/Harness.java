import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.KeyPair;
import io.github.gakonst.fastslhdsa.ParameterSet;
import io.github.gakonst.fastslhdsa.Signature;
import io.github.gakonst.fastslhdsa.Signer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

/** Java binding benchmark harness: one JSON Lines result per (parameter set, scenario). */
public final class Harness {
    private static final String LANGUAGE = "Java";
    private static final int MESSAGE_BYTES = 32;
    private static final int WARMUP_CALLS_MIN = 3;
    private static final int WARMUP_VERIFY_CALLS = 200;
    private static final int WARMUP_SIGN_CALLS = 20;
    private static final long WARMUP_NANOS = 1_000_000_000L;
    private static final int VERIFY_RUNS_FACTOR = 10;
    private static final int CACHE_LAYERS = 2;
    private static final double NANOS_PER_MILLISECOND = 1e6;

    private final List<String> scenarios = list(env("FASTSLHDSA_BENCH_SCENARIOS", "keygen,sign,signer_1,signer_4,verify"));
    private final List<String> sets = expandSets(list(env("FASTSLHDSA_BENCH_SETS", "SLH-DSA-SHA2-128s")));
    private final int runs = Integer.parseInt(env("FASTSLHDSA_BENCH_RUNS", "15"));
    private final int threadsAll = Integer.parseInt(env("FASTSLHDSA_BENCH_THREADS_ALL", "0"));
    private final String platform = env("FASTSLHDSA_BENCH_PLATFORM", "unknown");
    private final String cpu = env("FASTSLHDSA_BENCH_CPU", "unknown");
    private final long cores = Long.parseLong(env("FASTSLHDSA_BENCH_CORES", "0"));
    private final String commit = env("FASTSLHDSA_BENCH_COMMIT", "unknown");
    private final byte[] message = new byte[MESSAGE_BYTES];

    private Harness() {
        if (runs < 1) throw new IllegalArgumentException("FASTSLHDSA_BENCH_RUNS must be at least 1");
        if (scenarios.isEmpty() || sets.isEmpty()) throw new IllegalArgumentException("no scenarios or sets");
        for (int index = 0; index < MESSAGE_BYTES; index++) message[index] = (byte) index;
    }

    public static void main(String[] args) {
        Harness harness = new Harness();
        for (String name : harness.sets) harness.benchSet(ParameterSet.fromAlgorithmName(name));
    }

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null || value.isEmpty() ? fallback : value;
    }

    private static List<String> list(String text) {
        List<String> items = new ArrayList<>();
        for (String item : text.split(",")) if (!item.trim().isEmpty()) items.add(item.trim());
        return items;
    }

    private static List<String> expandSets(List<String> names) {
        if (names.size() != 1 || !names.get(0).equals("all")) return names;
        List<String> all = new ArrayList<>();
        for (ParameterSet set : ParameterSet.values()) all.add(set.algorithmName());
        return all;
    }

    private void benchSet(ParameterSet set) {
        try (KeyPair keys = FastSlhDsa.keygen(set)) {
            for (String scenario : scenarios) benchScenario(set, scenario, keys);
        }
    }

    private void benchScenario(ParameterSet set, String scenario, KeyPair keys) {
        switch (scenario) {
            case "keygen":
                report(set, scenario, time(runs, WARMUP_SIGN_CALLS, () -> FastSlhDsa.keygen(set), KeyPair::close));
                break;
            case "sign": {
                Signature[] last = new Signature[1];
                double[] samples = time(runs, WARMUP_SIGN_CALLS, () -> FastSlhDsa.sign(keys.secretKey(), message), result -> last[0] = result);
                check(FastSlhDsa.verify(keys.publicKey(), message, last[0]), "sign: last signature does not verify");
                report(set, scenario, samples);
                break;
            }
            case "verify": {
                Signature signature = FastSlhDsa.sign(keys.secretKey(), message);
                double[] samples = time(runs * VERIFY_RUNS_FACTOR, WARMUP_VERIFY_CALLS,
                    () -> FastSlhDsa.verify(keys.publicKey(), message, signature), valid -> check(valid, "verify failed"));
                report(set, scenario, samples);
                break;
            }
            case "signer_all": benchSigner(set, scenario, threadsAll, keys); break;
            default:
                if (!scenario.matches("signer_[0-9]+")) throw new IllegalArgumentException("unknown scenario '" + scenario + "'");
                benchSigner(set, scenario, Integer.parseInt(scenario.substring("signer_".length())), keys);
        }
    }

    private void benchSigner(ParameterSet set, String scenario, int threads, KeyPair keys) {
        if (threads < 1 || threads > Signer.THREADS_MAX) {
            throw new IllegalArgumentException(scenario + " needs 1.." + Signer.THREADS_MAX + " threads, got " + threads);
        }
        try (Signer signer = Signer.create(keys.secretKey(), threads, CACHE_LAYERS)) {
            Signature[] last = new Signature[1];
            double[] samples = time(runs, WARMUP_SIGN_CALLS, () -> signer.sign(message), result -> last[0] = result);
            check(FastSlhDsa.verify(keys.publicKey(), message, last[0]), scenario + ": last signature does not verify");
            report(set, scenario, samples);
        }
    }

    interface Consumer<T> {
        void accept(T value);
    }

    /** Warms up (JIT: at least one second and warmupCalls calls), then times one call per run. */
    private static <T> double[] time(int count, int warmupCalls, Supplier<T> operation, Consumer<T> after) {
        long warmupStart = System.nanoTime();
        for (int calls = 0; calls < WARMUP_CALLS_MIN || calls < warmupCalls || System.nanoTime() - warmupStart < WARMUP_NANOS; calls++) {
            after.accept(operation.get());
        }
        double[] samples = new double[count];
        for (int index = 0; index < count; index++) {
            long start = System.nanoTime();
            T result = operation.get();
            long elapsed = System.nanoTime() - start;
            after.accept(result);
            samples[index] = elapsed / NANOS_PER_MILLISECOND;
        }
        return samples;
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private void report(ParameterSet set, String scenario, double[] samples) {
        Arrays.sort(samples);
        double median = samples[samples.length / 2];
        double min = samples[0];
        check(Double.isFinite(min) && min >= 0 && median >= min, "bad timing");
        System.out.println("{\"language\":" + json(LANGUAGE) + ",\"platform\":" + json(platform) + ",\"cpu\":" + json(cpu)
            + ",\"cores\":" + cores + ",\"library_commit\":" + json(commit) + ",\"parameter_set\":" + json(set.algorithmName())
            + ",\"scenario\":" + json(scenario) + ",\"runs\":" + samples.length + ",\"median_ms\":" + median + ",\"min_ms\":" + min + "}");
    }

    private static String json(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (char character : text.toCharArray()) {
            if (character == '"' || character == '\\') out.append('\\').append(character);
            else if (character < 0x20) out.append(String.format("\\u%04x", (int) character));
            else out.append(character);
        }
        return out.append('"').toString();
    }
}
