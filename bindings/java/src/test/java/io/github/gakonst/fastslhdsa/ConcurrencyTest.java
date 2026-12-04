package io.github.gakonst.fastslhdsa;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class ConcurrencyTest {
    private static final int THREADS = 4;
    private static final int SIGNATURES_PER_THREAD = 3;

    @Test
    void oneSignerSharedByThreadsSerializes() throws Exception {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F); Signer signer = Signer.create(pair.secretKey(), 2, 1)) {
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            CountDownLatch start = new CountDownLatch(1);
            List<Future<Boolean>> results = new ArrayList<>();
            for (int thread = 0; thread < THREADS; thread++) {
                byte[] message = ("thread " + thread).getBytes(StandardCharsets.UTF_8);
                results.add(pool.submit(() -> {
                    start.await();
                    boolean ok = true;
                    for (int index = 0; index < SIGNATURES_PER_THREAD; index++) {
                        ok &= FastSlhDsa.verify(pair.publicKey(), message, signer.sign(message));
                    }
                    return ok;
                }));
            }
            start.countDown();
            for (Future<Boolean> result : results) assertTrue(result.get(5, TimeUnit.MINUTES));
            pool.shutdown();
        }
    }

    @Test
    void oneShotSigningIsThreadSafe() throws Exception {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F)) {
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            List<Future<Boolean>> results = new ArrayList<>();
            for (int thread = 0; thread < THREADS; thread++) {
                byte[] message = ("one-shot " + thread).getBytes(StandardCharsets.UTF_8);
                results.add(pool.submit(() -> FastSlhDsa.verify(pair.publicKey(), message, FastSlhDsa.sign(pair.secretKey(), message))));
            }
            for (Future<Boolean> result : results) assertTrue(result.get(5, TimeUnit.MINUTES));
            pool.shutdown();
        }
    }

    @Test
    void closeWhileSigningWaitsAndLaterCallsRaise() throws Exception {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128S)) {
            Signer signer = Signer.create(pair.secretKey(), 1, 0);
            byte[] message = {1, 2, 3};
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            List<Future<Integer>> results = new ArrayList<>();
            for (int thread = 0; thread < THREADS; thread++) {
                results.add(pool.submit(() -> {
                    int signed = 0;
                    try {
                        while (true) {
                            if (!FastSlhDsa.verify(pair.publicKey(), message, signer.sign(message))) return -1;
                            signed++;
                        }
                    } catch (FastSlhDsaException.ClosedException closed) {
                        return signed;
                    }
                }));
            }
            Thread.sleep(300);
            signer.close();
            for (Future<Integer> result : results) assertTrue(result.get(5, TimeUnit.MINUTES) >= 0);
            pool.shutdown();
            assertThrows(FastSlhDsaException.ClosedException.class, () -> signer.sign(message));
        }
    }

    @Test
    void destroyWhileSigningNeverSignsWithAWipedKey() throws Exception {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F)) {
            SecretKey key = SecretKey.fromBytes(ParameterSet.SHA2_128F, pair.secretKey().toBytes());
            byte[] message = {9};
            ExecutorService pool = Executors.newFixedThreadPool(2);
            Future<Boolean> worker = pool.submit(() -> {
                try {
                    while (true) {
                        if (!FastSlhDsa.verify(pair.publicKey(), message, FastSlhDsa.sign(key, message))) return false;
                    }
                } catch (FastSlhDsaException.ClosedException destroyed) {
                    return true;
                }
            });
            Thread.sleep(200);
            key.destroy();
            assertTrue(worker.get(5, TimeUnit.MINUTES));
            pool.shutdown();
        }
    }
}
