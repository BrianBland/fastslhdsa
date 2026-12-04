package io.github.gakonst.fastslhdsa;

import java.lang.ref.Cleaner;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Repeated signing with one secret key: the fastest path. It holds a
 * validated copy of the key, worker threads and a verified cache of the top
 * hypertree layers in native memory.
 *
 * <p>Use it in try-with-resources: {@link #close()} stops the threads and
 * zeroizes and frees the native memory; it is idempotent, and a signer that
 * becomes unreachable unclosed is closed by a cleaner. Calls after close raise
 * {@link FastSlhDsaException.ClosedException}.
 *
 * <p>Thread-safe: calls from several threads are serialized by a lock (the
 * signer already uses its own threads for one signature), and close waits
 * for a running call, so the native memory is never freed under a call.
 */
public final class Signer implements AutoCloseable {
    /** Default thread count: min(logical CPUs, 8). */
    public static final int THREADS_AUTO = 0;
    /** The most threads a signer runs, the calling thread included. */
    public static final int THREADS_MAX = 16;
    /** Cache layer count with the fastest signing (about 0.5 to 1.3 MiB for the s sets). */
    public static final int CACHE_LAYERS_MAX = 2;
    private static final Cleaner CLEANER = Cleaner.create();
    private static final byte[] NO_CONTEXT = new byte[0];

    private final ParameterSet parameterSet;
    private final PublicKey publicKey;
    private final Handle handle;
    private final Cleaner.Cleanable cleanable;

    /** The native memory and the lock that guards it; referenced by the cleaner, never by the Signer's users. */
    private static final class Handle implements Runnable {
        final ReentrantLock lock = new ReentrantLock();
        long memory;

        Handle(long memory) {
            this.memory = memory;
        }

        /** Destroys the signer; runs at most once (close or cleaner). */
        @Override
        public void run() {
            lock.lock();
            try {
                if (memory == 0) return;
                int status = Native.signerDestroy(memory);
                memory = 0;
                // destroy cannot be BUSY under the lock; any other failure leaks the memory rather than freeing it live
                if (status != Native.OK) throw FastSlhDsaException.of(status, "signer close");
            } finally {
                lock.unlock();
            }
        }
    }

    private Signer(ParameterSet parameterSet, PublicKey publicKey, long memory) {
        this.parameterSet = parameterSet;
        this.publicKey = publicKey;
        this.handle = new Handle(memory);
        this.cleanable = CLEANER.register(this, handle);
    }

    /**
     * A signer with {@link #THREADS_AUTO} threads and {@link #CACHE_LAYERS_MAX} cache layers.
     *
     * @param secretKey the signing key (copied into the signer; the caller may destroy it afterwards)
     * @return the signer
     */
    public static Signer create(SecretKey secretKey) {
        return create(secretKey, THREADS_AUTO, CACHE_LAYERS_MAX);
    }

    /**
     * A signer. Building the cache takes much longer than one signature.
     *
     * @param secretKey the signing key (copied into the signer)
     * @param threads 0 for min(logical CPUs, 8), 1 for no extra thread, at most {@link #THREADS_MAX}
     * @param cacheLayers top hypertree layers to cache: 0, 1 or {@link #CACHE_LAYERS_MAX}
     * @return the signer
     * @throws FastSlhDsaException.InvalidArgumentException for a bad thread or cache layer count
     * @throws FastSlhDsaException.InvalidKeyException for an inconsistent key
     */
    public static Signer create(SecretKey secretKey, int threads, int cacheLayers) {
        Objects.requireNonNull(secretKey, "secretKey");
        ParameterSet set = secretKey.parameterSet();
        int[] status = new int[1];
        long memory = secretKey.use(keyBytes -> Native.signerCreate(set.code, keyBytes, threads, cacheLayers, status));
        if (status[0] != Native.OK) throw FastSlhDsaException.of(status[0], "signer");
        if (memory == 0) throw new IllegalStateException("fastslhdsa: signer creation returned no memory");
        return new Signer(set, secretKey.publicKey(), memory);
    }

    /** @return the signer's parameter set */
    public ParameterSet parameterSet() {
        return parameterSet;
    }

    /** @return the public key of the signer's secret key (available after close) */
    public PublicKey publicKey() {
        return publicKey;
    }

    /** @return true once closed */
    public boolean isClosed() {
        handle.lock.lock();
        try {
            return handle.memory == 0;
        } finally {
            handle.lock.unlock();
        }
    }

    /** Hedged signing with an empty context. @param message the message @return the signature */
    public Signature sign(byte[] message) {
        return sign(0, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Hedged signing. @param message the message @param context the context, 0 to 255 bytes @return the signature */
    public Signature sign(byte[] message, byte[] context) {
        return sign(0, null, Input.of(message, "message"), Input.context(context));
    }

    /** Hedged signing of a buffer's remaining bytes (position not moved). @param message the message @return the signature */
    public Signature sign(ByteBuffer message) {
        return sign(0, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Hedged signing of a buffer with a context. @param message the message @param context the context @return the signature */
    public Signature sign(ByteBuffer message, byte[] context) {
        return sign(0, null, Input.of(message, "message"), Input.context(context));
    }

    /** Deterministic signing. @param message the message @return the signature */
    public Signature signDeterministic(byte[] message) {
        return sign(Native.MODE_DETERMINISTIC, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Deterministic signing with a context. @param message the message @param context the context @return the signature */
    public Signature signDeterministic(byte[] message, byte[] context) {
        return sign(Native.MODE_DETERMINISTIC, null, Input.of(message, "message"), Input.context(context));
    }

    /** Hedged HashSLH-DSA signing of the message. @param preHash the function @param message the message @return the signature */
    public Signature signPrehash(PreHash preHash, byte[] message) {
        return sign(Native.MODE_PREHASH, Objects.requireNonNull(preHash, "preHash"), Input.of(message, "message"), NO_CONTEXT);
    }

    /** Hedged HashSLH-DSA signing with a context. @param preHash the function @param message the message @param context the context @return the signature */
    public Signature signPrehash(PreHash preHash, byte[] message, byte[] context) {
        return sign(Native.MODE_PREHASH, Objects.requireNonNull(preHash, "preHash"), Input.of(message, "message"),
            Input.context(context));
    }

    /** Deterministic HashSLH-DSA signing. @param preHash the function @param message the message @return the signature */
    public Signature signPrehashDeterministic(PreHash preHash, byte[] message) {
        return sign(Native.MODE_PREHASH | Native.MODE_DETERMINISTIC, Objects.requireNonNull(preHash, "preHash"),
            Input.of(message, "message"), NO_CONTEXT);
    }

    /** Deterministic HashSLH-DSA signing with a context. @param preHash the function @param message the message @param context the context @return the signature */
    public Signature signPrehashDeterministic(PreHash preHash, byte[] message, byte[] context) {
        return sign(Native.MODE_PREHASH | Native.MODE_DETERMINISTIC, Objects.requireNonNull(preHash, "preHash"),
            Input.of(message, "message"), Input.context(context));
    }

    private Signature sign(int mode, PreHash preHash, Input message, byte[] context) {
        int preHashCode = preHash == null ? Native.PREHASH_NONE : preHash.code;
        byte[] signature = new byte[parameterSet.signatureBytes()];
        int status;
        handle.lock.lock();
        try {
            if (handle.memory == 0) throw FastSlhDsaException.of(Status.BAD_HANDLE.code(), "signer closed");
            status = Native.signerSign(handle.memory, mode, preHashCode, message.array, message.offset, message.length,
                context, signature);
        } finally {
            handle.lock.unlock();
        }
        FastSlhDsa.check(status, "signer sign");
        return Signature.wrap(signature);
    }

    /** Stops the threads, zeroizes and frees the native memory; waits for a running call. Idempotent. */
    @Override
    public void close() {
        cleanable.clean();
    }

    @Override
    public String toString() {
        return "Signer[" + parameterSet + (isClosed() ? ", closed]" : "]");
    }
}
