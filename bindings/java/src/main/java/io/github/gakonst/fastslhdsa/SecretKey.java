package io.github.gakonst.fastslhdsa;

import java.lang.ref.Cleaner;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import javax.security.auth.Destroyable;

/**
 * An SLH-DSA secret key (SK.seed || SK.prf || PK.seed || PK.root), checked
 * for consistency by the library when it is made. Its bytes never appear in
 * {@link #toString()}; {@link #toBytes()} is the one way to export them.
 * {@link #destroy()} (or {@link #close()}) zeroizes the key; the key is also
 * zeroized when it becomes unreachable. Not serializable. Thread-safe:
 * signing threads share the key, and destroy waits for running calls.
 */
public final class SecretKey implements AutoCloseable, Destroyable {
    private static final Cleaner CLEANER = Cleaner.create();

    private final ParameterSet parameterSet;
    private final byte[] bytes;
    private final PublicKey publicKey;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final Cleaner.Cleanable cleanable;
    private boolean destroyed;

    private SecretKey(ParameterSet parameterSet, byte[] bytes, PublicKey publicKey) {
        this.parameterSet = parameterSet;
        this.bytes = bytes;
        this.publicKey = publicKey;
        this.cleanable = CLEANER.register(this, new Wipe(bytes));
    }

    /** Zeroizes the key bytes; holds no reference to the key itself. */
    private static final class Wipe implements Runnable {
        private final byte[] bytes;

        Wipe(byte[] bytes) {
            this.bytes = bytes;
        }

        @Override
        public void run() {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * A secret key from its encoding; the bytes are copied and the library
     * recomputes PK.root to check them.
     *
     * @param parameterSet the key's parameter set
     * @param bytes exactly {@link ParameterSet#secretKeyBytes()} bytes
     * @return the key
     * @throws FastSlhDsaException.InvalidArgumentException for a wrong length
     * @throws FastSlhDsaException.InvalidKeyException when PK.root does not match
     */
    public static SecretKey fromBytes(ParameterSet parameterSet, byte[] bytes) {
        Objects.requireNonNull(parameterSet, "parameterSet");
        Objects.requireNonNull(bytes, "bytes");
        byte[] copy = bytes.clone();
        byte[] publicKeyBytes = new byte[parameterSet.publicKeyBytes()];
        int status = Native.publicKeyFromSecretKey(parameterSet.code, copy, publicKeyBytes);
        if (status != Native.OK) {
            Arrays.fill(copy, (byte) 0);
            throw FastSlhDsaException.of(status, "secret key");
        }
        return new SecretKey(parameterSet, copy, PublicKey.wrap(parameterSet, publicKeyBytes));
    }

    /** Takes ownership of bytes, which the library just wrote. */
    static SecretKey wrap(ParameterSet parameterSet, byte[] bytes, PublicKey publicKey) {
        assert bytes.length == parameterSet.secretKeyBytes();
        return new SecretKey(parameterSet, bytes, publicKey);
    }

    /** @return the key's parameter set */
    public ParameterSet parameterSet() {
        return parameterSet;
    }

    /** @return the public key of this secret key (available after destroy) */
    public PublicKey publicKey() {
        return publicKey;
    }

    /**
     * Exports the secret key. The caller owns the copy and should wipe it.
     *
     * @return a copy of the encoded secret key
     * @throws FastSlhDsaException.ClosedException after {@link #destroy()}
     */
    public byte[] toBytes() {
        lock.readLock().lock();
        try {
            checkLive();
            return bytes.clone();
        } finally {
            lock.readLock().unlock();
        }
    }

    /** A call that reads the key bytes; runs while the key cannot be destroyed. */
    interface KeyUse<T> {
        T apply(byte[] keyBytes);
    }

    <T> T use(KeyUse<T> use) {
        lock.readLock().lock();
        try {
            checkLive();
            return use.apply(bytes);
        } finally {
            lock.readLock().unlock();
        }
    }

    private void checkLive() {
        if (destroyed) throw FastSlhDsaException.of(Status.BAD_HANDLE.code(), "secret key destroyed");
    }

    /** Zeroizes the key; later uses raise {@link FastSlhDsaException.ClosedException}. Idempotent. */
    @Override
    public void destroy() {
        lock.writeLock().lock();
        try {
            destroyed = true;
            cleanable.clean();
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public boolean isDestroyed() {
        lock.readLock().lock();
        try {
            return destroyed;
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Same as {@link #destroy()}. */
    @Override
    public void close() {
        destroy();
    }

    /** Identity comparison only: secret keys are not compared by content. */
    @Override
    public boolean equals(Object other) {
        return this == other;
    }

    @Override
    public int hashCode() {
        return System.identityHashCode(this);
    }

    @Override
    public String toString() {
        return "SecretKey[" + parameterSet + ", redacted]";
    }
}
