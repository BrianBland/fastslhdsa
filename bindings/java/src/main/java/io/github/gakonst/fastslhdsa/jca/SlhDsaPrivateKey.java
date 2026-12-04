package io.github.gakonst.fastslhdsa.jca;

import io.github.gakonst.fastslhdsa.SecretKey;
import java.util.Objects;

/**
 * A JCA private key wrapping a {@link SecretKey}. Not serializable (Java
 * serialization throws), redacted in toString, destroyed with the wrapped key.
 */
public final class SlhDsaPrivateKey implements java.security.PrivateKey {
    private static final long serialVersionUID = 1L;
    private final transient SecretKey key;

    /** @param key the key to wrap (not copied: destroying either destroys both) */
    public SlhDsaPrivateKey(SecretKey key) {
        this.key = Objects.requireNonNull(key, "key");
    }

    /** @return the wrapped key */
    public SecretKey key() {
        return key;
    }

    @Override
    public String getAlgorithm() {
        return key.parameterSet().algorithmName();
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    /** @return a copy of the raw secret key; the caller should wipe it */
    @Override
    public byte[] getEncoded() {
        return key.toBytes();
    }

    @Override
    public void destroy() {
        key.destroy();
    }

    @Override
    public boolean isDestroyed() {
        return key.isDestroyed();
    }

    @Override
    public String toString() {
        return key.toString();
    }

    private void writeObject(java.io.ObjectOutputStream out) throws java.io.IOException {
        throw new java.io.NotSerializableException("secret keys are not serializable");
    }
}
