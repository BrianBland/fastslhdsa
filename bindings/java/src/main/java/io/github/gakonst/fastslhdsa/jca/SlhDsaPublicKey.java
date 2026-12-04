package io.github.gakonst.fastslhdsa.jca;

import io.github.gakonst.fastslhdsa.PublicKey;
import java.util.Objects;

/** A JCA public key wrapping a {@link PublicKey}; encoded as the raw FIPS 205 bytes. */
public final class SlhDsaPublicKey implements java.security.PublicKey {
    private static final long serialVersionUID = 1L;
    private final transient PublicKey key;

    /** @param key the key to wrap */
    public SlhDsaPublicKey(PublicKey key) {
        this.key = Objects.requireNonNull(key, "key");
    }

    /** @return the wrapped key */
    public PublicKey key() {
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

    @Override
    public byte[] getEncoded() {
        return key.toBytes();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof SlhDsaPublicKey && key.equals(((SlhDsaPublicKey) other).key);
    }

    @Override
    public int hashCode() {
        return key.hashCode();
    }

    @Override
    public String toString() {
        return key.toString();
    }

    private void writeObject(java.io.ObjectOutputStream out) throws java.io.IOException {
        throw new java.io.NotSerializableException("encode the key with getEncoded()");
    }
}
