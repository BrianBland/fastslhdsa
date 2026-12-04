package io.github.gakonst.fastslhdsa;

import java.util.Arrays;
import java.util.Objects;

/** An immutable SLH-DSA public key (PK.seed || PK.root) of one parameter set. */
public final class PublicKey {
    private final ParameterSet parameterSet;
    private final byte[] bytes;

    private PublicKey(ParameterSet parameterSet, byte[] bytes) {
        this.parameterSet = parameterSet;
        this.bytes = bytes;
    }

    /**
     * A public key from its encoding; the bytes are copied.
     *
     * @param parameterSet the key's parameter set
     * @param bytes exactly {@link ParameterSet#publicKeyBytes()} bytes
     * @return the key
     * @throws FastSlhDsaException.InvalidArgumentException for a wrong length
     */
    public static PublicKey fromBytes(ParameterSet parameterSet, byte[] bytes) {
        Objects.requireNonNull(parameterSet, "parameterSet");
        Objects.requireNonNull(bytes, "bytes");
        if (bytes.length != parameterSet.publicKeyBytes()) {
            throw FastSlhDsaException.of(Status.BAD_LENGTH.code(), "public key of " + bytes.length + " bytes for " + parameterSet);
        }
        return new PublicKey(parameterSet, bytes.clone());
    }

    /** Takes ownership of bytes, which the library just wrote. */
    static PublicKey wrap(ParameterSet parameterSet, byte[] bytes) {
        assert bytes.length == parameterSet.publicKeyBytes();
        return new PublicKey(parameterSet, bytes);
    }

    /** @return the key's parameter set */
    public ParameterSet parameterSet() {
        return parameterSet;
    }

    /** @return a copy of the encoded key */
    public byte[] toBytes() {
        return bytes.clone();
    }

    /** The internal array, never handed out. */
    byte[] bytesUnsafe() {
        return bytes;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof PublicKey)) return false;
        PublicKey key = (PublicKey) other;
        return parameterSet == key.parameterSet && Arrays.equals(bytes, key.bytes);
    }

    @Override
    public int hashCode() {
        return 31 * parameterSet.hashCode() + Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "PublicKey[" + parameterSet + ", " + Hex.encode(bytes) + "]";
    }
}
