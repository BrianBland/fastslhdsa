package io.github.gakonst.fastslhdsa;

import java.util.Arrays;
import java.util.Objects;

/**
 * An immutable SLH-DSA signature. {@link FastSlhDsa#sign} returns one of
 * exactly the parameter set's length; {@link #fromBytes} accepts any bytes,
 * because verifying a signature of the wrong length returns false.
 */
public final class Signature {
    private final byte[] bytes;

    private Signature(byte[] bytes) {
        this.bytes = bytes;
    }

    /**
     * A signature from received bytes; they are copied.
     *
     * @param bytes the signature as received
     * @return the signature
     */
    public static Signature fromBytes(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        return new Signature(bytes.clone());
    }

    static Signature wrap(byte[] bytes) {
        return new Signature(bytes);
    }

    /** @return a copy of the signature bytes */
    public byte[] toBytes() {
        return bytes.clone();
    }

    /** @return the signature length in bytes */
    public int length() {
        return bytes.length;
    }

    byte[] bytesUnsafe() {
        return bytes;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Signature && Arrays.equals(bytes, ((Signature) other).bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "Signature[" + bytes.length + " bytes]";
    }
}
