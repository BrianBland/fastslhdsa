package io.github.gakonst.fastslhdsa;

import java.nio.ByteBuffer;
import java.util.Objects;

/** A byte range to pass to the library: an array, offset and length. */
final class Input {
    final byte[] array;
    final int offset;
    final int length;

    private Input(byte[] array, int offset, int length) {
        this.array = array;
        this.offset = offset;
        this.length = length;
    }

    static Input of(byte[] array, String name) {
        Objects.requireNonNull(array, name);
        return new Input(array, 0, array.length);
    }

    /**
     * The remaining bytes of a buffer, without moving its position: a heap
     * buffer is passed in place, any other buffer is copied once.
     */
    static Input of(ByteBuffer buffer, String name) {
        Objects.requireNonNull(buffer, name);
        int length = buffer.remaining();
        if (buffer.hasArray()) return new Input(buffer.array(), buffer.arrayOffset() + buffer.position(), length);
        byte[] copy = new byte[length];
        buffer.duplicate().get(copy);
        return new Input(copy, 0, length);
    }

    /** The context bytes, checked against the FIPS 205 bound by the library. */
    static byte[] context(byte[] context) {
        return Objects.requireNonNull(context, "context");
    }
}
