package io.github.gakonst.fastslhdsa;

/** The library's status codes (include/fastslhdsa.h), as carried by {@link FastSlhDsaException}. */
public enum Status {
    /** Success. */
    OK(0),
    /** The signature does not verify; {@code verify} returns false instead of raising it. */
    INVALID_SIGNATURE(-1),
    /** Unknown parameter set, pre-hash function or cache layer count. */
    BAD_PARAM(-2),
    /** A key, seed or output length differs from the parameter set's. */
    BAD_LENGTH(-3),
    /** A required pointer was null. */
    NULL_POINTER(-4),
    /** The context is longer than 255 bytes. */
    CONTEXT_TOO_LONG(-5),
    /** The secret key's PK.root does not match SK.seed and PK.seed. */
    KEY_INCONSISTENT(-6),
    /** A signing self-check failed (hardware fault or memory corruption). */
    FAULT_DETECTED(-7),
    /** The signer's cache failed its check against PK.root. */
    CACHE_MISMATCH(-8),
    /** The operating system's random source failed. */
    RANDOM_UNAVAILABLE(-9),
    /** An output buffer was too small. */
    BUFFER_TOO_SMALL(-10),
    /** Another call is using this signer right now. */
    BUSY(-11),
    /** The native library's ABI version differs from the binding's. */
    ABI_MISMATCH(-12),
    /** The signer is closed (or the secret key destroyed). */
    BAD_HANDLE(-13),
    /** An output buffer overlaps another buffer of the call. */
    OVERLAP(-14),
    /** Thread count above 16 (or negative). */
    BAD_THREAD_COUNT(-15),
    /** The operating system refused to start the signer's worker threads. */
    THREAD_START_FAILED(-16),
    /** A status this binding does not know. */
    UNKNOWN(Integer.MIN_VALUE);

    private final int code;

    Status(int code) {
        this.code = code;
    }

    /** @return the integer status of the C ABI */
    public int code() {
        return code;
    }

    static Status fromCode(int code) {
        for (Status status : values()) {
            if (status.code == code) return status;
        }
        return UNKNOWN;
    }
}
