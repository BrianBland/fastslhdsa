package io.github.gakonst.fastslhdsa;

/**
 * A failed library call, carrying its {@link Status} and the library's
 * status message. Unchecked: every failure is either a programming error
 * (wrong length, over-long context, closed signer) or an environment failure
 * the caller cannot handle locally (no randomness, detected fault); an
 * invalid signature is not an exception ({@code verify} returns false).
 * Subclasses name the cases a caller may want to tell apart.
 */
public class FastSlhDsaException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final Status status;
    private final int statusCode;

    FastSlhDsaException(int statusCode, String message) {
        super(message);
        this.status = Status.fromCode(statusCode);
        this.statusCode = statusCode;
    }

    /** @return the status of the failed call */
    public Status status() {
        return status;
    }

    /** @return the integer status of the failed call */
    public int statusCode() {
        return statusCode;
    }

    /** Raises the exception of a non-OK status. */
    static FastSlhDsaException of(int statusCode, String operation) {
        String message = operation + ": " + Native.statusMessage(statusCode) + " (status " + statusCode + ")";
        switch (Status.fromCode(statusCode)) {
            case KEY_INCONSISTENT:
                return new InvalidKeyException(statusCode, message);
            case FAULT_DETECTED:
            case CACHE_MISMATCH:
                return new FaultDetectedException(statusCode, message);
            case RANDOM_UNAVAILABLE:
                return new RandomUnavailableException(statusCode, message);
            case BUSY:
                return new BusyException(statusCode, message);
            case BAD_HANDLE:
                return new ClosedException(statusCode, message);
            case BAD_PARAM:
            case BAD_LENGTH:
            case NULL_POINTER:
            case CONTEXT_TOO_LONG:
            case BUFFER_TOO_SMALL:
            case OVERLAP:
            case BAD_THREAD_COUNT:
                return new InvalidArgumentException(statusCode, message);
            default:
                return new FastSlhDsaException(statusCode, message);
        }
    }

    /** A bad argument: wrong key, seed or buffer length, over-long context, bad thread or cache count. */
    public static final class InvalidArgumentException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        InvalidArgumentException(int statusCode, String message) {
            super(statusCode, message);
        }
    }

    /** A secret key whose PK.root does not match its seeds. */
    public static final class InvalidKeyException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        InvalidKeyException(int statusCode, String message) {
            super(statusCode, message);
        }
    }

    /**
     * A signing self-check failed and no signature was released. Retrying is
     * allowed; repeated failures mean broken hardware.
     */
    public static final class FaultDetectedException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        FaultDetectedException(int statusCode, String message) {
            super(statusCode, message);
        }
    }

    /** The operating system's random source failed; nothing was generated. */
    public static final class RandomUnavailableException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        RandomUnavailableException(int statusCode, String message) {
            super(statusCode, message);
        }
    }

    /** Another call is using the signer (cannot happen through {@link Signer}, which serializes calls). */
    public static final class BusyException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        BusyException(int statusCode, String message) {
            super(statusCode, message);
        }
    }

    /** Use of a closed {@link Signer} or a destroyed {@link SecretKey}. */
    public static final class ClosedException extends FastSlhDsaException {
        private static final long serialVersionUID = 1L;

        ClosedException(int statusCode, String message) {
            super(statusCode, message);
        }
    }
}
