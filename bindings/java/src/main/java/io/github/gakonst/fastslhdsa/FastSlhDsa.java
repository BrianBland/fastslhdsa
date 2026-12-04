package io.github.gakonst.fastslhdsa;

import java.nio.ByteBuffer;
import java.util.Objects;

/**
 * One-shot SLH-DSA (FIPS 205): key generation, signing and verification.
 *
 * <p>Every key carries its {@link ParameterSet}, so a key of one set cannot
 * be used with another. Signing is hedged (fresh randomness per signature)
 * unless the method says {@code Deterministic}; every signature is
 * self-checked by the library before it is returned. The context string is
 * optional (0 to 255 bytes; empty when omitted). All methods are thread-safe.
 * For repeated signing with one key use {@link Signer}, which is faster.
 */
public final class FastSlhDsa {
    /** The longest context string FIPS 205 allows, in bytes. */
    public static final int CONTEXT_BYTES_MAX = 255;
    /** This binding's version (the package version). */
    public static final String BINDING_VERSION = "0.1.0";
    private static final byte[] NO_CONTEXT = new byte[0];

    private FastSlhDsa() {}

    /** @return the native library's version, such as {@code 0.1.0} */
    public static String libraryVersion() {
        return Native.libraryVersion();
    }

    /** @return the SHA-256 code path the library picked for this CPU, such as {@code avx512_sha} */
    public static String cpuVariant() {
        return Native.libraryCpuVariant();
    }

    // ------------------------------------------------------------ keys

    /** @return a fresh key pair of the default set {@link ParameterSet#SHA2_128S} */
    public static KeyPair keygen() {
        return keygen(ParameterSet.DEFAULT);
    }

    /**
     * A fresh key pair from operating system randomness.
     *
     * @param parameterSet the parameter set
     * @return the key pair
     * @throws FastSlhDsaException.RandomUnavailableException when the OS random source fails
     */
    public static KeyPair keygen(ParameterSet parameterSet) {
        Objects.requireNonNull(parameterSet, "parameterSet");
        byte[] publicKey = new byte[parameterSet.publicKeyBytes()];
        byte[] secretKey = new byte[parameterSet.secretKeyBytes()];
        check(Native.keygen(parameterSet.code, publicKey, secretKey), "keygen");
        PublicKey pk = PublicKey.wrap(parameterSet, publicKey);
        return new KeyPair(pk, SecretKey.wrap(parameterSet, secretKey, pk));
    }

    /**
     * The key pair of a seed (slh_keygen_internal), for derivation and known-answer tests.
     *
     * @param parameterSet the parameter set
     * @param seed SK.seed || SK.prf || PK.seed, exactly {@link ParameterSet#seedBytes()} bytes
     * @return the key pair
     * @throws FastSlhDsaException.InvalidArgumentException for a wrong seed length
     */
    public static KeyPair keygenFromSeed(ParameterSet parameterSet, byte[] seed) {
        Objects.requireNonNull(parameterSet, "parameterSet");
        Objects.requireNonNull(seed, "seed");
        byte[] publicKey = new byte[parameterSet.publicKeyBytes()];
        byte[] secretKey = new byte[parameterSet.secretKeyBytes()];
        check(Native.keygenFromSeed(parameterSet.code, seed, publicKey, secretKey), "keygenFromSeed");
        PublicKey pk = PublicKey.wrap(parameterSet, publicKey);
        return new KeyPair(pk, SecretKey.wrap(parameterSet, secretKey, pk));
    }

    // ------------------------------------------------------------ signing

    /** Hedged signing (slh_sign) with an empty context. @param secretKey the key @param message the message @return the signature */
    public static Signature sign(SecretKey secretKey, byte[] message) {
        return sign(0, secretKey, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /**
     * Hedged signing (slh_sign, FIPS 205 algorithm 22).
     *
     * @param secretKey the signing key
     * @param message the message
     * @param context the context string, 0 to 255 bytes
     * @return the signature
     * @throws FastSlhDsaException.InvalidArgumentException for a context over 255 bytes
     * @throws FastSlhDsaException.ClosedException for a destroyed key
     * @throws FastSlhDsaException.FaultDetectedException when a self-check failed
     */
    public static Signature sign(SecretKey secretKey, byte[] message, byte[] context) {
        return sign(0, secretKey, null, Input.of(message, "message"), Input.context(context));
    }

    /** Hedged signing of a buffer's remaining bytes (its position is not moved). @param secretKey the key @param message the message @return the signature */
    public static Signature sign(SecretKey secretKey, ByteBuffer message) {
        return sign(0, secretKey, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Hedged signing of a buffer's remaining bytes with a context. @param secretKey the key @param message the message @param context the context @return the signature */
    public static Signature sign(SecretKey secretKey, ByteBuffer message, byte[] context) {
        return sign(0, secretKey, null, Input.of(message, "message"), Input.context(context));
    }

    /** Deterministic signing (opt_rand = PK.seed): equal inputs give equal signatures. @param secretKey the key @param message the message @return the signature */
    public static Signature signDeterministic(SecretKey secretKey, byte[] message) {
        return sign(Native.MODE_DETERMINISTIC, secretKey, null, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Deterministic signing with a context. @param secretKey the key @param message the message @param context the context @return the signature */
    public static Signature signDeterministic(SecretKey secretKey, byte[] message, byte[] context) {
        return sign(Native.MODE_DETERMINISTIC, secretKey, null, Input.of(message, "message"), Input.context(context));
    }

    /**
     * Hedged HashSLH-DSA signing (hash_slh_sign, algorithm 23). Pass the
     * message itself: the library computes its digest with preHash.
     *
     * @param secretKey the signing key
     * @param preHash the pre-hash function
     * @param message the message (not a digest)
     * @return the signature
     */
    public static Signature signPrehash(SecretKey secretKey, PreHash preHash, byte[] message) {
        return sign(Native.MODE_PREHASH, secretKey, preHash, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Hedged HashSLH-DSA signing with a context. @param secretKey the key @param preHash the function @param message the message @param context the context @return the signature */
    public static Signature signPrehash(SecretKey secretKey, PreHash preHash, byte[] message, byte[] context) {
        return sign(Native.MODE_PREHASH, secretKey, preHash, Input.of(message, "message"), Input.context(context));
    }

    /** Deterministic HashSLH-DSA signing. @param secretKey the key @param preHash the function @param message the message @return the signature */
    public static Signature signPrehashDeterministic(SecretKey secretKey, PreHash preHash, byte[] message) {
        return sign(Native.MODE_PREHASH | Native.MODE_DETERMINISTIC, secretKey, preHash, Input.of(message, "message"), NO_CONTEXT);
    }

    /** Deterministic HashSLH-DSA signing with a context. @param secretKey the key @param preHash the function @param message the message @param context the context @return the signature */
    public static Signature signPrehashDeterministic(SecretKey secretKey, PreHash preHash, byte[] message, byte[] context) {
        return sign(Native.MODE_PREHASH | Native.MODE_DETERMINISTIC, secretKey, preHash, Input.of(message, "message"),
            Input.context(context));
    }

    private static Signature sign(int mode, SecretKey secretKey, PreHash preHash, Input message, byte[] context) {
        Objects.requireNonNull(secretKey, "secretKey");
        if ((mode & Native.MODE_PREHASH) != 0) Objects.requireNonNull(preHash, "preHash");
        ParameterSet set = secretKey.parameterSet();
        int preHashCode = preHash == null ? Native.PREHASH_NONE : preHash.code;
        byte[] signature = new byte[set.signatureBytes()];
        int status = secretKey.use(keyBytes -> Native.sign(mode, set.code, preHashCode, keyBytes, message.array,
            message.offset, message.length, context, signature));
        check(status, "sign");
        return Signature.wrap(signature);
    }

    // ------------------------------------------------------------ verification

    /**
     * Verifies a signature over a message with an empty context.
     *
     * @param publicKey the public key
     * @param message the message
     * @param signature the signature
     * @return true only for a valid signature; false for an invalid one, including one of the wrong length
     */
    public static boolean verify(PublicKey publicKey, byte[] message, Signature signature) {
        return verify(publicKey, null, Input.of(message, "message"), sigInput(signature), NO_CONTEXT);
    }

    /**
     * Verifies a signature (slh_verify, algorithm 24).
     *
     * @param publicKey the public key
     * @param message the message
     * @param signature the signature
     * @param context the context string used when signing
     * @return true only for a valid signature
     * @throws FastSlhDsaException.InvalidArgumentException for a context over 255 bytes
     */
    public static boolean verify(PublicKey publicKey, byte[] message, Signature signature, byte[] context) {
        return verify(publicKey, null, Input.of(message, "message"), sigInput(signature), Input.context(context));
    }

    /** Verifies signature bytes as received. @param publicKey the key @param message the message @param signature the signature bytes @return true only for a valid signature */
    public static boolean verify(PublicKey publicKey, byte[] message, byte[] signature) {
        return verify(publicKey, null, Input.of(message, "message"), Input.of(signature, "signature"), NO_CONTEXT);
    }

    /** Verifies signature bytes with a context. @param publicKey the key @param message the message @param signature the signature bytes @param context the context @return true only for a valid signature */
    public static boolean verify(PublicKey publicKey, byte[] message, byte[] signature, byte[] context) {
        return verify(publicKey, null, Input.of(message, "message"), Input.of(signature, "signature"), Input.context(context));
    }

    /** Verifies the remaining bytes of two buffers (positions not moved). @param publicKey the key @param message the message @param signature the signature @return true only for a valid signature */
    public static boolean verify(PublicKey publicKey, ByteBuffer message, ByteBuffer signature) {
        return verify(publicKey, null, Input.of(message, "message"), Input.of(signature, "signature"), NO_CONTEXT);
    }

    /** Verifies buffers with a context. @param publicKey the key @param message the message @param signature the signature @param context the context @return true only for a valid signature */
    public static boolean verify(PublicKey publicKey, ByteBuffer message, ByteBuffer signature, byte[] context) {
        return verify(publicKey, null, Input.of(message, "message"), Input.of(signature, "signature"), Input.context(context));
    }

    /** Verifies a HashSLH-DSA signature (algorithm 25); pass the message, not a digest. @param publicKey the key @param preHash the function @param message the message @param signature the signature @return true only for a valid signature */
    public static boolean verifyPrehash(PublicKey publicKey, PreHash preHash, byte[] message, Signature signature) {
        Objects.requireNonNull(preHash, "preHash");
        return verify(publicKey, preHash, Input.of(message, "message"), sigInput(signature), NO_CONTEXT);
    }

    /** Verifies a HashSLH-DSA signature with a context. @param publicKey the key @param preHash the function @param message the message @param signature the signature @param context the context @return true only for a valid signature */
    public static boolean verifyPrehash(PublicKey publicKey, PreHash preHash, byte[] message, Signature signature, byte[] context) {
        Objects.requireNonNull(preHash, "preHash");
        return verify(publicKey, preHash, Input.of(message, "message"), sigInput(signature), Input.context(context));
    }

    private static Input sigInput(Signature signature) {
        return Input.of(Objects.requireNonNull(signature, "signature").bytesUnsafe(), "signature");
    }

    private static boolean verify(PublicKey publicKey, PreHash preHash, Input message, Input signature, byte[] context) {
        Objects.requireNonNull(publicKey, "publicKey");
        int preHashCode = preHash == null ? Native.PREHASH_NONE : preHash.code;
        int status = Native.verify(publicKey.parameterSet().code, preHashCode, publicKey.bytesUnsafe(), message.array,
            message.offset, message.length, context, signature.array, signature.offset, signature.length);
        if (status == Native.OK) return true;
        if (status == Native.INVALID_SIGNATURE) return false;
        throw FastSlhDsaException.of(status, "verify");
    }

    static void check(int status, String operation) {
        if (status != Native.OK) throw FastSlhDsaException.of(status, operation);
    }
}
