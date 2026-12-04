package io.github.gakonst.fastslhdsa;

/**
 * The twelve SLH-DSA parameter sets of FIPS 205 table 2, with their byte
 * lengths. {@link #SHA2_128S} is the default.
 */
public enum ParameterSet {
    /** SLH-DSA-SHA2-128s, the default: small signatures, slower signing. */
    SHA2_128S(1, "SLH-DSA-SHA2-128s", 32, 64, 48, 7856),
    /** SLH-DSA-SHA2-128f. */
    SHA2_128F(2, "SLH-DSA-SHA2-128f", 32, 64, 48, 17088),
    /** SLH-DSA-SHA2-192s. */
    SHA2_192S(3, "SLH-DSA-SHA2-192s", 48, 96, 72, 16224),
    /** SLH-DSA-SHA2-192f. */
    SHA2_192F(4, "SLH-DSA-SHA2-192f", 48, 96, 72, 35664),
    /** SLH-DSA-SHA2-256s. */
    SHA2_256S(5, "SLH-DSA-SHA2-256s", 64, 128, 96, 29792),
    /** SLH-DSA-SHA2-256f. */
    SHA2_256F(6, "SLH-DSA-SHA2-256f", 64, 128, 96, 49856),
    /** SLH-DSA-SHAKE-128s. */
    SHAKE_128S(7, "SLH-DSA-SHAKE-128s", 32, 64, 48, 7856),
    /** SLH-DSA-SHAKE-128f. */
    SHAKE_128F(8, "SLH-DSA-SHAKE-128f", 32, 64, 48, 17088),
    /** SLH-DSA-SHAKE-192s. */
    SHAKE_192S(9, "SLH-DSA-SHAKE-192s", 48, 96, 72, 16224),
    /** SLH-DSA-SHAKE-192f. */
    SHAKE_192F(10, "SLH-DSA-SHAKE-192f", 48, 96, 72, 35664),
    /** SLH-DSA-SHAKE-256s. */
    SHAKE_256S(11, "SLH-DSA-SHAKE-256s", 64, 128, 96, 29792),
    /** SLH-DSA-SHAKE-256f. */
    SHAKE_256F(12, "SLH-DSA-SHAKE-256f", 64, 128, 96, 49856);

    /** The documented default parameter set. */
    public static final ParameterSet DEFAULT = SHA2_128S;

    final int code;
    private final String algorithmName;
    private final int publicKeyBytes;
    private final int secretKeyBytes;
    private final int seedBytes;
    private final int signatureBytes;

    ParameterSet(int code, String algorithmName, int publicKeyBytes, int secretKeyBytes, int seedBytes, int signatureBytes) {
        this.code = code;
        this.algorithmName = algorithmName;
        this.publicKeyBytes = publicKeyBytes;
        this.secretKeyBytes = secretKeyBytes;
        this.seedBytes = seedBytes;
        this.signatureBytes = signatureBytes;
    }

    /** @return the FIPS 205 name, such as {@code SLH-DSA-SHA2-128s} */
    public String algorithmName() {
        return algorithmName;
    }

    /** @return public key length in bytes (2n) */
    public int publicKeyBytes() {
        return publicKeyBytes;
    }

    /** @return secret key length in bytes (4n) */
    public int secretKeyBytes() {
        return secretKeyBytes;
    }

    /** @return key generation seed length in bytes (3n: SK.seed || SK.prf || PK.seed) */
    public int seedBytes() {
        return seedBytes;
    }

    /** @return signature length in bytes */
    public int signatureBytes() {
        return signatureBytes;
    }

    /**
     * The parameter set of a FIPS 205 name.
     *
     * @param algorithmName a name such as {@code SLH-DSA-SHA2-128s} (exact, case sensitive)
     * @return the parameter set
     * @throws IllegalArgumentException for an unknown name
     */
    public static ParameterSet fromAlgorithmName(String algorithmName) {
        for (ParameterSet set : values()) {
            if (set.algorithmName.equals(algorithmName)) return set;
        }
        throw new IllegalArgumentException("unknown SLH-DSA parameter set: " + algorithmName);
    }

    @Override
    public String toString() {
        return algorithmName;
    }
}
