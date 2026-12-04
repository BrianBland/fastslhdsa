package io.github.gakonst.fastslhdsa;

/**
 * The pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2). The library
 * hashes the message itself, so a digest of the wrong function or length
 * cannot be passed.
 */
public enum PreHash {
    /** SHA-256. */
    SHA2_256(1, "SHA2-256"),
    /** SHA-384. */
    SHA2_384(2, "SHA2-384"),
    /** SHA-512. */
    SHA2_512(3, "SHA2-512"),
    /** SHA-224. */
    SHA2_224(4, "SHA2-224"),
    /** SHA-512/224. */
    SHA2_512_224(5, "SHA2-512/224"),
    /** SHA-512/256. */
    SHA2_512_256(6, "SHA2-512/256"),
    /** SHA3-224. */
    SHA3_224(7, "SHA3-224"),
    /** SHA3-256. */
    SHA3_256(8, "SHA3-256"),
    /** SHA3-384. */
    SHA3_384(9, "SHA3-384"),
    /** SHA3-512. */
    SHA3_512(10, "SHA3-512"),
    /** SHAKE128 with 256-bit output. */
    SHAKE_128(11, "SHAKE-128"),
    /** SHAKE256 with 512-bit output. */
    SHAKE_256(12, "SHAKE-256");

    final int code;
    private final String functionName;

    PreHash(int code, String functionName) {
        this.code = code;
        this.functionName = functionName;
    }

    /** @return the name NIST uses for the function, such as {@code SHA2-256} */
    public String functionName() {
        return functionName;
    }

    /**
     * The pre-hash function of a NIST name.
     *
     * @param functionName a name such as {@code SHA2-512/256}
     * @return the function
     * @throws IllegalArgumentException for an unknown name
     */
    public static PreHash fromFunctionName(String functionName) {
        for (PreHash preHash : values()) {
            if (preHash.functionName.equals(functionName)) return preHash;
        }
        throw new IllegalArgumentException("unknown pre-hash function: " + functionName);
    }
}
