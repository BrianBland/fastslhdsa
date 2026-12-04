package io.github.gakonst.fastslhdsa;

/** A public key and the secret key it belongs to. Closing it destroys the secret key. */
public final class KeyPair implements AutoCloseable {
    private final PublicKey publicKey;
    private final SecretKey secretKey;

    KeyPair(PublicKey publicKey, SecretKey secretKey) {
        assert publicKey.equals(secretKey.publicKey());
        this.publicKey = publicKey;
        this.secretKey = secretKey;
    }

    /** @return the public key */
    public PublicKey publicKey() {
        return publicKey;
    }

    /** @return the secret key */
    public SecretKey secretKey() {
        return secretKey;
    }

    /** Destroys (zeroizes) the secret key. Idempotent. */
    @Override
    public void close() {
        secretKey.destroy();
    }

    @Override
    public String toString() {
        return "KeyPair[" + publicKey + ", SecretKey[redacted]]";
    }
}
