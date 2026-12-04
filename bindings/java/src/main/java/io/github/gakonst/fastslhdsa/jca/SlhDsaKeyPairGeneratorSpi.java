package io.github.gakonst.fastslhdsa.jca;

import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.KeyPair;
import io.github.gakonst.fastslhdsa.ParameterSet;
import java.security.InvalidParameterException;
import java.security.KeyPairGeneratorSpi;
import java.security.SecureRandom;

/** Key pairs from the library's operating system randomness; a SecureRandom passed to initialize is not used. */
final class SlhDsaKeyPairGeneratorSpi extends KeyPairGeneratorSpi {
    private final ParameterSet set;

    SlhDsaKeyPairGeneratorSpi(ParameterSet set) {
        this.set = set;
    }

    @Override
    public void initialize(int keysize, SecureRandom random) {
        if (keysize != set.publicKeyBytes() * 4) {
            throw new InvalidParameterException("key size of " + set + " is fixed at " + set.publicKeyBytes() * 4 + " bits");
        }
    }

    @Override
    public java.security.KeyPair generateKeyPair() {
        KeyPair pair = FastSlhDsa.keygen(set);
        return new java.security.KeyPair(new SlhDsaPublicKey(pair.publicKey()), new SlhDsaPrivateKey(pair.secretKey()));
    }
}
