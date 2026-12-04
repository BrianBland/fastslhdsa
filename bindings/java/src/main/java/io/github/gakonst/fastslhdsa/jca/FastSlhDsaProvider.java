package io.github.gakonst.fastslhdsa.jca;

import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.ParameterSet;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.List;
import java.util.Map;

/**
 * JCA provider {@value #NAME}: {@code Signature.getInstance("SLH-DSA-SHA2-128s", new FastSlhDsaProvider())}
 * and {@code KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s", ...)} for all twelve sets.
 * Keys are {@link SlhDsaPublicKey} and {@link SlhDsaPrivateKey} (format {@code RAW}).
 */
public final class FastSlhDsaProvider extends Provider {
    private static final long serialVersionUID = 1L;
    /** The provider name. */
    public static final String NAME = "FastSlhDsa";

    /** A provider instance; register it with {@code Security.addProvider} or pass it to {@code getInstance}. */
    @SuppressWarnings("this-escape")
    public FastSlhDsaProvider() {
        super(NAME, FastSlhDsa.BINDING_VERSION, "SLH-DSA (FIPS 205) signatures by fastslhdsa");
        for (ParameterSet set : ParameterSet.values()) {
            putService(new SetService(this, "Signature", set, SlhDsaSignatureSpi.class.getName()));
            putService(new SetService(this, "KeyPairGenerator", set, SlhDsaKeyPairGeneratorSpi.class.getName()));
        }
    }

    /** A service bound to one parameter set. */
    private static final class SetService extends Service {
        private final ParameterSet set;

        SetService(Provider provider, String type, ParameterSet set, String className) {
            super(provider, type, set.algorithmName(), className, List.of(), Map.of());
            this.set = set;
        }

        @Override
        public Object newInstance(Object constructorParameter) throws NoSuchAlgorithmException {
            if (getType().equals("Signature")) return new SlhDsaSignatureSpi(set);
            if (getType().equals("KeyPairGenerator")) return new SlhDsaKeyPairGeneratorSpi(set);
            throw new NoSuchAlgorithmException(getType() + "." + getAlgorithm());
        }
    }
}
