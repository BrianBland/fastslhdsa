package io.github.gakonst.fastslhdsa.jca;

import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.ParameterSet;
import io.github.gakonst.fastslhdsa.SecretKey;
import java.io.ByteArrayOutputStream;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.util.Arrays;

/** Pure, hedged SLH-DSA with an empty context; the message is buffered until sign or verify. */
final class SlhDsaSignatureSpi extends SignatureSpi {
    private final ParameterSet set;
    private final ByteArrayOutputStream message = new ByteArrayOutputStream();
    private io.github.gakonst.fastslhdsa.PublicKey verifyKey;
    private SecretKey signKey;

    SlhDsaSignatureSpi(ParameterSet set) {
        this.set = set;
    }

    @Override
    protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
        if (!(publicKey instanceof SlhDsaPublicKey)) throw new InvalidKeyException("expected an SlhDsaPublicKey");
        io.github.gakonst.fastslhdsa.PublicKey key = ((SlhDsaPublicKey) publicKey).key();
        if (key.parameterSet() != set) throw new InvalidKeyException("key of " + key.parameterSet() + " for " + set);
        verifyKey = key;
        signKey = null;
        message.reset();
    }

    @Override
    protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
        if (!(privateKey instanceof SlhDsaPrivateKey)) throw new InvalidKeyException("expected an SlhDsaPrivateKey");
        SecretKey key = ((SlhDsaPrivateKey) privateKey).key();
        if (key.parameterSet() != set) throw new InvalidKeyException("key of " + key.parameterSet() + " for " + set);
        signKey = key;
        verifyKey = null;
        message.reset();
    }

    @Override
    protected void engineUpdate(byte b) {
        message.write(b);
    }

    @Override
    protected void engineUpdate(byte[] bytes, int offset, int length) {
        message.write(bytes, offset, length);
    }

    @Override
    protected byte[] engineSign() throws SignatureException {
        if (signKey == null) throw new SignatureException("not initialized for signing");
        byte[] bytes = message.toByteArray();
        message.reset();
        try {
            return FastSlhDsa.sign(signKey, bytes).toBytes();
        } catch (RuntimeException error) {
            throw new SignatureException(error.getMessage(), error);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    @Override
    protected boolean engineVerify(byte[] signature) throws SignatureException {
        if (verifyKey == null) throw new SignatureException("not initialized for verification");
        byte[] bytes = message.toByteArray();
        message.reset();
        return FastSlhDsa.verify(verifyKey, bytes, signature);
    }

    @Override
    @Deprecated
    protected void engineSetParameter(String param, Object value) {
        throw new InvalidParameterException("no parameters");
    }

    @Override
    @Deprecated
    protected Object engineGetParameter(String param) {
        throw new InvalidParameterException("no parameters");
    }
}
