package io.github.gakonst.fastslhdsa;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.gakonst.fastslhdsa.jca.FastSlhDsaProvider;
import io.github.gakonst.fastslhdsa.jca.SlhDsaPublicKey;
import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class JcaProviderTest {
    private static final FastSlhDsaProvider PROVIDER = new FastSlhDsaProvider();

    @Test
    void signAndVerifyThroughJca() throws Exception {
        java.security.KeyPair pair = KeyPairGenerator.getInstance("SLH-DSA-SHA2-128f", PROVIDER).generateKeyPair();
        byte[] message = "jca".getBytes(StandardCharsets.UTF_8);
        java.security.Signature signer = java.security.Signature.getInstance("SLH-DSA-SHA2-128f", PROVIDER);
        signer.initSign(pair.getPrivate());
        signer.update(message);
        byte[] signature = signer.sign();
        java.security.Signature verifier = java.security.Signature.getInstance("SLH-DSA-SHA2-128f", PROVIDER);
        verifier.initVerify(pair.getPublic());
        verifier.update(message);
        assertTrue(verifier.verify(signature));
        verifier.update(message);
        signature[0] ^= 1;
        assertFalse(verifier.verify(signature));
        // Interoperates with the plain API.
        assertTrue(FastSlhDsa.verify(((SlhDsaPublicKey) pair.getPublic()).key(), message, signer(pair, message)));
        assertFalse(pair.getPrivate().toString().contains(TestSupport.toHex(pair.getPrivate().getEncoded()).substring(0, 16)));
        assertThrows(NotSerializableException.class, () -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(pair.getPrivate()));
        java.security.Signature wrongSet = java.security.Signature.getInstance("SLH-DSA-SHAKE-128f", PROVIDER);
        assertThrows(InvalidKeyException.class, () -> wrongSet.initVerify(pair.getPublic()));
        pair.getPrivate().destroy();
        assertTrue(pair.getPrivate().isDestroyed());
    }

    private static byte[] signer(java.security.KeyPair pair, byte[] message) throws Exception {
        java.security.Signature signature = java.security.Signature.getInstance("SLH-DSA-SHA2-128f", PROVIDER);
        signature.initSign(pair.getPrivate());
        signature.update(message);
        return signature.sign();
    }
}
