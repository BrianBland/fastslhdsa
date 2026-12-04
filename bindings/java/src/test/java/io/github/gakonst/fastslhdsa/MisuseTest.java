package io.github.gakonst.fastslhdsa;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class MisuseTest {
    private static final ParameterSet SET = ParameterSet.SHA2_128F;
    private static final byte[] MESSAGE = "message".getBytes(StandardCharsets.UTF_8);
    private static KeyPair pair;
    private static Signature signature;

    @BeforeAll
    static void keys() {
        pair = FastSlhDsa.keygen(SET);
        signature = FastSlhDsa.sign(pair.secretKey(), MESSAGE);
    }

    @AfterAll
    static void wipe() {
        pair.close();
    }

    @Test
    void wrongKeyLengthsRaise() {
        FastSlhDsaException publicError = assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> PublicKey.fromBytes(SET, new byte[SET.publicKeyBytes() - 1]));
        assertEquals(Status.BAD_LENGTH, publicError.status());
        FastSlhDsaException secretError = assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> SecretKey.fromBytes(SET, new byte[SET.secretKeyBytes() + 1]));
        assertEquals(Status.BAD_LENGTH, secretError.status());
        assertTrue(secretError.getMessage().contains("status -3"));
        assertThrows(FastSlhDsaException.InvalidArgumentException.class, () -> SecretKey.fromBytes(SET, new byte[1000]));
        assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> FastSlhDsa.keygenFromSeed(SET, new byte[SET.seedBytes() - 1]));
    }

    @Test
    void publicKeyOfAnotherSetIsRejectedByLength() {
        // A SHA2-192 public key is 48 bytes, not 32.
        assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> PublicKey.fromBytes(ParameterSet.SHA2_192S, pair.publicKey().toBytes()));
    }

    @Test
    void inconsistentSecretKeyRaises() {
        byte[] bytes = pair.secretKey().toBytes();
        bytes[bytes.length - 1] ^= 1; // PK.root
        FastSlhDsaException error = assertThrows(FastSlhDsaException.InvalidKeyException.class, () -> SecretKey.fromBytes(SET, bytes));
        assertEquals(Status.KEY_INCONSISTENT, error.status());
        assertEquals(-6, error.statusCode());
    }

    @Test
    void keyTypesAreDistinct() throws NoSuchMethodException {
        // verify takes a PublicKey and sign a SecretKey: passing one for the other does not compile.
        assertEquals(PublicKey.class, FastSlhDsa.class.getMethod("verify", PublicKey.class, byte[].class, Signature.class).getParameterTypes()[0]);
        assertEquals(SecretKey.class, FastSlhDsa.class.getMethod("sign", SecretKey.class, byte[].class).getParameterTypes()[0]);
        assertFalse(PublicKey.class.isAssignableFrom(SecretKey.class));
        assertTrue(Modifier.isFinal(SecretKey.class.getModifiers()));
        assertFalse(java.io.Serializable.class.isAssignableFrom(SecretKey.class));
    }

    @Test
    void secretKeyIsRedacted() {
        String hex = TestSupport.toHex(pair.secretKey().toBytes());
        String text = pair.secretKey().toString() + pair.toString();
        assertFalse(text.toLowerCase().contains(hex.substring(0, 16)));
        assertTrue(pair.secretKey().toString().contains("redacted"));
        assertFalse(pair.secretKey().equals(SecretKey.fromBytes(SET, pair.secretKey().toBytes())));
    }

    @Test
    void overLongContextRaisesEverywhere() {
        byte[] context = new byte[FastSlhDsa.CONTEXT_BYTES_MAX + 1];
        assertEquals(Status.CONTEXT_TOO_LONG, assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> FastSlhDsa.sign(pair.secretKey(), MESSAGE, context)).status());
        assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> FastSlhDsa.verify(pair.publicKey(), MESSAGE, signature, context));
        assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> FastSlhDsa.verifyPrehash(pair.publicKey(), PreHash.SHA2_256, MESSAGE, signature, context));
        try (Signer signer = Signer.create(pair.secretKey(), 1, 0)) {
            assertThrows(FastSlhDsaException.InvalidArgumentException.class, () -> signer.sign(MESSAGE, context));
        }
        byte[] longest = new byte[FastSlhDsa.CONTEXT_BYTES_MAX];
        assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, FastSlhDsa.sign(pair.secretKey(), MESSAGE, longest), longest));
    }

    @Test
    void tamperedInputsVerifyFalse() {
        byte[] context = {1, 2, 3};
        Signature withContext = FastSlhDsa.sign(pair.secretKey(), MESSAGE, context);
        assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, withContext, context));
        byte[] tampered = withContext.toBytes();
        tampered[100] ^= 1;
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, tampered, context));
        byte[] otherMessage = MESSAGE.clone();
        otherMessage[0] ^= 1;
        assertFalse(FastSlhDsa.verify(pair.publicKey(), otherMessage, withContext, context));
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, withContext, new byte[] {1, 2, 4}));
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, withContext));
        try (KeyPair other = FastSlhDsa.keygen(SET)) {
            assertFalse(FastSlhDsa.verify(other.publicKey(), MESSAGE, withContext, context));
        }
    }

    @Test
    void wrongLengthSignatureVerifiesFalse() {
        byte[] bytes = signature.toBytes();
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, Arrays.copyOf(bytes, bytes.length - 1)));
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, Arrays.copyOf(bytes, bytes.length + 1)));
        assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, new byte[0]));
        assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, bytes));
    }

    @Test
    void destroyedSecretKeyRaises() {
        SecretKey key = SecretKey.fromBytes(SET, pair.secretKey().toBytes());
        assertFalse(key.isDestroyed());
        key.destroy();
        key.destroy();
        assertTrue(key.isDestroyed());
        assertEquals(Status.BAD_HANDLE, assertThrows(FastSlhDsaException.ClosedException.class, key::toBytes).status());
        assertThrows(FastSlhDsaException.ClosedException.class, () -> FastSlhDsa.sign(key, MESSAGE));
        assertThrows(FastSlhDsaException.ClosedException.class, () -> Signer.create(key));
        assertEquals(pair.publicKey(), key.publicKey());
    }

    @Test
    void signerUseAfterCloseRaises() {
        Signer signer = Signer.create(pair.secretKey(), 1, 0);
        assertFalse(signer.isClosed());
        signer.close();
        signer.close();
        assertTrue(signer.isClosed());
        assertTrue(signer.toString().contains("closed"));
        assertEquals(Status.BAD_HANDLE, assertThrows(FastSlhDsaException.ClosedException.class, () -> signer.sign(MESSAGE)).status());
        assertThrows(FastSlhDsaException.ClosedException.class, () -> signer.signDeterministic(MESSAGE));
        assertThrows(FastSlhDsaException.ClosedException.class, () -> signer.signPrehash(PreHash.SHA2_256, MESSAGE));
    }

    @Test
    void signerArgumentsAreChecked() {
        assertEquals(Status.BAD_THREAD_COUNT, assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> Signer.create(pair.secretKey(), Signer.THREADS_MAX + 1, 0)).status());
        assertThrows(FastSlhDsaException.InvalidArgumentException.class, () -> Signer.create(pair.secretKey(), -1, 0));
        assertEquals(Status.BAD_PARAM, assertThrows(FastSlhDsaException.InvalidArgumentException.class,
            () -> Signer.create(pair.secretKey(), 1, Signer.CACHE_LAYERS_MAX + 1)).status());
        assertThrows(FastSlhDsaException.InvalidArgumentException.class, () -> Signer.create(pair.secretKey(), 1, -1));
    }

    @Test
    void nullsRaiseNullPointerException() {
        assertThrows(NullPointerException.class, () -> FastSlhDsa.sign(pair.secretKey(), (byte[]) null));
        assertThrows(NullPointerException.class, () -> FastSlhDsa.sign(pair.secretKey(), MESSAGE, null));
        assertThrows(NullPointerException.class, () -> FastSlhDsa.verify(null, MESSAGE, signature));
        assertThrows(NullPointerException.class, () -> FastSlhDsa.verify(pair.publicKey(), MESSAGE, (Signature) null));
        assertThrows(NullPointerException.class, () -> FastSlhDsa.signPrehash(pair.secretKey(), null, MESSAGE));
        assertThrows(NullPointerException.class, () -> FastSlhDsa.keygen(null));
    }

    @Test
    void returnedBytesAreCopies() {
        byte[] exported = pair.publicKey().toBytes();
        exported[0] ^= 1;
        assertFalse(Arrays.equals(exported, pair.publicKey().toBytes()));
        byte[] input = pair.publicKey().toBytes();
        PublicKey key = PublicKey.fromBytes(SET, input);
        input[0] ^= 1;
        assertArrayEquals(pair.publicKey().toBytes(), key.toBytes());
    }

    @Test
    void statusesMapToDistinctExceptions() {
        assertTrue(FastSlhDsaException.of(-7, "x") instanceof FastSlhDsaException.FaultDetectedException);
        assertTrue(FastSlhDsaException.of(-8, "x") instanceof FastSlhDsaException.FaultDetectedException);
        assertTrue(FastSlhDsaException.of(-9, "x") instanceof FastSlhDsaException.RandomUnavailableException);
        assertTrue(FastSlhDsaException.of(-11, "x") instanceof FastSlhDsaException.BusyException);
        assertTrue(FastSlhDsaException.of(-13, "x") instanceof FastSlhDsaException.ClosedException);
        assertEquals(Status.UNKNOWN, FastSlhDsaException.of(-99, "x").status());
        assertTrue(FastSlhDsaException.of(-7, "sign").getMessage().startsWith("sign: "));
    }
}
