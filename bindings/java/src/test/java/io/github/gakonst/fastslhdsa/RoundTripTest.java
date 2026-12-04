package io.github.gakonst.fastslhdsa;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class RoundTripTest {
    private static final byte[] MESSAGE = "a message".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONTEXT = "a context".getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void everySetRoundTrips(ParameterSet set) {
        try (KeyPair pair = FastSlhDsa.keygen(set)) {
            assertEquals(set.publicKeyBytes(), pair.publicKey().toBytes().length);
            assertEquals(set.secretKeyBytes(), pair.secretKey().toBytes().length);
            Signature signature = FastSlhDsa.sign(pair.secretKey(), MESSAGE, CONTEXT);
            assertEquals(set.signatureBytes(), signature.length());
            assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, signature, CONTEXT));
            assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, signature));
            Signature preHashed = FastSlhDsa.signPrehash(pair.secretKey(), PreHash.SHA2_256, MESSAGE);
            assertTrue(FastSlhDsa.verifyPrehash(pair.publicKey(), PreHash.SHA2_256, MESSAGE, preHashed));
            assertFalse(FastSlhDsa.verifyPrehash(pair.publicKey(), PreHash.SHA2_512, MESSAGE, preHashed));
            assertFalse(FastSlhDsa.verify(pair.publicKey(), MESSAGE, preHashed));
            try (Signer signer = Signer.create(pair.secretKey(), 2, set.signatureBytes() > 30000 ? 1 : 2)) {
                Signature fromSigner = signer.sign(MESSAGE, CONTEXT);
                assertTrue(FastSlhDsa.verify(signer.publicKey(), MESSAGE, fromSigner, CONTEXT));
                assertArrayEquals(FastSlhDsa.signDeterministic(pair.secretKey(), MESSAGE).toBytes(),
                    signer.signDeterministic(MESSAGE).toBytes());
            }
        }
    }

    @Test
    void defaultSetIsSha2128s() {
        assertEquals(ParameterSet.SHA2_128S, ParameterSet.DEFAULT);
        try (KeyPair pair = FastSlhDsa.keygen()) {
            assertEquals(ParameterSet.SHA2_128S, pair.publicKey().parameterSet());
        }
    }

    @Test
    void hedgedSignaturesDifferAndVerify() {
        try (KeyPair pair = FastSlhDsa.keygen()) {
            Signature first = FastSlhDsa.sign(pair.secretKey(), MESSAGE);
            Signature second = FastSlhDsa.sign(pair.secretKey(), MESSAGE);
            assertNotEquals(first, second);
            assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, first));
            assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, second));
            try (Signer signer = Signer.create(pair.secretKey())) {
                Signature third = signer.sign(MESSAGE);
                Signature fourth = signer.sign(MESSAGE);
                assertNotEquals(third, fourth);
                assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, third));
                assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, fourth));
            }
        }
    }

    @Test
    void deterministicSignaturesRepeat() {
        try (KeyPair pair = FastSlhDsa.keygen()) {
            assertEquals(FastSlhDsa.signDeterministic(pair.secretKey(), MESSAGE, CONTEXT),
                FastSlhDsa.signDeterministic(pair.secretKey(), MESSAGE, CONTEXT));
            assertEquals(FastSlhDsa.signPrehashDeterministic(pair.secretKey(), PreHash.SHAKE_256, MESSAGE),
                FastSlhDsa.signPrehashDeterministic(pair.secretKey(), PreHash.SHAKE_256, MESSAGE));
        }
    }

    @Test
    void everyPreHashRoundTrips() {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F); Signer signer = Signer.create(pair.secretKey(), 1, 0)) {
            for (PreHash preHash : PreHash.values()) {
                Signature signature = signer.signPrehash(preHash, MESSAGE, CONTEXT);
                assertTrue(FastSlhDsa.verifyPrehash(pair.publicKey(), preHash, MESSAGE, signature, CONTEXT), preHash.name());
                assertEquals(FastSlhDsa.signPrehashDeterministic(pair.secretKey(), preHash, MESSAGE),
                    signer.signPrehashDeterministic(preHash, MESSAGE));
            }
        }
    }

    @Test
    void byteBuffersAreReadInPlace() {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F)) {
            byte[] padded = new byte[MESSAGE.length + 6];
            System.arraycopy(MESSAGE, 0, padded, 3, MESSAGE.length);
            ByteBuffer heap = ByteBuffer.wrap(padded, 3, MESSAGE.length).slice();
            ByteBuffer direct = ByteBuffer.allocateDirect(MESSAGE.length);
            direct.put(MESSAGE).flip();
            Signature fromHeap = FastSlhDsa.sign(pair.secretKey(), heap);
            assertEquals(0, heap.position());
            Signature fromDirect = FastSlhDsa.sign(pair.secretKey(), direct);
            assertEquals(0, direct.position());
            assertTrue(FastSlhDsa.verify(pair.publicKey(), MESSAGE, fromHeap));
            assertTrue(FastSlhDsa.verify(pair.publicKey(), direct, ByteBuffer.wrap(fromDirect.toBytes())));
            assertTrue(FastSlhDsa.verify(pair.publicKey(), heap, ByteBuffer.wrap(fromDirect.toBytes())));
        }
    }

    @Test
    void emptyMessageAndLargeMessage() {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHA2_128F)) {
            byte[] empty = new byte[0];
            assertTrue(FastSlhDsa.verify(pair.publicKey(), empty, FastSlhDsa.sign(pair.secretKey(), empty)));
            byte[] large = new byte[1 << 20];
            large[12345] = 7;
            Signature signature = FastSlhDsa.sign(pair.secretKey(), large);
            assertTrue(FastSlhDsa.verify(pair.publicKey(), large, signature));
            large[12345] = 8;
            assertFalse(FastSlhDsa.verify(pair.publicKey(), large, signature));
        }
    }

    @Test
    void keysRoundTripThroughBytes() {
        try (KeyPair pair = FastSlhDsa.keygen(ParameterSet.SHAKE_128F)) {
            SecretKey restored = SecretKey.fromBytes(ParameterSet.SHAKE_128F, pair.secretKey().toBytes());
            assertEquals(pair.publicKey(), restored.publicKey());
            assertEquals(pair.publicKey(), PublicKey.fromBytes(ParameterSet.SHAKE_128F, pair.publicKey().toBytes()));
            restored.destroy();
        }
    }

    @Test
    void metadata() {
        assertEquals("0.1.0".split("\\.").length, FastSlhDsa.libraryVersion().split("\\.").length);
        assertFalse(FastSlhDsa.cpuVariant().isEmpty());
        assertEquals(ParameterSet.SHA2_192F, ParameterSet.fromAlgorithmName("SLH-DSA-SHA2-192f"));
        assertEquals(PreHash.SHA2_512_224, PreHash.fromFunctionName("SHA2-512/224"));
    }
}
