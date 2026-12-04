package io.github.gakonst.fastslhdsa.example;

import io.github.gakonst.fastslhdsa.FastSlhDsa;
import io.github.gakonst.fastslhdsa.KeyPair;
import io.github.gakonst.fastslhdsa.ParameterSet;
import io.github.gakonst.fastslhdsa.PreHash;
import io.github.gakonst.fastslhdsa.PublicKey;
import io.github.gakonst.fastslhdsa.Signature;
import io.github.gakonst.fastslhdsa.Signer;
import java.nio.charset.StandardCharsets;

/** Runnable example: ./gradlew runExample */
public final class Example {
    private Example() {}

    public static void main(String[] args) {
        byte[] message = "hello, post-quantum world".getBytes(StandardCharsets.UTF_8);
        byte[] context = "example-app/v1".getBytes(StandardCharsets.UTF_8);

        // One-shot: key pair, hedged signature, verification.
        try (KeyPair keys = FastSlhDsa.keygen(ParameterSet.SHA2_128S)) {
            Signature signature = FastSlhDsa.sign(keys.secretKey(), message, context);
            System.out.println("signature bytes: " + signature.length());
            System.out.println("valid: " + FastSlhDsa.verify(keys.publicKey(), message, signature, context));
            System.out.println("valid with another context: " + FastSlhDsa.verify(keys.publicKey(), message, signature));
            System.out.println("secret key prints as: " + keys.secretKey());

            // Public keys travel as bytes.
            PublicKey received = PublicKey.fromBytes(ParameterSet.SHA2_128S, keys.publicKey().toBytes());

            // Repeated signing: the Signer keeps the key, threads and cache.
            try (Signer signer = Signer.create(keys.secretKey())) {
                Signature fast = signer.sign(message, context);
                Signature hashed = signer.signPrehash(PreHash.SHA2_256, message);
                System.out.println("signer signature valid: " + FastSlhDsa.verify(received, message, fast, context));
                System.out.println("pre-hash signature valid: " + FastSlhDsa.verifyPrehash(received, PreHash.SHA2_256, message, hashed));
            }
        }
        System.out.println("library " + FastSlhDsa.libraryVersion() + ", cpu path " + FastSlhDsa.cpuVariant());
    }
}
