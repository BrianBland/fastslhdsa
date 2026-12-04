package io.github.gakonst.fastslhdsa;

import static io.github.gakonst.fastslhdsa.TestSupport.concat;
import static io.github.gakonst.fastslhdsa.TestSupport.hex;
import static io.github.gakonst.fastslhdsa.TestSupport.list;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * NIST ACVP vectors (vectors/acvp) through the binding: keyGen, sigGen for
 * the deterministic external groups (pure and pre-hash) and sigVer for the
 * external groups, for every parameter set. Hedged sigGen cases need the
 * vector's randomness, which the API rightly does not accept; the hedged
 * path is covered by verifying fresh signatures instead.
 */
class AcvpTest {
    private static Path file(String mode, ParameterSet set) {
        return TestSupport.vectorsDirectory().resolve("acvp").resolve(mode).resolve(set.algorithmName() + ".json");
    }

    /** The s sets sign slowly; outside SHA2-128s only every fourth sigGen case runs unless fastslhdsa.kat=full. */
    private static boolean selected(ParameterSet set, int index) {
        if (set == ParameterSet.SHA2_128S || "full".equals(System.getProperty("fastslhdsa.kat"))) return true;
        return index % 4 == 0;
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void keyGen(ParameterSet set) throws IOException {
        int cases = 0;
        for (Map<String, Object> group : list(TestSupport.readJson(file("keyGen", set)).get("testGroups"))) {
            assertEquals(set.algorithmName(), group.get("parameterSet"));
            for (Map<String, Object> test : list(group.get("tests"))) {
                byte[] seed = concat(hex(test.get("skSeed")), hex(test.get("skPrf")), hex(test.get("pkSeed")));
                try (KeyPair pair = FastSlhDsa.keygenFromSeed(set, seed)) {
                    assertArrayEquals(hex(test.get("pk")), pair.publicKey().toBytes(), "tcId " + test.get("tcId"));
                    assertArrayEquals(hex(test.get("sk")), pair.secretKey().toBytes(), "tcId " + test.get("tcId"));
                }
                cases++;
            }
        }
        assertTrue(cases > 0);
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void sigGenDeterministic(ParameterSet set) throws IOException {
        int cases = 0;
        int index = 0;
        for (Map<String, Object> group : list(TestSupport.readJson(file("sigGen", set)).get("testGroups"))) {
            if (!Boolean.TRUE.equals(group.get("deterministic")) || !"external".equals(group.get("signatureInterface"))) continue;
            boolean preHash = "preHash".equals(group.get("preHash"));
            for (Map<String, Object> test : list(group.get("tests"))) {
                if (!selected(set, index++)) continue;
                SecretKey secretKey = SecretKey.fromBytes(set, hex(test.get("sk")));
                assertArrayEquals(hex(test.get("pk")), secretKey.publicKey().toBytes());
                byte[] message = hex(test.get("message"));
                byte[] context = hex(test.get("context"));
                Signature signature = preHash
                    ? FastSlhDsa.signPrehashDeterministic(secretKey, PreHash.fromFunctionName((String) test.get("hashAlg")), message, context)
                    : FastSlhDsa.signDeterministic(secretKey, message, context);
                assertArrayEquals(hex(test.get("signature")), signature.toBytes(), "tcId " + test.get("tcId"));
                secretKey.destroy();
                cases++;
            }
        }
        assertTrue(cases > 0);
    }

    @ParameterizedTest
    @EnumSource(ParameterSet.class)
    void sigVer(ParameterSet set) throws IOException {
        int cases = 0;
        for (Map<String, Object> group : list(TestSupport.readJson(file("sigVer", set)).get("testGroups"))) {
            if (!"external".equals(group.get("signatureInterface"))) continue;
            boolean preHash = "preHash".equals(group.get("preHash"));
            for (Map<String, Object> test : list(group.get("tests"))) {
                PublicKey publicKey = PublicKey.fromBytes(set, hex(test.get("pk")));
                byte[] message = hex(test.get("message"));
                byte[] context = hex(test.get("context"));
                Signature signature = Signature.fromBytes(hex(test.get("signature")));
                boolean valid = preHash
                    ? FastSlhDsa.verifyPrehash(publicKey, PreHash.fromFunctionName((String) test.get("hashAlg")), message, signature, context)
                    : FastSlhDsa.verify(publicKey, message, signature, context);
                assertEquals(Boolean.TRUE.equals(test.get("testPassed")), valid,
                    "tcId " + test.get("tcId") + " " + test.get("reason"));
                cases++;
            }
        }
        assertTrue(cases > 0);
    }
}
