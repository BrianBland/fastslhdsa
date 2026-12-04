package io.github.gakonst.fastslhdsa;

import static io.github.gakonst.fastslhdsa.TestSupport.hex;
import static io.github.gakonst.fastslhdsa.TestSupport.toHex;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Signatures made through the binding verify with the C library called directly, and the reverse. */
class CrossCheckTest {
    private static String tool() {
        String path = System.getProperty("fastslhdsa.crosscheck");
        assumeTrue(path != null && Files.isExecutable(Paths.get(path)), "C cross-check program not built (needs Zig)");
        return path;
    }

    private static String run(String... command) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (InputStream input = process.getInputStream()) {
            input.transferTo(output);
        }
        return process.waitFor() + ":" + output.toString(StandardCharsets.US_ASCII).trim();
    }

    @ParameterizedTest
    @EnumSource(value = ParameterSet.class, names = {"SHA2_128S", "SHA2_128F", "SHAKE_192F", "SHA2_256F"})
    void bindingAndCAgree(ParameterSet set) throws Exception {
        String tool = tool();
        String code = Integer.toString(set.code);
        byte[] message = "cross-check".getBytes(StandardCharsets.UTF_8);
        byte[] context = {7, 7};
        try (KeyPair pair = FastSlhDsa.keygen(set)) {
            Signature fromBinding = FastSlhDsa.sign(pair.secretKey(), message, context);
            String pk = toHex(pair.publicKey().toBytes());
            assertEquals("0:", run(tool, "verify", code, pk, toHex(message), toHex(context), toHex(fromBinding.toBytes())));
            assertEquals("1:", run(tool, "verify", code, pk, toHex(message), "0708", toHex(fromBinding.toBytes())),
                "a wrong context must fail in C too");
            String signed = run(tool, "sign", code, toHex(pair.secretKey().toBytes()), toHex(message), toHex(context));
            assertTrue(signed.startsWith("0:"), signed);
            byte[] fromC = hex(signed.substring(2));
            assertEquals(set.signatureBytes(), fromC.length);
            assertTrue(FastSlhDsa.verify(pair.publicKey(), message, fromC, context));
            try (Signer signer = Signer.create(pair.secretKey(), 2, 0)) {
                assertEquals("0:", run(tool, "verify", code, pk, toHex(message), toHex(context), toHex(signer.sign(message, context).toBytes())));
            }
        }
    }
}
