package io.github.gakonst.fastslhdsa;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

final class TestSupport {
    private TestSupport() {}

    static Path vectorsDirectory() {
        String directory = System.getProperty("fastslhdsa.vectors.dir");
        if (directory == null) throw new IllegalStateException("set -Dfastslhdsa.vectors.dir to the repository's vectors/ directory");
        return Paths.get(directory);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> readJson(Path path) throws IOException {
        return (Map<String, Object>) Json.parse(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> list(Object value) {
        return (List<Map<String, Object>>) value;
    }

    static byte[] hex(Object value) {
        String text = (String) value;
        byte[] out = new byte[text.length() / 2];
        for (int index = 0; index < out.length; index++) {
            out[index] = (byte) Integer.parseInt(text.substring(2 * index, 2 * index + 2), 16);
        }
        return out;
    }

    static String toHex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format("%02x", b & 0xff));
        return out.toString();
    }

    static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) length += part.length;
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }
}
