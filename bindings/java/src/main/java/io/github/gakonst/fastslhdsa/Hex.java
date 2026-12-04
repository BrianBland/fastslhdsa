package io.github.gakonst.fastslhdsa;

final class Hex {
    private static final char[] DIGITS = "0123456789abcdef".toCharArray();

    private Hex() {}

    static String encode(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int index = 0; index < bytes.length; index++) {
            out[2 * index] = DIGITS[(bytes[index] >> 4) & 0xf];
            out[2 * index + 1] = DIGITS[bytes[index] & 0xf];
        }
        return new String(out);
    }
}
