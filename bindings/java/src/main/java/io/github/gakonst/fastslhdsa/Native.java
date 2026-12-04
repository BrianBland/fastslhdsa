package io.github.gakonst.fastslhdsa;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * Loads the JNI library once, at class initialization, and checks that its
 * glue and C ABI versions are the ones this code was written for. Loading
 * order: the system property {@value #LIBRARY_PATH_PROPERTY} (an absolute
 * path to a JNI library built from bindings/java), else the library embedded
 * in the jar for the exact platform, extracted to a private temporary
 * directory. There is no other fallback.
 */
final class Native {
    /** System property naming an external JNI library to load instead of the embedded one. */
    static final String LIBRARY_PATH_PROPERTY = "fastslhdsa.library.path";
    /** The C ABI version this binding was written for (FASTSLHDSA_ABI_VERSION). */
    static final int ABI_VERSION = 1;
    /** Must equal GLUE_VERSION of fastslhdsa_jni.c. */
    static final int GLUE_VERSION = 1;
    static final int OK = 0;
    static final int INVALID_SIGNATURE = -1;
    static final int MODE_DETERMINISTIC = 1;
    static final int MODE_PREHASH = 2;
    static final int PREHASH_NONE = 0;
    private static final String RESOURCE_ROOT = "/io/github/gakonst/fastslhdsa/native/";

    /** Null once loaded and checked, else why loading failed. */
    private static final String LOAD_ERROR = load();

    private Native() {}

    private static String load() {
        try {
            String external = System.getProperty(LIBRARY_PATH_PROPERTY);
            if (external != null && !external.isEmpty()) {
                Path path = Paths.get(external);
                if (!path.isAbsolute()) return LIBRARY_PATH_PROPERTY + " must be an absolute path, got '" + external + "'";
                System.load(path.toString());
            } else {
                loadEmbedded(Platform.target());
            }
            return checkVersions();
        } catch (UnsupportedOperationException | IOException | UnsatisfiedLinkError | SecurityException error) {
            return error.getMessage();
        }
    }

    private static void loadEmbedded(String target) throws IOException {
        String fileName = Platform.libraryFileName(target);
        String resource = RESOURCE_ROOT + target + "/" + fileName;
        try (InputStream input = Native.class.getResourceAsStream(resource)) {
            if (input == null) {
                throw new UnsatisfiedLinkError("fastslhdsa: this jar has no native library for " + target + " (" + resource
                    + "); build it from source for this platform or set -D" + LIBRARY_PATH_PROPERTY + "=<absolute path>");
            }
            Path directory = Files.createTempDirectory("fastslhdsa-");
            Path file = directory.resolve(fileName);
            Files.copy(input, file, StandardCopyOption.REPLACE_EXISTING);
            try {
                System.load(file.toAbsolutePath().toString());
            } finally {
                deleteAfterLoad(directory, file);
            }
        }
    }

    /** POSIX keeps a loaded library mapped after unlink; Windows keeps it locked until exit. */
    private static void deleteAfterLoad(Path directory, Path file) {
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
        if (windows) {
            file.toFile().deleteOnExit();
            directory.toFile().deleteOnExit();
            return;
        }
        try {
            Files.deleteIfExists(file);
            Files.deleteIfExists(directory);
        } catch (IOException ignored) {
            // A leftover file in a private temporary directory is harmless.
        }
    }

    private static String checkVersions() {
        int glue = glueVersion();
        if (glue != GLUE_VERSION) {
            return "fastslhdsa: JNI library glue version " + glue + " does not match this jar's " + GLUE_VERSION
                + "; use the native library built with this jar";
        }
        if (checkAbi(ABI_VERSION) != OK) {
            return "fastslhdsa: native library ABI version " + abiVersion() + " does not match this binding's " + ABI_VERSION;
        }
        for (ParameterSet set : ParameterSet.values()) {
            if (publicKeyBytes(set.code) != set.publicKeyBytes() || secretKeyBytes(set.code) != set.secretKeyBytes()
                || seedBytes(set.code) != set.seedBytes() || signatureBytes(set.code) != set.signatureBytes()) {
                return "fastslhdsa: native library sizes of " + set + " differ from the binding's";
            }
        }
        return null;
    }

    /** Throws the load failure, if any, as a fresh error with its message. */
    static void ensureLoaded() {
        if (LOAD_ERROR != null) throw new UnsatisfiedLinkError(LOAD_ERROR);
    }

    static String statusMessage(int status) {
        if (LOAD_ERROR != null) return Status.fromCode(status).name();
        return statusString(status);
    }

    static String libraryVersion() {
        ensureLoaded();
        return version();
    }

    static String libraryCpuVariant() {
        ensureLoaded();
        return cpuVariant();
    }

    static int publicKeyFromSecretKey(int param, byte[] secretKey, byte[] publicKeyOut) {
        ensureLoaded();
        return publicKeyFromSecretKey0(param, secretKey, publicKeyOut);
    }

    static int keygen(int param, byte[] publicKeyOut, byte[] secretKeyOut) {
        ensureLoaded();
        return keygen0(param, publicKeyOut, secretKeyOut);
    }

    static int keygenFromSeed(int param, byte[] seed, byte[] publicKeyOut, byte[] secretKeyOut) {
        ensureLoaded();
        return keygenFromSeed0(param, seed, publicKeyOut, secretKeyOut);
    }

    static int sign(int mode, int param, int preHash, byte[] secretKey, byte[] message, int offset, int length,
                    byte[] context, byte[] signatureOut) {
        ensureLoaded();
        return sign0(mode, param, preHash, secretKey, message, offset, length, context, signatureOut);
    }

    static int verify(int param, int preHash, byte[] publicKey, byte[] message, int offset, int length, byte[] context,
                      byte[] signature, int signatureOffset, int signatureLength) {
        ensureLoaded();
        return verify0(param, preHash, publicKey, message, offset, length, context, signature, signatureOffset, signatureLength);
    }

    static long signerCreate(int param, byte[] secretKey, int threads, int cacheLayers, int[] statusOut) {
        ensureLoaded();
        return signerCreate0(param, secretKey, threads, cacheLayers, statusOut);
    }

    static long signerSize(int param, int cacheLayers) {
        ensureLoaded();
        return signerBytes(param, cacheLayers);
    }

    static native int glueVersion();

    static native int headerAbiVersion();

    private static native int checkAbi(int expected);

    private static native int abiVersion();

    private static native String version();

    private static native String statusString(int status);

    private static native String cpuVariant();

    private static native long publicKeyBytes(int param);

    private static native long secretKeyBytes(int param);

    private static native long seedBytes(int param);

    private static native long signatureBytes(int param);

    private static native long signerBytes(int param, int cacheLayers);

    private static native int keygen0(int param, byte[] publicKeyOut, byte[] secretKeyOut);

    private static native int keygenFromSeed0(int param, byte[] seed, byte[] publicKeyOut, byte[] secretKeyOut);

    private static native int publicKeyFromSecretKey0(int param, byte[] secretKey, byte[] publicKeyOut);

    private static native int sign0(int mode, int param, int preHash, byte[] secretKey, byte[] message, int offset, int length,
                                    byte[] context, byte[] signatureOut);

    private static native int verify0(int param, int preHash, byte[] publicKey, byte[] message, int offset, int length,
                                      byte[] context, byte[] signature, int signatureOffset, int signatureLength);

    private static native long signerCreate0(int param, byte[] secretKey, int threads, int cacheLayers, int[] statusOut);

    /** Only through {@link Signer}, under its lock. */
    static native int signerSign(long handle, int mode, int preHash, byte[] message, int offset, int length, byte[] context,
                                 byte[] signatureOut);

    /** Only through {@link Signer}, under its lock. */
    static native int signerPublicKey(long handle, byte[] publicKeyOut);

    /** Only through {@link Signer}, under its lock; frees the memory on OK. */
    static native int signerDestroy(long handle);
}
