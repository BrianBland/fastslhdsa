package io.github.gakonst.fastslhdsa;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;

/**
 * Exact detection of the platform whose native library to load. Every
 * target name matches a directory of {@code zig build dist}.
 */
final class Platform {
    /** Every target this jar may carry a native library for. */
    static final String[] TARGETS = {
        "x86_64-linux-gnu", "x86_64-linux-musl", "aarch64-linux-gnu", "aarch64-linux-musl",
        "x86_64-macos", "aarch64-macos", "x86_64-windows-gnu", "aarch64-windows-gnu",
    };

    private Platform() {}

    /** @return the target name, or throws UnsupportedOperationException naming the platform */
    static String target() {
        String os = System.getProperty("os.name", "");
        String arch = architecture(System.getProperty("os.arch", ""));
        String lowerOs = os.toLowerCase(Locale.ROOT);
        if (lowerOs.startsWith("linux")) return arch + "-linux-" + linuxLibc(arch);
        if (lowerOs.startsWith("mac") || lowerOs.startsWith("darwin")) return arch + "-macos";
        if (lowerOs.startsWith("windows")) return arch + "-windows-gnu";
        throw new UnsupportedOperationException("fastslhdsa: unsupported operating system '" + os + "'; supported: Linux, macOS, Windows");
    }

    /** @return the file name of the JNI library for a target */
    static String libraryFileName(String target) {
        if (target.endsWith("-macos")) return "libfastslhdsa_jni.dylib";
        if (target.endsWith("-windows-gnu")) return "fastslhdsa_jni.dll";
        return "libfastslhdsa_jni.so";
    }

    private static String architecture(String arch) {
        switch (arch.toLowerCase(Locale.ROOT)) {
            case "amd64":
            case "x86_64":
            case "x64":
                return "x86_64";
            case "aarch64":
            case "arm64":
                return "aarch64";
            default:
                throw new UnsupportedOperationException(
                    "fastslhdsa: unsupported CPU architecture '" + arch + "'; supported: x86_64, aarch64");
        }
    }

    /** "musl" or "gnu" from the libc this JVM process has mapped. */
    private static String linuxLibc(String arch) {
        Path maps = Paths.get("/proc/self/maps");
        if (Files.isReadable(maps)) {
            try {
                String mapped = new String(Files.readAllBytes(maps), StandardCharsets.ISO_8859_1);
                if (mapped.contains("/ld-musl-") || mapped.contains("libc.musl-")) return "musl";
                if (mapped.contains("/libc.so.6") || mapped.contains("/ld-linux")) return "gnu";
            } catch (IOException ignored) {
                // Fall through to the loader files below.
            }
        }
        if (Files.exists(Paths.get("/lib/ld-musl-" + arch + ".so.1"))) return "musl";
        if (hasGlibcLoader()) return "gnu";
        throw new UnsupportedOperationException(
            "fastslhdsa: cannot tell whether this Linux uses glibc or musl; set -Dfastslhdsa.library.path to the JNI library");
    }

    private static boolean hasGlibcLoader() {
        for (String directory : new String[] {"/lib64", "/lib"}) {
            Path path = Paths.get(directory);
            if (!Files.isDirectory(path)) continue;
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(path, "ld-linux*")) {
                if (entries.iterator().hasNext()) return true;
            } catch (IOException ignored) {
                // Try the next directory.
            }
        }
        return false;
    }
}
