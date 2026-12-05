# Packaging the Java binding

Package: Maven coordinates `io.github.gakonst:fastslhdsa` (one jar, Java 11+,
no runtime dependencies), built with the pinned Gradle wrapper (`./gradlew`,
Gradle 8.14.3, distribution sha256 in `gradle/wrapper/gradle-wrapper.properties`).

## Primary path: install from the Git repository

No registry. Users consume `bindings/java` of github.com/gakonst/fastslhdsa
directly (README.md, "Install"):

- Gradle: a source dependency (`sourceControl { gitRepository(...) { producesModule("io.github.gakonst:fastslhdsa"); rootDir = "bindings/java" } }`
  plus `implementation("io.github.gakonst:fastslhdsa") { version { branch = "master" } }`).
  Gradle checks out the repository and runs this build, which compiles the native library for
  the host from the Zig sources (`zig build lib -Dtarget=<host>` into `build/zig/<target>`) and
  links the JNI glue (`src/main/c/fastslhdsa_jni.c`) against it with `zig cc`.
- Maven and everything else: `git clone`, then `./gradlew publishToMavenLocal` in `bindings/java`.

Zig is found as `-Pfastslhdsa.zig=<path>`, else `$ZIG`, else `zig` on PATH; a missing or older
Zig than `minimum_zig_version` in build.zig.zon fails with a message saying so. Nothing is
downloaded at build time except Gradle itself and the JUnit test dependencies.

Test of this path, from a clean consumer project:

    scripts/consumer-test git file:///path/to/fastslhdsa [branch]

## Secondary path: a jar with every platform (registry-ready, unused)

1. NATIVES (in the job that has Zig and a JDK 11+, after `zig build dist`):

       bindings/java/scripts/build-natives zig-out/dist <natives-dir>

   Reads the static library of each target, `zig-out/dist/<target>/lib/libfastslhdsa.a`
   (Windows: the `.lib` Zig writes there) and `zig-out/dist/<target>/include` is not needed
   (the header comes from `include/` of the checkout). Writes `<natives-dir>/<target>/<file>`.
   Targets consumed and their place in the jar, `io/github/gakonst/fastslhdsa/native/<target>/`:

   | dist target | file in the jar |
   | --- | --- |
   | x86_64-linux-gnu | native/x86_64-linux-gnu/libfastslhdsa_jni.so |
   | x86_64-linux-musl | native/x86_64-linux-musl/libfastslhdsa_jni.so |
   | aarch64-linux-gnu | native/aarch64-linux-gnu/libfastslhdsa_jni.so |
   | aarch64-linux-musl | native/aarch64-linux-musl/libfastslhdsa_jni.so |
   | x86_64-macos | native/x86_64-macos/libfastslhdsa_jni.dylib |
   | aarch64-macos | native/aarch64-macos/libfastslhdsa_jni.dylib |
   | x86_64-windows-gnu | native/x86_64-windows-gnu/fastslhdsa_jni.dll |
   | aarch64-windows-gnu | native/aarch64-windows-gnu/fastslhdsa_jni.dll |

   wasm32-freestanding is not used. The JNI glue cannot be built without a C cross compiler,
   which is why this step belongs to the Zig job; the next steps need only a JDK.

2. PACKAGE (JDK 11+ only, no Zig):

       bindings/java/scripts/package <natives-dir> <out-dir>

   Writes a Maven repository layout under `<out-dir>/io/github/gakonst/fastslhdsa/<version>/`:
   `fastslhdsa-<version>.jar`, `-sources.jar`, `-javadoc.jar`, `.pom`, `.module` and checksums.
   With `FASTSLHDSA_SIGNING_KEY` (ASCII-armored PGP key) and `FASTSLHDSA_SIGNING_PASSWORD` set it
   also writes `.asc` signatures; a signed build requires `-PpomLicenseName=... -PpomLicenseUrl=...`
   because the repository has no license file yet (Maven Central requires one in the POM).

3. TEST-INSTALLED (JDK 11+; Linux, macOS, Windows under Git Bash):

       bindings/java/scripts/consumer-test maven <out-dir>

   Creates a temporary Gradle project that depends on `io.github.gakonst:fastslhdsa:<version>` from
   `<out-dir>`, copies in the test sources and runs the whole JUnit suite (vectors/formal conformance cases, ACVP keyGen, sigGen,
   sigVer from `vectors/`, round trips for all 12 sets, misuse, concurrency) plus the example
   against the installed jar. `FASTSLHDSA_VECTORS` overrides the vectors directory. The C
   cross-check test is skipped there (it needs the source build).

4. PUBLISH (not done here): `FASTSLHDSA_MAVEN_URL=<url> FASTSLHDSA_MAVEN_USERNAME=... FASTSLHDSA_MAVEN_PASSWORD=...
   FASTSLHDSA_SIGNING_KEY=... FASTSLHDSA_SIGNING_PASSWORD=... ./gradlew -Pfastslhdsa.natives=<natives-dir>
   -PpomLicenseName=... -PpomLicenseUrl=... publishMavenPublicationToReleaseRepository`; for Maven Central
   upload the `<out-dir>` bundle of step 2 through the Central Portal.

## Version

One literal: `version=0.1.0` in `bindings/java/gradle.properties`. No lockfile carries it.
`build.gradle` and `settings.gradle` carry no version. The glue version
(`GLUE_VERSION` in `src/main/c/fastslhdsa_jni.c` and `Native.java`) and the C ABI version
(`Native.ABI_VERSION`) are not the package version.

## Tests from the source tree

    cd bindings/java && ./gradlew test        # -Pfastslhdsa.kat=full runs every sigGen case
