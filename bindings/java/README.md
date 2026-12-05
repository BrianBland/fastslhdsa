# fastslhdsa for Java and Kotlin

SLH-DSA (FIPS 205) signatures for Java 11+ and Kotlin, on top of the
fastslhdsa native library through JNI. One jar with no runtime dependencies.

## Install (from the Git repository)

The binding is built from source with [Zig](https://ziglang.org/download/)
(the version in `build.zig.zon`, `minimum_zig_version`) and a JDK 11+.
Put `zig` on PATH (or set `ZIG=/path/to/zig`). Nothing is downloaded at
run time: the native library for your platform is compiled into the jar.

**Gradle** (source dependency on this directory), `settings.gradle.kts`:

~~~kotlin
sourceControl {
    gitRepository(uri("https://github.com/gakonst/fastslhdsa.git")) {
        producesModule("io.github.gakonst:fastslhdsa")
        rootDir = "bindings/java"
    }
}
~~~

`build.gradle.kts`:

~~~kotlin
dependencies {
    implementation("io.github.gakonst:fastslhdsa") { version { branch = "master" } }
}
~~~

(Pin a release with `implementation("io.github.gakonst:fastslhdsa:0.1.0")`
once a Git tag named exactly `0.1.0` exists.)

**Maven, sbt, or any other build**: install it into your local Maven
repository once, then depend on it as usual:

~~~sh
git clone https://github.com/gakonst/fastslhdsa && cd fastslhdsa/bindings/java
./gradlew publishToMavenLocal
~~~

~~~xml
<dependency>
  <groupId>io.github.gakonst</groupId>
  <artifactId>fastslhdsa</artifactId>
  <version>0.1.0</version>
</dependency>
~~~

`./gradlew publishToMavenLocal -Pfastslhdsa.targets=all` cross-compiles the
native library for every supported platform into the one jar.

## Quick start

~~~java
try (KeyPair keys = FastSlhDsa.keygen(ParameterSet.SHA2_128S)) {
    byte[] message = "hello".getBytes(StandardCharsets.UTF_8);
    Signature signature = FastSlhDsa.sign(keys.secretKey(), message);
    boolean valid = FastSlhDsa.verify(keys.publicKey(), message, signature);
}
~~~

Kotlin: `FastSlhDsa.keygen().use { keys -> FastSlhDsa.sign(keys.secretKey(), message) }`.

## Signer: repeated signing, fastest

~~~java
try (Signer signer = Signer.create(secretKey)) {       // threads: min(CPUs, 8), cache: 2 layers
    Signature a = signer.sign(message, context);         // hedged
    Signature b = signer.signDeterministic(message);      // same inputs, same bytes
    Signature c = signer.signPrehash(PreHash.SHA2_256, message); // HashSLH-DSA of the message
}                                                         // threads stopped, memory zeroized and freed
~~~

`Signer.create(secretKey, threads, cacheLayers)` picks the thread count
(0 = auto, 1 = none, up to 16) and cache (0, 1 or 2 layers). Creating one
takes longer than one signature; then it signs several times faster.

## API

- `ParameterSet`: the 12 FIPS 205 sets (`SHA2_128S` is `DEFAULT`), with sizes and names.
- `PreHash`: the 12 HashSLH-DSA functions.
- `FastSlhDsa.keygen(set)`, `keygenFromSeed(set, seed)`, `sign`, `signDeterministic`,
  `signPrehash`, `signPrehashDeterministic`, `verify`, `verifyPrehash`. Each takes an
  optional trailing `context` (0 to 255 bytes); messages may be `byte[]` or `ByteBuffer`.
- `PublicKey`, `SecretKey`, `Signature`, `KeyPair`, `Signer`; `fromBytes`/`toBytes` convert.
- `FastSlhDsaException` (unchecked) with `status()` and the library's message; subclasses
  `InvalidArgumentException`, `InvalidKeyException`, `FaultDetectedException`,
  `RandomUnavailableException`, `BusyException`, `ClosedException`.

Exceptions are unchecked because every one is a programming error (wrong
length, context over 255 bytes, use after close) or an environment failure
the caller cannot fix locally (no OS randomness, a detected hardware fault);
an invalid signature is not an exception. Javadoc: `./gradlew javadoc`.
Nullability: every parameter and result is non-null (JSpecify `@NullMarked`,
which Kotlin reads as non-null types).

## What you cannot get wrong

- A secret key cannot be passed where a public key goes: they are distinct final types,
  and every key carries its parameter set, so keys of different sets cannot be mixed.
- `SecretKey` prints as `SecretKey[SLH-DSA-SHA2-128s, redacted]`, is not `Serializable`,
  is exported only by `toBytes()`, and is zeroized by `destroy()`/`close()` (and when garbage collected).
- Keys are checked when made: wrong lengths raise, and a secret key whose PK.root does not match is rejected.
- `verify` returns `false` for any bad signature (wrong length included); it raises only for
  programmer errors such as a context over 255 bytes.
- Signing is hedged unless the method name says `Deterministic`; pre-hash signing takes the
  message and hashes it itself, so a wrong digest cannot be passed.
- Every signature is self-checked by the library before it is returned (fault hardening, always on).
- A closed `Signer` or destroyed `SecretKey` raises `ClosedException`; `close()` waits for a
  running call, so native memory is never freed under it. A `Signer` may be shared by threads
  (calls are serialized); all `FastSlhDsa` methods are thread-safe.
- At load the binding checks the native library's ABI and glue versions and every parameter set's
  sizes, and refuses to run on a mismatch. An unsupported platform fails with a message naming it.

## Platforms

Linux x86_64/aarch64 (glibc 2.17+ and musl), macOS x86_64/arm64, Windows
x86_64/arm64. The loader picks the library from `os.name`, `os.arch` and the
libc this JVM has mapped, and extracts it to a private temporary directory.
`-Dfastslhdsa.library.path=/abs/path/libfastslhdsa_jni.so` loads a JNI library
you built instead (`./gradlew nativeLibraries`, see `build/native-resources`).

## Performance

The binding adds one copy of each input into C memory and nothing else.
SLH-DSA-SHA2-128s on an AMD EPYC 9255 (Zen 5), minimum over 9 interleaved
runs on a shared machine, C ABI vs Java (`./gradlew bench`, src/test/c/cbench.c):
verify 37.8 vs 37.7 us, one-shot hedged sign 33.6 vs 34.4 ms, Signer 1 thread
25.4 vs 25.2 ms, Signer 4 threads 9.1 vs 8.2 ms (noise; medians were dominated
by load from other jobs).

## Development

~~~sh
./gradlew test             # ACVP and formal vectors, round trips, misuse, concurrency, JCA, C cross-check
./gradlew runExample       # src/test/java/.../example/Example.java
./gradlew bench -Pbench.args="signer4 20"
scripts/consumer-test git file://$PWD/../..   # the git install path, from a clean project
~~~

`PACKAGING.md` covers building a jar with every platform's native library.
