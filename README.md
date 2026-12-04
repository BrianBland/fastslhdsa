# fastslhdsa

Fast, zero-allocation SLH-DSA (FIPS 205) in Zig, starting with SLH-DSA-SHA2-128s.

Goals: byte-identical output to FIPS 205, signing under 10 ms for SHA2-128s with
the standard parameters, std-only, no allocator in the library.

Signing is always fault-hardened: tree roots and the FORS public key are
computed twice and compared before they are signed, cached layers are
checked against PK.root, and every signature is verified before release
(docs/HARDENING.md).

Status: work in progress.

## Python

```sh
pip install 'fastslhdsa @ git+https://github.com/gakonst/fastslhdsa#subdirectory=bindings/python'
```

Compiles the library with Zig from the `ziglang` build dependency; nothing to
preinstall. See [bindings/python](bindings/python/README.md).

## Ruby

```ruby
# Gemfile
gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", glob: "bindings/ruby/*.gemspec"
```

Builds the library with Zig (on `PATH` or `$ZIG`) at `bundle install`. See
[bindings/ruby](bindings/ruby/README.md).

## Go

```sh
go get github.com/gakonst/fastslhdsa/bindings/go@latest
```

Release tags `bindings/go/vX.Y.Z` carry the static library for Linux (glibc
and musl), macOS and Windows on x86_64 and arm64, linked through cgo; a source
checkout builds it with `go generate`. See [bindings/go](bindings/go/README.md).

## Rust

```toml
[dependencies]
fastslhdsa = { git = "https://github.com/gakonst/fastslhdsa" }
```

Builds the library from the Zig sources with Zig 0.17.1 on `PATH` (or links a
prebuilt one from `FASTSLHDSA_LIB_DIR`). See [bindings/rust](bindings/rust/README.md).

## Node.js, browsers, Deno, Bun

```sh
git clone --depth 1 https://github.com/gakonst/fastslhdsa
cd fastslhdsa/bindings/node && npm install && npm pack   # needs Zig 0.17.1
npm install /path/to/fastslhdsa/bindings/node/fastslhdsa-0.1.0.tgz   # in your project
```

A Node-API addon in Node.js and WebAssembly elsewhere, with TypeScript types.
See [bindings/node](bindings/node/README.md).

## .NET

```sh
git clone https://github.com/gakonst/fastslhdsa
dotnet add reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj
```

The first build compiles the library with Zig (`zig` on `PATH` or `ZIG`). See
[bindings/dotnet](bindings/dotnet/README.md).

## Java and Kotlin

```kotlin
// settings.gradle.kts
sourceControl {
    gitRepository(uri("https://github.com/gakonst/fastslhdsa.git")) {
        producesModule("io.github.gakonst:fastslhdsa")
        rootDir = "bindings/java"
    }
}
// build.gradle.kts
dependencies { implementation("io.github.gakonst:fastslhdsa") { version { branch = "master" } } }
```

One Java 11+ jar over JNI; the build compiles the library with Zig (`zig` on
`PATH` or `ZIG`). Maven users run `./gradlew publishToMavenLocal` in a clone.
See [bindings/java](bindings/java/README.md).

## Swift

```swift
.package(url: "https://github.com/gakonst/fastslhdsa", branch: "master")
```

Product `FastSLHDSA`. Build the native library once with Zig from the
dependency checkout (`bindings/swift/scripts/build-native`) and point
pkg-config at it. See [bindings/swift](bindings/swift/README.md).
