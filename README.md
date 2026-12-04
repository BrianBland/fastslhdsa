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
