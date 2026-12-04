# Packaging the Go module

Package (module) name: `github.com/gakonst/fastslhdsa/bindings/go`, package
`fastslhdsa`. There is no registry: Go users install straight from the GitHub
repository with `go get`, which resolves the module from the git tag
`bindings/go/vX.Y.Z` (the module lives in a subdirectory, so its tags carry the
`bindings/go/` prefix). The Go module proxy and checksum database pick the tag
up from GitHub on the first request; nothing is uploaded anywhere.

## Why prebuilt static libraries at the tag

The go command runs no build scripts at install time: whatever `go build`
needs must be in the module tree at the tag. The options evaluated:

1. cgo linking static libraries committed in the module per GOOS/GOARCH
   (`#cgo LDFLAGS: ${SRCDIR}/libfastslhdsa_<os>_<arch>.a`). Works with plain
   `go get`, `go mod vendor` (the libraries sit in the package directory, so
   vendoring keeps them) and cross-compilation with a cross C compiler. Needs
   cgo, which is on by default wherever a C compiler is installed. Chosen.
2. cgo-free: either loading a shared library at run time (purego-style
   dlopen), which means extracting an embedded binary to disk at run time or
   asking the user to install one, or rewriting the library in Go, which
   gives up the SIMD backends. Both are slower or more fragile; rejected.
3. Compiling the Zig sources to C (Zig's C backend) so cgo compiles them:
   no binaries in git, but no SIMD or SHA extensions; rejected for speed.

Default-branch commits carry no libraries (`bindings/go/.gitignore`); a
checkout builds the host's with `go generate` (`zig build lib`). Only the
release tag commit carries all eight.

## Targets consumed

From `zig-out/dist/<target>/lib/` (the static library: `libfastslhdsa.a`, on
Windows `fastslhdsa_static.lib`; the shared libraries are not used) and
`zig-out/dist/<target>/include/fastslhdsa.h`:

| dist target | file in the module (bindings/go/) | build constraint |
| --- | --- | --- |
| x86_64-linux-gnu | libfastslhdsa_linux_amd64.a | linux && amd64 && !fastslhdsa_musl |
| x86_64-linux-musl | libfastslhdsa_linux_amd64_musl.a | linux && amd64 && fastslhdsa_musl |
| aarch64-linux-gnu | libfastslhdsa_linux_arm64.a | linux && arm64 && !fastslhdsa_musl |
| aarch64-linux-musl | libfastslhdsa_linux_arm64_musl.a | linux && arm64 && fastslhdsa_musl |
| x86_64-macos | libfastslhdsa_darwin_amd64.a | darwin && amd64 |
| aarch64-macos | libfastslhdsa_darwin_arm64.a | darwin && arm64 |
| x86_64-windows-gnu (fastslhdsa_static.lib) | libfastslhdsa_windows_amd64.a | windows && amd64 |
| aarch64-windows-gnu (fastslhdsa_static.lib) | libfastslhdsa_windows_arm64.a | windows && arm64 |

The header goes to `bindings/go/fastslhdsa.h` (it is also committed on the
default branch). `wasm32-freestanding` and the shared libraries are not used.
Each library is checked against `zig-out/dist/SHA256SUMS` before it is copied.

## Commands

All run from `bindings/go`, need Go 1.22 or newer, and never compile Zig or
download anything.

- PACKAGE (lay the libraries of a dist tree into a module tree):

  ```sh
  go run native.go package -dist <zig-out/dist> -out <module dir>
  ```

  `-out` gets a complete copy of the module plus the eight libraries; with
  `-out .` it fills `bindings/go` in place, which is what the release commit
  needs. It fails if any of the eight targets or its SHA256SUMS entry is
  missing.

- TEST-INSTALLED (install from a git tag into a clean GOPATH and run every
  test, the ACVP vectors, `go vet`, the example and a vendored build against
  the installed copy):

  ```sh
  go run installtest.go -dist <zig-out/dist> [-repo <repository checkout>] [-race]
  ```

  It clones the repository into a temporary directory, runs PACKAGE there,
  commits the libraries under the tag `bindings/go/v<Version>` and makes git
  resolve `https://github.com/gakonst/fastslhdsa` to that clone, so `go get`
  takes exactly the path it takes from GitHub. Needs git and a C compiler
  (`go env CC`): gcc or clang on Linux and macOS, MinGW-w64 gcc on Windows
  x64, llvm-mingw on Windows arm64. `-race` needs a platform the race detector
  supports. On musl hosts add `GOFLAGS=-tags=fastslhdsa_musl`.

- TEST (source checkout, host library): `go generate && go test -race ./...`

## Version

The only file carrying the version: `bindings/go/version.go`
(`const Version = "0.1.0"`, a plain literal; a test checks it equals the
native library's version). There is no lockfile (`go.sum` does not exist: the
module has no dependencies). The module version itself is the git tag.

## Release (publish) procedure

On the release commit R of the default branch, with `zig build dist` output:

```sh
git checkout --detach R
(cd bindings/go && go run native.go package -dist ../../zig-out/dist -out .)
git add -f bindings/go/libfastslhdsa_*.a bindings/go/fastslhdsa.h
git commit -m "release: Go module vX.Y.Z native libraries"
git tag bindings/go/vX.Y.Z
git push origin bindings/go/vX.Y.Z        # the tag only; the default branch never gets the libraries
```

The tag commit is a child of R that is reachable only from the tag. Never move
or re-create a Go tag: the checksum database records its contents forever; fix
a bad release with a new patch version. After pushing,
`GOPROXY=https://proxy.golang.org go list -m github.com/gakonst/fastslhdsa/bindings/go@vX.Y.Z`
makes the proxy fetch it (optional; any user's first `go get` does the same).
