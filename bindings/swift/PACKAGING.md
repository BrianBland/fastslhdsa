# Packaging the Swift package

Package name: `FastSLHDSA` (SwiftPM package at the repository root,
Package.swift), library product `FastSLHDSA`, Swift sources in
bindings/swift/Sources. Swift 6.0 or newer (`swift-tools-version:6.0`).

## Primary path: git dependency, built from source

SwiftPM installs packages from their git URL; there is no registry upload.

```swift
.package(url: "https://github.com/gakonst/fastslhdsa", branch: "master")   // or from: "0.1.0" once tagged
```

The native code is the static library `libfastslhdsa.a` (`fastslhdsa.lib` on
Windows), found through pkg-config by the system library target
`CFastSLHDSA` (`pkgConfig: "fastslhdsa"`). The user, or CI, builds it once
from the dependency checkout:

```sh
swift package resolve
sh .build/checkouts/fastslhdsa/bindings/swift/scripts/build-native --prefix .fastslhdsa
export PKG_CONFIG_PATH=$PWD/.fastslhdsa/lib/pkgconfig
swift build
```

`build-native` runs `zig build lib -Dlib-optimize=ReleaseFast` (Zig from `$ZIG`
or PATH; a clear error names the version to install otherwise; nothing is
downloaded), copies the static library and header to `<prefix>/lib` and
`<prefix>/include` and writes `<prefix>/lib/pkgconfig/fastslhdsa.pc`. Only the
static library is installed, so programs carry no run-time dependency. A
build without `PKG_CONFIG_PATH` stops at `#error "fastslhdsa.h not found: ..."`
(bindings/swift/Sources/CFastSLHDSA/shim.h) naming the fix.

## Commands for CI

All run from a checkout; none compiles Zig except where noted.

- PACKAGE (no Zig): there is no package file for the git path; the artifact
  for Apple platforms is the XCFramework zip:
  `python3 -I bindings/swift/scripts/xcframework.py assemble --dist zig-out/dist --out <out>`
  writes `<out>/FastSLHDSANative.xcframework`, `<out>/FastSLHDSANative.xcframework.zip`
  (deterministic: sorted entries, fixed times and modes) and prints
  `checksum <sha256>`, the SwiftPM checksum of that zip. Runs on Linux.
- INSTALL NATIVE FROM DIST (no Zig): `bindings/swift/scripts/build-native --prefix <dir> --from-dist zig-out/dist`
  picks `<dist>/<host target>/lib/libfastslhdsa.a` (`fastslhdsa_static.lib` on
  Windows, installed as `fastslhdsa.lib`) and `include/fastslhdsa.h`, checks
  both against `<dist>/SHA256SUMS`, and writes the .pc file. Host target:
  `x86_64|aarch64` + `-linux-gnu` / `-linux-musl` (musl when `/lib/ld-musl-*`
  exists) / `-macos` / `-windows-gnu` (MSYS/MinGW shell).
- TEST (source tree): `bindings/swift/scripts/build-native` (Zig) or
  `... --from-dist zig-out/dist`, then from the repository root
  `PKG_CONFIG_PATH=$PWD/bindings/swift/.native/lib/pkgconfig swift test --scratch-path bindings/swift/.build`
  (`FASTSLHDSA_KAT=full` runs the ACVP signing vectors of all 12 sets).
- TEST-INSTALLED: `bindings/swift/scripts/test-installed [--from-dist zig-out/dist] [--repo URL] [--revision SHA]`
  creates a fresh consumer package in a temporary directory that depends on
  the repository by git URL (default: `file://` of this checkout at its HEAD
  commit), resolves it, runs build-native from the resolved checkout, builds
  in release mode and runs the ACVP check (bindings/swift/Integration/KATCheck)
  against the installed package. Needs swift and git; Zig unless
  `--from-dist`. Linux and macOS (POSIX sh); on Windows run it from Git Bash.
- PUBLISH: nothing to upload. A release is the git tag `v0.1.0` (SwiftPM
  resolves `from: "0.1.0"` to tag `0.1.0` or `v0.1.0`). Optionally attach
  `FastSLHDSANative.xcframework.zip` to the GitHub release and set
  `xcframeworkURL` and `xcframeworkChecksum` at the top of Package.swift in
  the tagged commit; Apple platforms then use the binary target and need no Zig.

## Version

No file of the Swift package carries the package version: SwiftPM takes it
from the git tag. Package.swift is listed in `UNVERSIONED` of
scripts/set-version. The library version reaches Swift at run time
(`NativeLibrary.version`). There is no lockfile (Package.resolved is not
committed). `NativeLibrary.expectedABIVersion` (Sources/FastSLHDSA/Native.swift)
is the C ABI version, changed only with the header's `FASTSLHDSA_ABI_VERSION`.

## Dist targets consumed

| zig-out/dist target | Used by | Where |
| --- | --- | --- |
| x86_64-linux-gnu, aarch64-linux-gnu | build-native --from-dist | `<prefix>/lib/libfastslhdsa.a` |
| x86_64-linux-musl, aarch64-linux-musl | build-native --from-dist | `<prefix>/lib/libfastslhdsa.a` |
| x86_64-macos, aarch64-macos | build-native --from-dist; xcframework.py | `<prefix>/lib/libfastslhdsa.a`; fat archive in `macos-arm64_x86_64/` |
| x86_64-windows-gnu, aarch64-windows-gnu | build-native --from-dist | `fastslhdsa_static.lib` as `<prefix>/lib/fastslhdsa.lib` |
| aarch64-ios, aarch64-ios-simulator, x86_64-ios-simulator | xcframework.py when present (not built by `zig build dist` today) | `ios-arm64/`, `ios-arm64_x86_64-simulator/` |
| wasm32-freestanding | not used | - |

## XCFramework layout

`xcframework.py assemble` writes, without Xcode or lipo:

```
FastSLHDSANative.xcframework/
  Info.plist                      AvailableLibraries, CFBundlePackageType XFWK, format 1.0
  macos-arm64_x86_64/libfastslhdsa.a            fat archive (arm64 + x86_64), lipo layout
  macos-arm64_x86_64/Headers/fastslhdsa.h
  macos-arm64_x86_64/Headers/module.modulemap   module CFastSLHDSA
  ios-arm64/...                                 when aarch64-ios is in the dist tree
  ios-arm64_x86_64-simulator/...                when both simulator targets are
```

`xcframework.py check <path>` validates it: plist keys, one library per
platform and variant, the Mach-O architectures inside each archive against
`SupportedArchitectures`, headers and module map present. On a macOS runner,
`xcodebuild -create-xcframework -library <fat.a> -headers <dir> ...` builds the
same layout and is an equivalent alternative.

## Zig and iOS

Measured with Zig 0.17.1 on Linux (no Apple SDK), `zig build lib -j16
-Dlib-optimize=ReleaseFast -Dtarget=<target> --prefix <dir>`:

| Target | Static library | Shared library |
| --- | --- | --- |
| aarch64-ios | builds (Mach-O arm64, LC_BUILD_VERSION platform iOS, 30 exported `fastslhdsa_*` symbols, only libSystem symbols undefined) | link fails (`undefined symbol: _writev`, `___error`, ...: no iOS libSystem stubs without an SDK), so the `lib` step exits 1 and installs nothing |
| aarch64-ios-simulator | builds (platform iOS simulator) | builds |
| x86_64-ios-simulator | builds (platform iOS simulator) | builds |

The XCFramework needs only the static libraries. For aarch64-ios take
`libfastslhdsa.a` from the static library's step (today it stays in
`.zig-cache/o/<hash>/` because the failing dylib stops the install), or add a
static-only install step for iOS targets to build.zig; then place the three
iOS targets as `<dist>/<target>/{lib/libfastslhdsa.a,include/fastslhdsa.h}` next
to the dist tree. With all five static libraries `xcframework.py assemble`
produced macos-arm64_x86_64, ios-arm64 and ios-arm64_x86_64-simulator slices
whose Mach-O platforms check as 1, 2 and 7, byte-identical on a rerun. Linking
the iOS slices into an app (Xcode) has not been tried: no macOS machine here.
