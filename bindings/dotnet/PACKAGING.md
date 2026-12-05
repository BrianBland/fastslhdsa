# Packaging FastSlhDsa (.NET)

Package name: **FastSlhDsa** (NuGet), one package for every platform, target framework
`net8.0`, plus a `.snupkg` symbols package. All commands run from the repository root
with the .NET 8 SDK (or newer) and bash; none is interactive.

## Primary install: from git (no registry)

The documented install is a project reference to the git checkout (clone or submodule):

```sh
git clone https://github.com/gakonst/fastslhdsa
dotnet add reference fastslhdsa/bindings/dotnet/src/FastSlhDsa/FastSlhDsa.csproj
```

Building the reference runs `zig build lib -Doptimize=ReleaseFast` in the repository root
(`bindings/dotnet/src/FastSlhDsa/FastSlhDsa.Native.targets`, target `FastSlhDsaZigBuild`),
with Zig from `-p:Zig=`, else `$ZIG`, else `zig` on `PATH`. A missing Zig, an unsupported
host or a missing output is a build error naming the fix; nothing is downloaded. The host
library is copied next to the referencing application and packed as
`runtimes/<host-rid>/native/`.

Test of exactly that path in a clean directory (clone of a file URL standing in for GitHub,
new console app, reference, quick start, then the full suite in the clone):

```sh
bindings/dotnet/scripts/test-git-install.sh [REPO_URL] [REV]    # default: this checkout, HEAD
```

A local package from git: `bindings/dotnet/scripts/pack.sh OUT_DIR` (host platform only,
built with Zig), then `dotnet add package FastSlhDsa --source OUT_DIR`.

## Secondary: the all-platform package (registry-ready, not published)

**PACKAGE** (no Zig; input is a tree laid out like `zig-out/dist/<target>/lib`):

```sh
bindings/dotnet/scripts/pack.sh OUT_DIR DIST_DIR
# = dotnet pack bindings/dotnet/src/FastSlhDsa -c Release -o OUT_DIR \
#     -p:ContinuousIntegrationBuild=true -p:FastSlhDsaNativeDir=DIST_DIR
```

Produces `OUT_DIR/FastSlhDsa.<version>.nupkg` and `OUT_DIR/FastSlhDsa.<version>.snupkg`.
Package validation (`EnablePackageValidation`), readme, license expression, repository URL,
deterministic build and Source Link-style embedded sources are part of `dotnet pack`. Any of
the eight targets missing from DIST_DIR fails the pack.

Dist targets consumed and where they go in the package (wasm32-freestanding is not used):

| dist target | file | package path |
| --- | --- | --- |
| x86_64-linux-gnu | lib/libfastslhdsa.so | runtimes/linux-x64/native/libfastslhdsa.so |
| x86_64-linux-musl | lib/libfastslhdsa.so | runtimes/linux-musl-x64/native/libfastslhdsa.so |
| aarch64-linux-gnu | lib/libfastslhdsa.so | runtimes/linux-arm64/native/libfastslhdsa.so |
| aarch64-linux-musl | lib/libfastslhdsa.so | runtimes/linux-musl-arm64/native/libfastslhdsa.so |
| x86_64-macos | lib/libfastslhdsa.dylib | runtimes/osx-x64/native/libfastslhdsa.dylib |
| aarch64-macos | lib/libfastslhdsa.dylib | runtimes/osx-arm64/native/libfastslhdsa.dylib |
| x86_64-windows-gnu | lib/fastslhdsa.dll | runtimes/win-x64/native/fastslhdsa_native.dll |
| aarch64-windows-gnu | lib/fastslhdsa.dll | runtimes/win-arm64/native/fastslhdsa_native.dll |

On Windows the package renames the library: file names there ignore case, so
fastslhdsa.dll would be the managed FastSlhDsa.dll, and one of the two would
overwrite the other in an application's output directory.

**TEST-INSTALLED** (restores the built package from a local feed into an empty package
cache, in a temporary copy of the tests, and runs the whole suite incl. the ACVP vectors from
`vectors/`; works on Linux, macOS and Windows with bash):

```sh
bindings/dotnet/scripts/test-installed.sh OUT_DIR
```

**TEST** (from source; needs Zig): `bindings/dotnet/scripts/test.sh`
(`FASTSLHDSA_KAT=full` runs every sigGen case of every set).

**PUBLISH** (not done; would be):

```sh
dotnet nuget push OUT_DIR/FastSlhDsa.<version>.nupkg --api-key "$NUGET_API_KEY" --source https://api.nuget.org/v3/index.json
```

(the `.snupkg` next to it is pushed with it).

## Version

The only file carrying the version is `bindings/dotnet/Directory.Build.props`
(`    <Version>0.1.0</Version>`, a plain literal rewritten by `scripts/set-version`). The four
`.csproj` files inherit it and are listed as unversioned in `scripts/set-version`. There are
no lockfiles.

## License

The package declares `PackageLicenseExpression` `MIT OR Apache-2.0` in
`src/FastSlhDsa/FastSlhDsa.csproj`, the repository's license, and packs `LICENSE-MIT` and
`LICENSE-APACHE` from the repository root.
