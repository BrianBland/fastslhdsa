# Packaging the Ruby gem

Package name: `fastslhdsa` (RubyGems). Pure Ruby on Fiddle; the native
library is the only binary.

## Primary: git install with Bundler (what users run)

```ruby
gem "fastslhdsa", git: "https://github.com/gakonst/fastslhdsa", glob: "bindings/ruby/*.gemspec"
```

Bundler checks out the repository, loads `bindings/ruby/fastslhdsa.gemspec`
and runs its extension `ext/fastslhdsa/extconf.rb`, which:

1. detects the target exactly (`lib/fastslhdsa/platform.rb`; unknown OS, CPU
   or libc is an error),
2. finds Zig (`$ZIG`, else `zig` on PATH) and checks it against
   `minimum_zig_version` in build.zig.zon, with a clear error otherwise,
3. runs `zig build dist-<target> --prefix <tmp>` in the repository root and
   copies `<tmp>/dist/<target>/{lib,bin}/<library>` to
   `lib/fastslhdsa/native/<target>/`,
4. writes an empty Makefile (no C extension is compiled).

If the library for the target is already in `lib/fastslhdsa/native/<target>/`
the build is skipped (set `FASTSLHDSA_REBUILD=1` to force). Nothing is ever
downloaded. Prebuilt release assets are not used.

Test of this path from a clean environment (a temp project with its own
`BUNDLE_PATH`, Bundler `git:` pointing at a local clone as a stand-in for
GitHub; checks the tests load the gem from that install, not the source):

```sh
cd bindings/ruby && rake test_git                     # REPO=file://<repo root>, REF=HEAD by default
cd bindings/ruby && rake test_git REPO=https://github.com/gakonst/fastslhdsa REF=<sha>
```

Needs Ruby >= 3.1 with bundler, rake, minitest (all ship with Ruby) and Zig
on PATH. `bundle install --local` is used, so no rubygems.org access is
needed (fiddle and minitest come with Ruby).

## Version

The only version literal: `lib/fastslhdsa/version.rb`
(`  VERSION = "0.1.0"`, pattern `^  VERSION = "(?P<v>[^"]+)"$`). The gemspec
reads it (no literal there). No Gemfile.lock is committed.

## Secondary (not used now): registry gems from prebuilt libraries

Native libraries per gem (from a tree laid out like `zig-out/dist/<target>/{lib,bin,include}`,
copied to `lib/fastslhdsa/native/<target>/` inside the gem):

| gem platform | dist target | file |
| --- | --- | --- |
| x86_64-linux | x86_64-linux-gnu | lib/libfastslhdsa.so |
| aarch64-linux | aarch64-linux-gnu | lib/libfastslhdsa.so |
| x86_64-linux-musl | x86_64-linux-musl | lib/libfastslhdsa.so |
| aarch64-linux-musl | aarch64-linux-musl | lib/libfastslhdsa.so |
| x86_64-darwin | x86_64-macos | lib/libfastslhdsa.dylib |
| arm64-darwin | aarch64-macos | lib/libfastslhdsa.dylib |
| x64-mingw-ucrt | x86_64-windows-gnu | bin/ or lib/fastslhdsa.dll |
| aarch64-mingw-ucrt | aarch64-windows-gnu | bin/ or lib/fastslhdsa.dll |
| ruby (all-platform fallback) | all eight above | as above |

wasm32-freestanding is not consumed. The platform gems and the
all-platform gem contain no extension, so installing them compiles nothing.

- Build (no Zig, Linux is fine for every platform):
  `cd bindings/ruby && rake gems DIST=<path>/zig-out/dist OUT=<out dir>`
  produces `fastslhdsa-0.1.0-<platform>.gem` for the 8 platforms and
  `fastslhdsa-0.1.0.gem` (all libraries).
- Test installed: `cd bindings/ruby && rake test_installed GEMS=<out dir>`
  installs the gem matching this machine (else the all-platform gem) into a
  temporary GEM_HOME and runs the tests, including the ACVP vectors from
  `FASTSLHDSA_VECTORS` (default: the repository's vectors/), against it.
- Publish (not done): `gem push <out dir>/fastslhdsa-0.1.0-<platform>.gem` for each
  file, all-platform gem last.
