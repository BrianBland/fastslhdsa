# Packaging the Python binding

Package name: `fastslhdsa` (import name `fastslhdsa`). Pure Python over ctypes;
each wheel carries one native library. Python >= 3.9. The build backend
(`build_backend/fastslhdsa_build.py`) uses only the standard library.

## Primary: install from the git repository

```sh
pip install 'fastslhdsa @ git+https://github.com/gakonst/fastslhdsa#subdirectory=bindings/python'
```

pip clones the repository and builds `bindings/python` in place. The backend's
`get_requires_for_build_wheel` asks pip for `ziglang==0.17.1` and compiles the
library from the repository root with
`python -m ziglang build lib -Dtarget=<target query> -Dlib-optimize=ReleaseFast --prefix <tmp> --cache-dir <tmp>`
(target query per platform: `x86_64-linux-gnu.2.17`, `aarch64-linux-gnu.2.17`,
`*-linux-musl`, `*-macos`, `*-windows-gnu`, the same queries as `zig build dist`),
then writes a wheel tagged `py3-none-<platform>` holding it. Nothing is
compiled at run time and nothing is downloaded except the `ziglang` build
dependency by pip.

- `FASTSLHDSA_ZIG=/path/to/zig`: use that Zig 0.17.1; `ziglang` is then not requested.
- `FASTSLHDSA_ZIG_CACHE_DIR=<dir>`: keep Zig's build cache there instead of a
  temporary directory (repeated builds reuse it).
- `FASTSLHDSA_ZIG_JOBS=<n>`: limit Zig to n parallel jobs (`zig build -j<n>`).
- `FASTSLHDSA_DIST=<dir>`: package `<dir>/<target>/lib/<library>` from a prebuilt
  `zig build dist` tree, no compiler at all.
- An sdist made by this backend carries the Zig sources under `zig-src/` and
  builds the same way. Without Zig sources and without `FASTSLHDSA_DIST` the
  build stops with an error saying so.

Test command (clean virtual environments: builds the wheel from the git URL
with `pip wheel`, the same PEP 517 build `pip install` runs, installs it into
each environment and runs the tests and the example against the installed
package; `--python` needs uv; `--work-dir <dir>` keeps the environments and
the wheel, `--reuse-wheel` reinstalls that wheel without rebuilding):

```sh
python3 bindings/python/scripts/test_install.py --git "file://$PWD" --python 3.9 --python 3.13
# or, for the GitHub repository: --git https://github.com/gakonst/fastslhdsa@<ref>
```

The tests read `vectors/acvp/` and `include/fastslhdsa.h` from the checkout the
script lives in (override with `FASTSLHDSA_REPOSITORY`). The C cross-check
test needs a C compiler (`CC` or `cc`) and is skipped on Windows.

## Secondary (not used): registry wheels from a prebuilt dist tree

1. PACKAGE, no Zig needed, from a tree laid out like `zig-out/dist/<target>/{lib,include}`:

   ```sh
   python3 bindings/python/scripts/build_wheels.py --dist zig-out/dist --out <out-dir> --twine-check
   ```

   Writes 8 wheels and 1 sdist into `<out-dir>`, byte-for-byte reproducible
   (fixed timestamps, sorted entries; `SOURCE_DATE_EPOCH` overrides).
   `--twine-check` needs `twine` installed (`pip install twine`).

2. TEST-INSTALLED, in a fresh venv, against the wheel for the running platform:

   ```sh
   python3 bindings/python/scripts/test_install.py --wheels <out-dir>
   ```

3. Version files (plain literals, rewrite both from build.zig.zon; no lockfiles):
   - `bindings/python/pyproject.toml`: `version = "0.1.0"`
   - `bindings/python/src/fastslhdsa/_version.py`: `__version__ = "0.1.0"`

   The tests also check that `__version__` equals the native library's
   `fastslhdsa_version()`.

4. Dist targets consumed (wasm32-freestanding is not used) and wheel contents:

   | dist target | file taken | wheel platform tag |
   | --- | --- | --- |
   | x86_64-linux-gnu | lib/libfastslhdsa.so | manylinux_2_17_x86_64.manylinux2014_x86_64 |
   | aarch64-linux-gnu | lib/libfastslhdsa.so | manylinux_2_17_aarch64.manylinux2014_aarch64 |
   | x86_64-linux-musl | lib/libfastslhdsa.so | musllinux_1_1_x86_64 |
   | aarch64-linux-musl | lib/libfastslhdsa.so | musllinux_1_1_aarch64 |
   | x86_64-macos | lib/libfastslhdsa.dylib | macosx_<max(10.13, library minos)>_x86_64 |
   | aarch64-macos | lib/libfastslhdsa.dylib | macosx_<max(11.0, library minos)>_arm64 |
   | x86_64-windows-gnu | lib/fastslhdsa.dll | win_amd64 |
   | aarch64-windows-gnu | lib/fastslhdsa.dll | win_arm64 |

   Inside each wheel the library sits at `fastslhdsa/_lib/<file>` next to
   `fastslhdsa/_lib/TARGET` (the dist target name); at import the package
   detects the running platform exactly and refuses a mismatch. The macOS tag
   is read from the dylib's LC_BUILD_VERSION.

5. Publish command (never run here): `python3 -m twine upload <out-dir>/*`.
