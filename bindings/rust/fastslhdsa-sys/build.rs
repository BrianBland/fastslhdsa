//! Links the fastslhdsa static library for the target.
//!
//! Where the library comes from, in this order, with no network access:
//! 1. `FASTSLHDSA_LIB_DIR`: a directory holding a prebuilt static library
//!    of the target (`libfastslhdsa.a`; `fastslhdsa_static.lib` for Windows,
//!    whose `fastslhdsa.lib` is the DLL import library and is never used).
//! 2. `prebuilt/<target>/` inside this crate, present only in a crate packaged
//!    with `scripts/package.sh`, unless the `build-from-source` feature is on.
//! 3. Built from the Zig sources with `zig build lib` (Zig from `FASTSLHDSA_ZIG`
//!    or `zig` on PATH, the version build.zig.zon pins). This is the path of a
//!    git dependency on the repository.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LIBRARY_NAME: &str = "fastslhdsa";
const HEADER_RELATIVE: &str = "include/fastslhdsa.h";

/// Rust target (arch, os, env) to the directory name of `zig build dist` and
/// the Zig target query that builds it.
fn dist_target(arch: &str, os: &str, target_env: &str) -> Option<(&'static str, &'static str)> {
    match (arch, os, target_env) {
        ("x86_64", "linux", "gnu") => Some(("x86_64-linux-gnu", "x86_64-linux-gnu.2.17")),
        ("x86_64", "linux", "musl") => Some(("x86_64-linux-musl", "x86_64-linux-musl")),
        ("aarch64", "linux", "gnu") => Some(("aarch64-linux-gnu", "aarch64-linux-gnu.2.17")),
        ("aarch64", "linux", "musl") => Some(("aarch64-linux-musl", "aarch64-linux-musl")),
        ("x86_64", "macos", _) => Some(("x86_64-macos", "x86_64-macos")),
        ("aarch64", "macos", _) => Some(("aarch64-macos", "aarch64-macos")),
        ("x86_64", "windows", "gnu") => Some(("x86_64-windows-gnu", "x86_64-windows-gnu")),
        ("aarch64", "windows", "gnu" | "gnullvm") => Some(("aarch64-windows-gnu", "aarch64-windows-gnu")),
        // MSVC's link.exe needs an MSVC-ABI library: the GNU one calls MinGW's stack probe
        // ___chkstk_ms, and link.exe rejects Zig's bundled compiler_rt object (LNK1143).
        // zig build dist has no MSVC libraries, so these always build from source.
        ("x86_64", "windows", "msvc") => Some(("x86_64-windows-msvc", "x86_64-windows-msvc")),
        ("aarch64", "windows", "msvc") => Some(("aarch64-windows-msvc", "aarch64-windows-msvc")),
        _ => None,
    }
}

fn env_var(name: &str) -> Option<String> {
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn fail(message: &str) -> ! {
    eprintln!("fastslhdsa-sys: {message}");
    panic!("fastslhdsa-sys: {message}");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(fastslhdsa_unsupported_target)");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let source_root = find_source_root(&manifest_dir);
    if let Some(root) = &source_root {
        println!("cargo:rustc-env=FASTSLHDSA_HEADER={}", root.join(HEADER_RELATIVE).display());
    }
    let Some((dist_name, zig_query)) = dist_target(&arch, &os, &target_env) else {
        println!("cargo:rustc-cfg=fastslhdsa_unsupported_target");
        println!("cargo:rustc-env=FASTSLHDSA_UNSUPPORTED_TARGET={}", env::var("TARGET").unwrap_or_default());
        return;
    };
    if env_var("DOCS_RS").is_some() {
        return; // Documentation only: nothing links.
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let lib_dir = library_dir(&manifest_dir, &out_dir, source_root.as_deref(), dist_name, zig_query);
    link(&lib_dir, &out_dir, &os, &target_env);
}

/// The directory with build.zig, build.zig.zon, src/ and include/: `zig/` inside
/// a packaged crate, or the repository root of a git checkout.
fn find_source_root(manifest_dir: &Path) -> Option<PathBuf> {
    let candidates = [manifest_dir.join("zig"), manifest_dir.join("../../..")];
    candidates
        .into_iter()
        .find(|dir| dir.join("build.zig.zon").is_file() && dir.join(HEADER_RELATIVE).is_file())
        .map(|dir| dir.canonicalize().unwrap_or(dir))
}

fn library_dir(manifest_dir: &Path, out_dir: &Path, source_root: Option<&Path>, dist_name: &str, zig_query: &str) -> PathBuf {
    if let Some(dir) = env_var("FASTSLHDSA_LIB_DIR") {
        return PathBuf::from(dir);
    }
    let prebuilt = manifest_dir.join("prebuilt").join(dist_name);
    let from_source = env::var_os("CARGO_FEATURE_BUILD_FROM_SOURCE").is_some();
    if !from_source && prebuilt.is_dir() {
        println!("cargo:rerun-if-changed={}", prebuilt.display());
        return prebuilt;
    }
    let Some(root) = source_root else {
        fail("no prebuilt library for this target and no Zig sources to build one (expected zig/ in the crate or a repository checkout); set FASTSLHDSA_LIB_DIR to a directory holding libfastslhdsa.a");
    };
    build_with_zig(root, out_dir, zig_query)
}

/// The version of `minimum_zig_version = "x.y.z"` in build.zig.zon.
fn pinned_zig_version(root: &Path) -> String {
    let zon = fs::read_to_string(root.join("build.zig.zon"))
        .unwrap_or_else(|error| fail(&format!("cannot read build.zig.zon: {error}")));
    let line = zon
        .lines()
        .find(|line| line.contains("minimum_zig_version"))
        .unwrap_or_else(|| fail("build.zig.zon names no minimum_zig_version"));
    line.split('"').nth(1).unwrap_or_else(|| fail("cannot parse minimum_zig_version")).to_string()
}

fn build_with_zig(root: &Path, out_dir: &Path, zig_query: &str) -> PathBuf {
    for watched in ["build.zig", "build.zig.zon", "src", "include"] {
        println!("cargo:rerun-if-changed={}", root.join(watched).display());
    }
    let zig = env_var("FASTSLHDSA_ZIG").unwrap_or_else(|| "zig".to_string());
    let pinned = pinned_zig_version(root);
    let version = Command::new(&zig).arg("version").output().unwrap_or_else(|error| {
        fail(&format!(
            "building the native library needs Zig {pinned} (https://ziglang.org/download/) as `zig` on PATH or in FASTSLHDSA_ZIG; running '{zig}' failed: {error}"
        ))
    });
    let found = String::from_utf8_lossy(&version.stdout).trim().to_string();
    if found != pinned {
        fail(&format!("building the native library needs Zig {pinned}, but '{zig} version' reports '{found}'; install Zig {pinned} or point FASTSLHDSA_ZIG at it"));
    }
    let prefix = out_dir.join("zig-out");
    let mut command = Command::new(&zig);
    command.current_dir(root).args(["build", "lib", "-Doptimize=ReleaseFast"]);
    if let Some(jobs) = env_var("FASTSLHDSA_ZIG_JOBS") {
        command.arg(format!("-j{jobs}")); // Limit Zig's parallel jobs on a shared machine.
    }
    let status = command
        .arg(format!("-Dtarget={zig_query}"))
        .arg("--prefix")
        .arg(&prefix)
        .arg("--cache-dir")
        .arg(out_dir.join("zig-cache"))
        .status()
        .unwrap_or_else(|error| fail(&format!("cannot run '{zig} build lib': {error}")));
    if !status.success() {
        fail(&format!("'{zig} build lib -Dtarget={zig_query}' failed ({status}); its output is above"));
    }
    prefix.join("lib")
}

/// File names of the static library `zig build lib` installs for the target
/// OS. On Windows `fastslhdsa.lib` is the DLL's import library, never linked.
fn static_library_names(os: &str) -> [String; 1] {
    if os == "windows" {
        [format!("{LIBRARY_NAME}_static.lib")]
    } else {
        [format!("lib{LIBRARY_NAME}.a")]
    }
}

/// Links the static library under the name rustc looks for: `libNAME.a` on
/// GNU-like targets, `NAME.lib` on MSVC (a copy in OUT_DIR, so the import
/// library next to the original can never be picked up).
fn link(lib_dir: &Path, out_dir: &Path, os: &str, target_env: &str) {
    let names = static_library_names(os);
    let found = names
        .iter()
        .map(|name| lib_dir.join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| fail(&format!("no static library ({}) in {}", names.join(" or "), lib_dir.display())));
    let expected = if target_env == "msvc" { format!("{LIBRARY_NAME}.lib") } else { format!("lib{LIBRARY_NAME}.a") };
    let link_dir = out_dir.join("link");
    fs::create_dir_all(&link_dir).unwrap_or_else(|error| fail(&format!("cannot create {}: {error}", link_dir.display())));
    fs::copy(&found, link_dir.join(&expected)).unwrap_or_else(|error| fail(&format!("cannot copy {}: {error}", found.display())));
    println!("cargo:rustc-link-search=native={}", link_dir.display());
    println!("cargo:rustc-link-lib=static={LIBRARY_NAME}");
    if os == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    }
}
