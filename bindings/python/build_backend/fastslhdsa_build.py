"""PEP 517 build backend of the fastslhdsa Python package (standard library only).

A wheel holds the pure-Python package plus one native library for one
platform. The library comes from, in this order:

1. FASTSLHDSA_DIST=<dir>: a prebuilt tree laid out like zig-out/dist/<target>/lib
   (no compiler involved);
2. otherwise it is compiled from the Zig sources: the repository root two
   levels up (a git checkout, as pip uses for git+https URLs with
   #subdirectory=bindings/python) or zig-src/ inside an sdist. Zig is
   FASTSLHDSA_ZIG=<path> when set, else the ziglang package that
   get_requires_for_build_wheel asks the frontend to install.

There is no download and no silent fallback: anything missing is an error
saying what to do.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import importlib.util
import io
import os
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_SOURCE = PROJECT_ROOT / "src" / "fastslhdsa"
NAME = "fastslhdsa"
ZIG_REQUIREMENT = "ziglang==0.17.1"
ZIG_SOURCE_IN_SDIST = "zig-src"
# Entries of the repository root an sdist carries so zig build lib works from it.
ZIG_SOURCE_ENTRIES = ("build.zig", "build.zig.zon", "src", "include", "tools", "bench", "dst", "tests")
# Fixed timestamp of every archive entry (1980-01-01, the zip epoch) unless SOURCE_DATE_EPOCH is set.
ZIP_EPOCH_SECONDS = 315532800

# zig -Dtarget query of each dist target (as in the repository's build.zig).
ZIG_TARGET_QUERY = {
    "x86_64-linux-gnu": "x86_64-linux-gnu.2.17",
    "x86_64-linux-musl": "x86_64-linux-musl",
    "aarch64-linux-gnu": "aarch64-linux-gnu.2.17",
    "aarch64-linux-musl": "aarch64-linux-musl",
    "x86_64-macos": "x86_64-macos",
    "aarch64-macos": "aarch64-macos",
    "x86_64-windows-gnu": "x86_64-windows-gnu",
    "aarch64-windows-gnu": "aarch64-windows-gnu",
}
# Wheel platform tags; macOS tags are raised to the library's own minimum OS version.
LINUX_PLATFORM_TAGS = {
    "x86_64-linux-gnu": ("manylinux_2_17_x86_64", "manylinux2014_x86_64"),
    "aarch64-linux-gnu": ("manylinux_2_17_aarch64", "manylinux2014_aarch64"),
    "x86_64-linux-musl": ("musllinux_1_1_x86_64",),
    "aarch64-linux-musl": ("musllinux_1_1_aarch64",),
    "x86_64-windows-gnu": ("win_amd64",),
    "aarch64-windows-gnu": ("win_arm64",),
}
MACOS_MINIMUM = {"x86_64-macos": ((10, 13), "x86_64"), "aarch64-macos": ((11, 0), "arm64")}


class BuildError(Exception):
    pass


def _load_platform_module():
    spec = importlib.util.spec_from_file_location("_fastslhdsa_platform", PACKAGE_SOURCE / "_platform.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLATFORM = _load_platform_module()


def version() -> str:
    text = (PACKAGE_SOURCE / "_version.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([0-9A-Za-z.+-]+)"$', text, re.MULTILINE)
    if match is None:
        raise BuildError("src/fastslhdsa/_version.py has no __version__ literal")
    return match.group(1)


def _epoch_seconds() -> int:
    return max(int(os.environ.get("SOURCE_DATE_EPOCH", ZIP_EPOCH_SECONDS)), ZIP_EPOCH_SECONDS)


def _date_time() -> Tuple[int, int, int, int, int, int]:
    return time.gmtime(_epoch_seconds())[:6]


# ---------------------------------------------------------------- metadata


def metadata_text() -> str:
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    headers = [
        "Metadata-Version: 2.1",
        f"Name: {NAME}",
        f"Version: {version()}",
        "Summary: Fast SLH-DSA (FIPS 205) post-quantum signatures",
        "Home-page: https://github.com/gakonst/fastslhdsa",
        "License: MIT OR Apache-2.0",
        "Keywords: slh-dsa,sphincs+,fips-205,post-quantum,signatures",
        "Classifier: Programming Language :: Python :: 3",
        "Classifier: Operating System :: POSIX :: Linux",
        "Classifier: Operating System :: MacOS",
        "Classifier: Operating System :: Microsoft :: Windows",
        "Classifier: Topic :: Security :: Cryptography",
        "Classifier: Typing :: Typed",
        "Requires-Python: >=3.9",
        "Description-Content-Type: text/markdown",
    ]
    return "\n".join(headers) + "\n\n" + readme


def platform_tags(target: str, library: Path) -> Tuple[str, ...]:
    if target in LINUX_PLATFORM_TAGS:
        return LINUX_PLATFORM_TAGS[target]
    floor, architecture = MACOS_MINIMUM[target]
    major, minor = max(floor, macho_minimum_os(library.read_bytes()))
    return (f"macosx_{major}_{minor}_{architecture}",)


def macho_minimum_os(data: bytes) -> Tuple[int, int]:
    """Minimum macOS version (major, minor) recorded in a thin 64-bit Mach-O file."""
    magic_64 = 0xFEEDFACF
    load_command_build_version = 0x32
    load_command_version_min_macosx = 0x24
    header_bytes = 32
    if len(data) < header_bytes or struct.unpack_from("<I", data, 0)[0] != magic_64:
        raise BuildError("the macOS library is not a thin 64-bit Mach-O file")
    command_count = struct.unpack_from("<I", data, 16)[0]
    offset = header_bytes
    for _ in range(command_count):
        command, size = struct.unpack_from("<II", data, offset)
        if command == load_command_build_version:
            encoded = struct.unpack_from("<I", data, offset + 12)[0]
            return (encoded >> 16, (encoded >> 8) & 0xFF)
        if command == load_command_version_min_macosx:
            encoded = struct.unpack_from("<I", data, offset + 8)[0]
            return (encoded >> 16, (encoded >> 8) & 0xFF)
        assert size > 0
        offset += size
    raise BuildError("the macOS library records no minimum OS version")


# ---------------------------------------------------------------- wheel


def _record_hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return f"sha256={digest}"


def _package_files() -> List[Tuple[str, bytes]]:
    files = []
    for path in sorted(PACKAGE_SOURCE.iterdir()):
        if path.is_file() and (path.suffix == ".py" or path.name == "py.typed"):
            files.append((f"{NAME}/{path.name}", path.read_bytes()))
    return files


def write_wheel(wheel_directory: Path, target: str, library: Path) -> str:
    """Writes the wheel of target holding library; deterministic bytes. Returns its file name."""
    if target not in ZIG_TARGET_QUERY:
        raise BuildError(f"unsupported target {target}")
    if not library.is_file():
        raise BuildError(f"native library missing: {library}")
    tags = platform_tags(target, library)
    wheel_name = f"{NAME}-{version()}-py3-none-{'.'.join(tags)}.whl"
    dist_info = f"{NAME}-{version()}.dist-info"
    library_name = PLATFORM.library_file_name(target)
    entries = _package_files()
    entries.append((f"{NAME}/_lib/TARGET", (target + "\n").encode("ascii")))
    entries.append((f"{NAME}/_lib/{library_name}", library.read_bytes()))
    entries.append((f"{dist_info}/METADATA", metadata_text().encode("utf-8")))
    wheel_lines = ["Wheel-Version: 1.0", f"Generator: {NAME}_build", "Root-Is-Purelib: false"]
    wheel_lines += [f"Tag: py3-none-{tag}" for tag in tags]
    entries.append((f"{dist_info}/WHEEL", ("\n".join(wheel_lines) + "\n").encode("ascii")))
    entries.append((f"{dist_info}/top_level.txt", f"{NAME}\n".encode("ascii")))
    record = "".join(f"{name},{_record_hash(data)},{len(data)}\n" for name, data in entries)
    record += f"{dist_info}/RECORD,,\n"
    entries.append((f"{dist_info}/RECORD", record.encode("utf-8")))
    wheel_directory.mkdir(parents=True, exist_ok=True)
    date_time = _date_time()
    with zipfile.ZipFile(wheel_directory / wheel_name, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if name.endswith(library_name) else 0o644
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    return wheel_name


# ---------------------------------------------------------------- native library


def zig_source_root() -> Optional[Path]:
    for candidate in (PROJECT_ROOT / ZIG_SOURCE_IN_SDIST, PROJECT_ROOT.parent.parent):
        if (candidate / "build.zig").is_file() and (candidate / "include" / "fastslhdsa.h").is_file():
            return candidate
    return None


def _zig_command() -> List[str]:
    explicit = os.environ.get("FASTSLHDSA_ZIG")
    if explicit:
        return [explicit]
    if importlib.util.find_spec("ziglang") is None:
        raise BuildError(
            f"fastslhdsa: Zig is needed to compile the native library; the build frontend should have "
            f"installed {ZIG_REQUIREMENT}. Install it ({sys.executable} -m pip install '{ZIG_REQUIREMENT}'), "
            "set FASTSLHDSA_ZIG=/path/to/zig (0.17.1), or set FASTSLHDSA_DIST to a prebuilt dist tree"
        )
    return [sys.executable, "-m", "ziglang"]


def compile_library(target: str, work: Path) -> Path:
    source = zig_source_root()
    if source is None:
        raise BuildError(
            "fastslhdsa: no Zig sources found (expected the repository root two levels above "
            f"{PROJECT_ROOT} or {ZIG_SOURCE_IN_SDIST}/ in the sdist) and FASTSLHDSA_DIST is not set; "
            "install from the git repository or an sdist made by this backend"
        )
    prefix = work / "prefix"
    command = _zig_command() + [
        "build",
        "lib",
        f"-Dtarget={ZIG_TARGET_QUERY[target]}",
        "-Dlib-optimize=ReleaseFast",
        "--prefix",
        str(prefix),
        "--cache-dir",
        os.environ.get("FASTSLHDSA_ZIG_CACHE_DIR") or str(work / "zig-cache"),
    ]
    jobs = os.environ.get("FASTSLHDSA_ZIG_JOBS")
    if jobs:
        if not jobs.isdigit() or int(jobs) < 1:
            raise BuildError(f"fastslhdsa: FASTSLHDSA_ZIG_JOBS must be a positive integer, not {jobs!r}")
        command.append(f"-j{jobs}")
    print(f"fastslhdsa: compiling the native library for {target}: {' '.join(command)}", file=sys.stderr)
    completed = subprocess.run(command, cwd=source, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if completed.returncode != 0:
        output = completed.stdout.decode("utf-8", "replace")[-4000:]
        raise BuildError(f"fastslhdsa: zig build lib failed with exit code {completed.returncode}:\n{output}")
    library = prefix / "lib" / PLATFORM.library_file_name(target)
    if not library.is_file():
        raise BuildError(f"fastslhdsa: zig build lib succeeded but {library} is missing")
    return library


def dist_library(dist: Path, target: str) -> Path:
    library = dist / target / "lib" / PLATFORM.library_file_name(target)
    if not library.is_file():
        raise BuildError(f"fastslhdsa: FASTSLHDSA_DIST={dist} has no {library.relative_to(dist)}")
    return library


def host_target() -> str:
    try:
        return PLATFORM.detect_target()
    except PLATFORM.PlatformError as error:
        raise BuildError(str(error)) from None


# ---------------------------------------------------------------- PEP 517 hooks


def get_requires_for_build_wheel(config_settings: Optional[Dict] = None) -> List[str]:
    if os.environ.get("FASTSLHDSA_DIST") or os.environ.get("FASTSLHDSA_ZIG"):
        return []
    return [ZIG_REQUIREMENT]


def get_requires_for_build_sdist(config_settings: Optional[Dict] = None) -> List[str]:
    return []


def prepare_metadata_for_build_wheel(metadata_directory: str, config_settings: Optional[Dict] = None) -> str:
    dist_info = Path(metadata_directory) / f"{NAME}-{version()}.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(metadata_text(), encoding="utf-8")
    return dist_info.name


def build_wheel(
    wheel_directory: str, config_settings: Optional[Dict] = None, metadata_directory: Optional[str] = None
) -> str:
    target = host_target()
    dist = os.environ.get("FASTSLHDSA_DIST")
    if dist:
        return write_wheel(Path(wheel_directory), target, dist_library(Path(dist), target))
    with tempfile.TemporaryDirectory(prefix="fastslhdsa-build-") as work:
        library = compile_library(target, Path(work))
        return write_wheel(Path(wheel_directory), target, library)


def _sdist_members() -> List[Tuple[str, Path]]:
    members = []
    for name in ("pyproject.toml", "README.md", "PACKAGING.md"):
        members.append((name, PROJECT_ROOT / name))
    for directory in ("src", "build_backend", "tests", "examples", "scripts"):
        for path in sorted((PROJECT_ROOT / directory).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and "_lib" not in path.parts:
                members.append((path.relative_to(PROJECT_ROOT).as_posix(), path))
    source = zig_source_root()
    if source is None or source == PROJECT_ROOT / ZIG_SOURCE_IN_SDIST:
        raise BuildError("fastslhdsa: build the sdist from a git checkout of the repository")
    for entry in ZIG_SOURCE_ENTRIES:
        path = source / entry
        if path.is_file():
            members.append((f"{ZIG_SOURCE_IN_SDIST}/{entry}", path))
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and ".zig-cache" not in child.parts:
                    members.append((f"{ZIG_SOURCE_IN_SDIST}/{child.relative_to(source).as_posix()}", child))
    return members


def build_sdist(sdist_directory: str, config_settings: Optional[Dict] = None) -> str:
    base = f"{NAME}-{version()}"
    file_name = f"{base}.tar.gz"
    mtime = _epoch_seconds()
    members = _sdist_members()
    pkg_info = metadata_text().encode("utf-8")
    Path(sdist_directory).mkdir(parents=True, exist_ok=True)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in [("PKG-INFO", pkg_info)] + [(name, path.read_bytes()) for name, path in members]:
            info = tarfile.TarInfo(f"{base}/{name}")
            info.size = len(data)
            info.mtime = mtime
            info.mode = 0o644
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    with open(Path(sdist_directory) / file_name, "wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=mtime) as compressed:
            compressed.write(raw.getvalue())
    return file_name


__all__: Sequence[str] = (
    "build_sdist",
    "build_wheel",
    "get_requires_for_build_sdist",
    "get_requires_for_build_wheel",
    "prepare_metadata_for_build_wheel",
)
