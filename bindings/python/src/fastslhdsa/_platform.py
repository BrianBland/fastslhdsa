"""Exact platform detection, shared by the loader and the build backend.

Imports nothing from the package so the build backend can load it by path.
"""

from __future__ import annotations

import glob
import platform
import sys
import sysconfig

# zig-out/dist/<target> directory names this package supports.
SUPPORTED_TARGETS = (
    "x86_64-linux-gnu",
    "x86_64-linux-musl",
    "aarch64-linux-gnu",
    "aarch64-linux-musl",
    "x86_64-macos",
    "aarch64-macos",
    "x86_64-windows-gnu",
    "aarch64-windows-gnu",
)

# Shared library file inside zig-out/dist/<target>/lib/, by operating system.
LIBRARY_FILE_BY_OS = {
    "linux": "libfastslhdsa.so",
    "macos": "libfastslhdsa.dylib",
    "windows": "fastslhdsa.dll",
}

_ARCHITECTURE_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_MULTI_ARCHITECTURE_TAGS = ("universal2", "universal", "intel", "fat", "fat3", "fat64")


class PlatformError(Exception):
    """No fastslhdsa native library exists for the running platform."""


def _architecture() -> str:
    """Architecture of the running interpreter process (not of the machine)."""
    candidate = sysconfig.get_platform().lower().rsplit("-", 1)[-1]
    if candidate in _MULTI_ARCHITECTURE_TAGS:
        candidate = platform.machine().lower()
    if candidate not in _ARCHITECTURE_ALIASES:
        raise PlatformError(
            f"fastslhdsa has no native library for the architecture {candidate!r} "
            f"(platform {sysconfig.get_platform()!r}); supported: {', '.join(SUPPORTED_TARGETS)}"
        )
    return _ARCHITECTURE_ALIASES[candidate]


def _linux_libc() -> str:
    name, _version = platform.libc_ver()
    if name == "glibc":
        return "gnu"
    if glob.glob("/lib/ld-musl-*.so.1") or glob.glob("/usr/lib/ld-musl-*.so.1"):
        return "musl"
    raise PlatformError("fastslhdsa could not tell whether this Linux system uses glibc or musl")


def detect_target() -> str:
    """The zig-out/dist/<target> name of the running interpreter, or PlatformError."""
    architecture = _architecture()
    if sys.platform.startswith("linux"):
        target = f"{architecture}-linux-{_linux_libc()}"
    elif sys.platform == "darwin":
        target = f"{architecture}-macos"
    elif sys.platform == "win32":
        target = f"{architecture}-windows-gnu"
    else:
        raise PlatformError(
            f"fastslhdsa has no native library for {sys.platform!r}; supported: {', '.join(SUPPORTED_TARGETS)}"
        )
    assert target in SUPPORTED_TARGETS, target
    return target


def library_file_name(target: str) -> str:
    assert target in SUPPORTED_TARGETS, target
    return LIBRARY_FILE_BY_OS[target.split("-")[1]]
