#!/usr/bin/env python3
"""Assembles FastSLHDSANative.xcframework from static libraries, without Xcode.

    python3 -I xcframework.py assemble --dist DIR --out DIR
    python3 -I xcframework.py check PATH.xcframework

assemble reads DIR/<target>/lib/libfastslhdsa.a and DIR/<target>/include/fastslhdsa.h
for the targets below (zig-out/dist layout); aarch64-macos and x86_64-macos are
required, the iOS targets are used when present. It writes the XCFramework, a
deterministic zip of it (the GitHub release asset) and prints the zip's sha256,
which is the SwiftPM checksum of the binary target.

An XCFramework is a directory with an Info.plist listing one library per
platform variant; a platform variant with several architectures holds one fat
(universal) archive, written here the way lipo writes it.
"""

import argparse
import hashlib
import os
import plistlib
import shutil
import struct
import sys
import zipfile

NAME = "FastSLHDSANative"
LIBRARY = "libfastslhdsa.a"
HEADER = "fastslhdsa.h"
MODULE_MAP = """module CFastSLHDSA {
    header "fastslhdsa.h"
    export *
}
"""

# Mach-O cpu types and subtypes (mach/machine.h).
CPU = {"arm64": (0x0100000C, 0, 14), "x86_64": (0x01000007, 3, 12)}
FAT_MAGIC = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
LC_BUILD_VERSION = 0x32
# LC_BUILD_VERSION platforms (mach-o/loader.h) of each XCFramework platform and variant.
MACHO_PLATFORM = {("macos", None): 1, ("ios", None): 2, ("ios", "simulator"): 7}

# (library identifier, platform, variant, [(dist target, architecture)]).
SLICES = [
    ("macos-arm64_x86_64", "macos", None, [("aarch64-macos", "arm64"), ("x86_64-macos", "x86_64")]),
    ("ios-arm64", "ios", None, [("aarch64-ios", "arm64")]),
    ("ios-arm64_x86_64-simulator", "ios", "simulator",
     [("aarch64-ios-simulator", "arm64"), ("x86_64-ios-simulator", "x86_64")]),
]
REQUIRED = {"aarch64-macos", "x86_64-macos"}
ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def fail(message):
    sys.exit(f"xcframework: {message}")


def fat_archive(thin):
    """A universal file of the (architecture, bytes) pairs, as lipo writes it."""
    header = struct.pack(">II", FAT_MAGIC, len(thin))
    offset = 8 + 20 * len(thin)
    entries = []
    body = b""
    for arch, data in thin:
        cputype, subtype, align = CPU[arch]
        start = (offset + (1 << align) - 1) & ~((1 << align) - 1)
        body += b"\0" * (start - offset) + data
        entries.append(struct.pack(">IIIII", cputype, subtype, start, len(data), align))
        offset = start + len(data)
    return header + b"".join(entries) + body


def archive_platforms(data):
    """The LC_BUILD_VERSION platforms of every Mach-O object in an ar archive or fat file."""
    if struct.unpack(">I", data[:4])[0] == FAT_MAGIC:
        count = struct.unpack(">I", data[4:8])[0]
        found = set()
        for index in range(count):
            _, _, offset, size, _ = struct.unpack(">IIIII", data[8 + 20 * index: 28 + 20 * index])
            found |= archive_platforms(data[offset: offset + size])
        return found
    found = set()
    position = 8
    while position + 60 <= len(data):
        member = data[position: position + 60]
        name = member[:16].decode().strip()
        size = int(member[48:58].decode().strip())
        content = data[position + 60: position + 60 + size]
        if name.startswith("#1/"):
            content = content[int(name[3:]):]
        if len(content) >= 32 and struct.unpack("<I", content[:4])[0] == MH_MAGIC_64:
            commands = struct.unpack("<I", content[16:20])[0]
            offset = 32
            for _ in range(commands):
                command, command_size = struct.unpack("<II", content[offset: offset + 8])
                if command == LC_BUILD_VERSION:
                    found.add(struct.unpack("<I", content[offset + 8: offset + 12])[0])
                offset += command_size
        position += 60 + size + (size & 1)
    return found


def archive_architectures(data):
    """The architectures of a thin ar archive of Mach-O objects or of a fat file."""
    if struct.unpack(">I", data[:4])[0] == FAT_MAGIC:
        count = struct.unpack(">I", data[4:8])[0]
        found = []
        for index in range(count):
            cputype, _, offset, size, _ = struct.unpack(">IIIII", data[8 + 20 * index: 28 + 20 * index])
            inner = archive_architectures(data[offset: offset + size])
            if inner != [arch_of(cputype)]:
                fail(f"fat slice {index} holds {inner}, header says {arch_of(cputype)}")
            found += inner
        return found
    if not data.startswith(b"!<arch>\n"):
        fail("not an ar archive")
    position = 8
    types = set()
    while position + 60 <= len(data):
        member = data[position: position + 60]
        name = member[:16].decode().strip()
        size = int(member[48:58].decode().strip())
        content = data[position + 60: position + 60 + size]
        if name.startswith("#1/"):
            content = content[int(name[3:]):]
        if len(content) >= 8 and struct.unpack("<I", content[:4])[0] == MH_MAGIC_64:
            types.add(arch_of(struct.unpack("<I", content[4:8])[0]))
        position += 60 + size + (size & 1)
    if len(types) != 1:
        fail(f"archive holds objects of {sorted(types)}, expected one architecture")
    return sorted(types)


def arch_of(cputype):
    for arch, (value, _, _) in CPU.items():
        if value == cputype:
            return arch
    fail(f"unknown Mach-O cpu type {cputype:#x}")


def assemble(dist, out):
    present = {target for _, _, _, parts in SLICES for target, _ in parts
               if os.path.isfile(os.path.join(dist, target, "lib", LIBRARY))}
    missing = REQUIRED - present
    if missing:
        fail(f"missing {sorted(missing)} under {dist}")
    root = os.path.join(out, f"{NAME}.xcframework")
    shutil.rmtree(root, ignore_errors=True)
    libraries = []
    header = None
    for identifier, platform, variant, parts in SLICES:
        have = [(target, arch) for target, arch in parts if target in present]
        if not have:
            print(f"xcframework: note: no {identifier} slice ({[t for t, _ in parts]} not built)")
            continue
        if len(have) != len(parts):
            fail(f"{identifier} needs all of {[t for t, _ in parts]}, found {[t for t, _ in have]}")
        thin = []
        for target, arch in have:
            with open(os.path.join(dist, target, "lib", LIBRARY), "rb") as file:
                data = file.read()
            if archive_architectures(data) != [arch]:
                fail(f"{target}/lib/{LIBRARY} is not an {arch} archive")
            thin.append((arch, data))
            with open(os.path.join(dist, target, "include", HEADER), "rb") as file:
                this_header = file.read()
            if header is not None and this_header != header:
                fail(f"{target}/include/{HEADER} differs from the other targets' header")
            header = this_header
        directory = os.path.join(root, identifier)
        os.makedirs(os.path.join(directory, "Headers"))
        with open(os.path.join(directory, LIBRARY), "wb") as file:
            file.write(thin[0][1] if len(thin) == 1 else fat_archive(thin))
        with open(os.path.join(directory, "Headers", HEADER), "wb") as file:
            file.write(header)
        with open(os.path.join(directory, "Headers", "module.modulemap"), "w") as file:
            file.write(MODULE_MAP)
        entry = {
            "BinaryPath": LIBRARY,
            "HeadersPath": "Headers",
            "LibraryIdentifier": identifier,
            "LibraryPath": LIBRARY,
            "SupportedArchitectures": [arch for _, arch in have],
            "SupportedPlatform": platform,
        }
        if variant:
            entry["SupportedPlatformVariant"] = variant
        libraries.append(entry)
    info = {"AvailableLibraries": libraries, "CFBundlePackageType": "XFWK", "XCFrameworkFormatVersion": "1.0"}
    with open(os.path.join(root, "Info.plist"), "wb") as file:
        plistlib.dump(info, file, sort_keys=True)
    check(root)
    archive = os.path.join(out, f"{NAME}.xcframework.zip")
    write_zip(root, archive)
    with open(archive, "rb") as file:
        digest = hashlib.sha256(file.read()).hexdigest()
    print(f"{archive}")
    print(f"checksum {digest}")


def write_zip(root, archive):
    """A zip whose bytes depend only on the file contents: sorted, fixed times and modes."""
    base = os.path.dirname(root)
    paths = []
    for directory, _, files in os.walk(root):
        paths += [os.path.join(directory, name) for name in files]
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        for path in sorted(paths):
            info = zipfile.ZipInfo(os.path.relpath(path, base).replace(os.sep, "/"), ZIP_TIME)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as file:
                output.writestr(info, file.read(), compresslevel=9)


def check(root):
    """Validates the layout the way xcodebuild and SwiftPM read it."""
    with open(os.path.join(root, "Info.plist"), "rb") as file:
        info = plistlib.load(file)
    if info.get("CFBundlePackageType") != "XFWK" or info.get("XCFrameworkFormatVersion") != "1.0":
        fail("Info.plist is not an XCFramework 1.0 plist")
    seen = set()
    for entry in info["AvailableLibraries"]:
        key = (entry["SupportedPlatform"], entry.get("SupportedPlatformVariant"))
        if key in seen:
            fail(f"two libraries for {key}")
        seen.add(key)
        directory = os.path.join(root, entry["LibraryIdentifier"])
        with open(os.path.join(directory, entry["LibraryPath"]), "rb") as file:
            data = file.read()
        architectures = archive_architectures(data)
        platforms = archive_platforms(data)
        if platforms != {MACHO_PLATFORM[key]}:
            fail(f"{entry['LibraryIdentifier']}: objects built for Mach-O platforms {sorted(platforms)}, expected {MACHO_PLATFORM[key]}")
        if sorted(architectures) != sorted(entry["SupportedArchitectures"]):
            fail(f"{entry['LibraryIdentifier']}: archive holds {architectures}, plist says {entry['SupportedArchitectures']}")
        for name in (HEADER, "module.modulemap"):
            if not os.path.isfile(os.path.join(directory, entry["HeadersPath"], name)):
                fail(f"{entry['LibraryIdentifier']}: {name} missing")
    if ("macos", None) not in seen:
        fail("no macOS library")
    print(f"xcframework: {root}: {len(seen)} libraries, layout valid")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    assemble_parser = commands.add_parser("assemble")
    assemble_parser.add_argument("--dist", required=True)
    assemble_parser.add_argument("--out", required=True)
    check_parser = commands.add_parser("check")
    check_parser.add_argument("path")
    arguments = parser.parse_args()
    if arguments.command == "assemble":
        os.makedirs(arguments.out, exist_ok=True)
        assemble(os.path.abspath(arguments.dist), os.path.abspath(arguments.out))
    else:
        check(arguments.path)


if __name__ == "__main__":
    main()
