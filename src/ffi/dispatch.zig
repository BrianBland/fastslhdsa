//! Runtime choice of the core variant: the first variant, in preference
//! order, whose instruction-set features the running CPU has. Decided once
//! per process on the first call; every later call is one atomic load.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const interface = @import("interface.zig");
const variants = @import("variants.zig");
const ffi_options = @import("ffi_options");

const Feature = std.Target.Cpu.Feature;

/// Variants linked into this library, in preference order. With dispatch
/// off the single variant is compiled for the build's CPU and always runs.
pub const names: []const []const u8 = ffi_options.variants;
pub const dispatched = ffi_options.dispatch;
/// A test build of one variant: it still checks the running CPU, and stops
/// the process when the CPU lacks the variant (never runs it anyway).
pub const forced = ffi_options.forced;

comptime {
    assert(names.len >= 1);
    assert(names.len <= variants.variants_max);
}

/// Features each variant needs beyond the CPU this entry layer was built for.
const requirements: [names.len]Feature.Set = blk: {
    @setEvalBranchQuota(10_000_000);
    var sets: [names.len]Feature.Set = undefined;
    for (names, &sets) |variant_name, *set| {
        if (!dispatched) {
            set.* = .empty;
            continue;
        }
        const definition = variants.find(builtin.cpu.arch, variant_name) orelse @compileError("unknown variant " ++ variant_name);
        set.* = variants.required(definition, builtin.cpu);
    }
    if (!forced and !sets[names.len - 1].isEmpty()) @compileError("the last variant must run on the baseline CPU");
    break :blk sets;
};

const tables: [names.len]*const interface.Table = blk: {
    var result: [names.len]*const interface.Table = undefined;
    for (names, &result) |variant_name, *entry| {
        entry.* = @extern(*const interface.Table, .{ .name = interface.tableSymbol(variant_name), .visibility = .hidden });
    }
    break :blk result;
};

const unselected = std.math.maxInt(u8);
var selected: std.atomic.Value(u8) = .init(unselected);

/// The index of the first variant whose requirements the features cover.
pub fn pick(features: Feature.Set) u8 {
    for (requirements, 0..) |requirement, position| {
        if (features.isSuperSetOf(requirement)) return @intCast(position);
    }
    if (forced) @panic("this test build's only core variant needs CPU features this CPU lacks");
    unreachable;
}

pub fn selectedIndex() u8 {
    const current = selected.load(.acquire);
    if (current != unselected) return current;
    const chosen = pick(runningFeatures());
    assert(chosen < names.len);
    selected.store(chosen, .release);
    return chosen;
}

pub fn table() *const interface.Table {
    return tables[selectedIndex()];
}

pub fn selectedName() [:0]const u8 {
    return switch (selectedIndex()) {
        inline 0...names.len - 1 => |chosen| names[chosen] ++ "",
        else => unreachable,
    };
}

/// The running CPU's features: the build's baseline plus what detection adds.
fn runningFeatures() Feature.Set {
    if (!dispatched) return builtin.cpu.features;
    return switch (builtin.cpu.arch) {
        .x86_64 => x86Features(),
        .aarch64 => aarch64Features(),
        else => builtin.cpu.features,
    };
}

const X86 = std.Target.x86.Feature;

/// CPUID bit of one x86 feature: leaf 1 ecx, leaf 7 ebx, or leaf 0x80000001 ecx.
const CpuidBit = struct { feature: X86, register: enum { leaf1_ecx, leaf7_ebx, extended_ecx }, bit: u5 };

const x86_bits = [_]CpuidBit{
    .{ .feature = .sse3, .register = .leaf1_ecx, .bit = 0 },
    .{ .feature = .ssse3, .register = .leaf1_ecx, .bit = 9 },
    .{ .feature = .fma, .register = .leaf1_ecx, .bit = 12 },
    .{ .feature = .cx16, .register = .leaf1_ecx, .bit = 13 },
    .{ .feature = .sse4_1, .register = .leaf1_ecx, .bit = 19 },
    .{ .feature = .sse4_2, .register = .leaf1_ecx, .bit = 20 },
    .{ .feature = .crc32, .register = .leaf1_ecx, .bit = 20 },
    .{ .feature = .movbe, .register = .leaf1_ecx, .bit = 22 },
    .{ .feature = .popcnt, .register = .leaf1_ecx, .bit = 23 },
    .{ .feature = .xsave, .register = .leaf1_ecx, .bit = 26 },
    .{ .feature = .avx, .register = .leaf1_ecx, .bit = 28 },
    .{ .feature = .f16c, .register = .leaf1_ecx, .bit = 29 },
    .{ .feature = .bmi, .register = .leaf7_ebx, .bit = 3 },
    .{ .feature = .avx2, .register = .leaf7_ebx, .bit = 5 },
    .{ .feature = .bmi2, .register = .leaf7_ebx, .bit = 8 },
    .{ .feature = .avx512f, .register = .leaf7_ebx, .bit = 16 },
    .{ .feature = .avx512dq, .register = .leaf7_ebx, .bit = 17 },
    .{ .feature = .avx512cd, .register = .leaf7_ebx, .bit = 28 },
    .{ .feature = .sha, .register = .leaf7_ebx, .bit = 29 },
    .{ .feature = .avx512bw, .register = .leaf7_ebx, .bit = 30 },
    .{ .feature = .avx512vl, .register = .leaf7_ebx, .bit = 31 },
    .{ .feature = .sahf, .register = .extended_ecx, .bit = 0 },
    .{ .feature = .lzcnt, .register = .extended_ecx, .bit = 5 },
};

/// Features whose registers the OS must save (XCR0): AVX needs the SSE and
/// YMM state, AVX-512 also the opmask and both ZMM halves.
const x86_avx_features = [_]X86{ .avx, .avx2, .fma, .f16c, .xsave };
const x86_avx512_features = [_]X86{ .avx512f, .avx512dq, .avx512cd, .avx512bw, .avx512vl };
const xcr0_avx_mask: u64 = 0b110;
const xcr0_avx512_mask: u64 = 0b1110_0110;
const osxsave_bit: u5 = 27;
const leaf_basic = 0;
const leaf_features = 1;
const leaf_extended_features = 7;
const leaf_extended_max = 0x8000_0000;
const leaf_extended_bits = 0x8000_0001;

const Cpuid = struct { eax: u32, ebx: u32, ecx: u32, edx: u32 };

fn cpuid(leaf: u32, subleaf: u32) Cpuid {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [eax] "={eax}" (eax),
          [ebx] "={ebx}" (ebx),
          [ecx] "={ecx}" (ecx),
          [edx] "={edx}" (edx),
        : [leaf] "{eax}" (leaf),
          [subleaf] "{ecx}" (subleaf),
    );
    return .{ .eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx };
}

fn xgetbv() u64 {
    var low: u32 = undefined;
    var high: u32 = undefined;
    asm volatile ("xgetbv"
        : [low] "={eax}" (low),
          [high] "={edx}" (high),
        : [register] "{ecx}" (@as(u32, 0)),
    );
    return (@as(u64, high) << 32) | low;
}

fn x86Index(feature: X86) Feature.Set.Index {
    return @backingInt(feature);
}

/// The running x86_64 CPU's features from CPUID and XCR0, on top of the
/// baseline this entry layer assumes. Every feature a variant requires must
/// be one detected here (checked at compile time).
fn x86Features() Feature.Set {
    comptime {
        var known: Feature.Set = .empty;
        for (x86_bits) |entry| known.addFeature(x86Index(entry.feature));
        for (requirements) |requirement| {
            if (!known.isSuperSetOf(requirement)) @compileError("a variant requires an x86 feature detection does not read");
        }
    }
    const max_leaf = cpuid(leaf_basic, 0).eax;
    const leaf1 = cpuid(leaf_features, 0);
    const leaf7_ebx = if (max_leaf >= leaf_extended_features) cpuid(leaf_extended_features, 0).ebx else 0;
    const extended_ecx = if (cpuid(leaf_extended_max, 0).eax >= leaf_extended_bits) cpuid(leaf_extended_bits, 0).ecx else 0;
    var features = builtin.cpu.features;
    for (x86_bits) |entry| {
        const register = switch (entry.register) {
            .leaf1_ecx => leaf1.ecx,
            .leaf7_ebx => leaf7_ebx,
            .extended_ecx => extended_ecx,
        };
        if (register >> entry.bit & 1 == 1) features.addFeature(x86Index(entry.feature));
    }
    const xcr0: u64 = if (leaf1.ecx >> osxsave_bit & 1 == 1) xgetbv() else 0;
    // Darwin enables the AVX-512 state lazily on first use, so XCR0 omits it
    // until then; the kernel always supports it where the CPU does.
    const avx512_saved = builtin.os.tag.isDarwin() or xcr0 & xcr0_avx512_mask == xcr0_avx512_mask;
    if (xcr0 & xcr0_avx_mask != xcr0_avx_mask) {
        for (x86_avx_features ++ x86_avx512_features) |feature| features.removeFeature(x86Index(feature));
    } else if (!avx512_saved) {
        for (x86_avx512_features) |feature| features.removeFeature(x86Index(feature));
    }
    return features;
}

const aarch64_sha2_index: Feature.Set.Index = @backingInt(std.Target.aarch64.Feature.sha2);
/// LLVM's sha3 feature: the Armv8.2 SHA3 instructions and the SHA-512 ones.
const aarch64_sha3_index: Feature.Set.Index = @backingInt(std.Target.aarch64.Feature.sha3);
/// Linux auxiliary vector key AT_HWCAP, and its bits of the Armv8 SHA-256 instructions, the
/// Armv8.2 SHA3 (eor3, rax1, xar, bcax) and SHA-512 ones.
const linux_at_hwcap: usize = 16;
const linux_hwcap_sha2: usize = 1 << 6;
const linux_hwcap_sha3: usize = 1 << 17;
const linux_hwcap_sha512: usize = 1 << 21;
/// Windows PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE: AES, SHA-1 and SHA-256; PF_ARM_SHA3 and
/// PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE, which Windows releases before them report absent.
const windows_pf_arm_v8_crypto = 30;
const windows_pf_arm_sha3 = 64;
const windows_pf_arm_sha512 = 65;

extern "c" fn getauxval(kind: usize) usize;
extern "kernel32" fn IsProcessorFeaturePresent(feature: u32) callconv(.winapi) i32;

fn aarch64Features() Feature.Set {
    comptime {
        var allowed: Feature.Set = .empty;
        allowed.addFeature(aarch64_sha2_index);
        allowed.addFeature(aarch64_sha3_index);
        for (requirements) |requirement| {
            if (!allowed.isSuperSetOf(requirement)) @compileError("aarch64 detection covers only sha2 and sha3");
        }
    }
    var features = builtin.cpu.features;
    if (aarch64HasSha2()) {
        features.addFeature(aarch64_sha2_index);
        if (aarch64HasSha3()) features.addFeature(aarch64_sha3_index);
    }
    return features;
}

fn aarch64HasSha2() bool {
    return switch (builtin.os.tag) {
        .linux => getauxval(linux_at_hwcap) & linux_hwcap_sha2 != 0,
        .macos, .ios, .tvos, .watchos, .visionos => true,
        .windows => IsProcessorFeaturePresent(windows_pf_arm_v8_crypto) != 0,
        else => false,
    };
}

/// Both halves of LLVM's sha3: the SHA3 and the SHA-512 instructions.
fn aarch64HasSha3() bool {
    return switch (builtin.os.tag) {
        .linux => {
            const hwcap = getauxval(linux_at_hwcap);
            const needed = linux_hwcap_sha3 | linux_hwcap_sha512;
            return hwcap & needed == needed;
        },
        .macos, .ios, .tvos, .watchos, .visionos => darwinHas("hw.optional.armv8_2_sha3") and
            darwinHas("hw.optional.armv8_2_sha512"),
        .windows => IsProcessorFeaturePresent(windows_pf_arm_sha3) != 0 and
            IsProcessorFeaturePresent(windows_pf_arm_sha512) != 0,
        else => false,
    };
}

/// A Darwin hw.optional flag; a name the kernel lacks reads as absent.
fn darwinHas(comptime name: [:0]const u8) bool {
    var value: u32 = 0;
    var size: usize = @sizeOf(u32);
    if (std.c.sysctlbyname(name, &value, &size, null, 0) != 0) return false;
    std.debug.assert(size <= @sizeOf(u32));
    return value != 0;
}

test "aarch64 detection reports sha3 only with sha2" {
    if (builtin.cpu.arch != .aarch64) return error.SkipZigTest;
    const features = aarch64Features();
    if (features.isEnabled(aarch64_sha3_index)) {
        try std.testing.expect(features.isEnabled(aarch64_sha2_index));
    }
    // Every Darwin arm64 CPU has both, and the baseline (apple_m1) declares them.
    if (builtin.os.tag.isDarwin()) try std.testing.expect(features.isEnabled(aarch64_sha3_index));
}

test "pick takes the first variant the features cover" {
    if (!forced) try std.testing.expectEqual(names.len - 1, pick(.empty));
    var all: Feature.Set = .empty;
    for (requirements) |requirement| all.addFeatureSet(requirement);
    try std.testing.expectEqual(0, pick(all));
    for (requirements, 0..) |requirement, chosen| {
        const picked = pick(requirement);
        try std.testing.expect(picked <= chosen);
        try std.testing.expect(requirement.isSuperSetOf(requirements[picked]));
    }
}
