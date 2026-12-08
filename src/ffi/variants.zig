//! CPU variants of the core: the library compiles src/ffi/core.zig once per
//! variant of the target architecture and the entry layer picks one at run
//! time from the running CPU's features. Shared by build.zig (which compiles
//! each variant) and src/ffi/dispatch.zig (which checks the running CPU), so
//! both derive the same feature sets from one definition.

const std = @import("std");
const Target = std.Target;
const Feature = Target.Cpu.Feature;

pub const Definition = struct {
    name: []const u8,
    arch: Target.Cpu.Arch,
    /// CPU model the variant compiles for.
    model: []const u8,
    /// Features added to and removed from the model.
    add: []const []const u8 = &.{},
    sub: []const []const u8 = &.{},
};

/// x86_64 in preference order. The SLH-DSA kernels pick their SHA-256
/// backend from the compiled features: AVX-512 32 lanes, SHA-NI streams,
/// AVX2 8 lanes, portable. prefer_256_bit is a tuning flag of the v4 model
/// that splits 512-bit vectors; the 32-lane kernels want them whole.
pub const x86_64 = [_]Definition{
    .{ .name = "avx512_sha", .arch = .x86_64, .model = "x86_64_v4", .add = &.{"sha"}, .sub = &.{"prefer_256_bit"} },
    .{ .name = "avx512", .arch = .x86_64, .model = "x86_64_v4", .sub = &.{"prefer_256_bit"} },
    .{ .name = "avx2_sha", .arch = .x86_64, .model = "x86_64_v3", .add = &.{"sha"} },
    .{ .name = "sha_ni", .arch = .x86_64, .model = "x86_64_v2", .add = &.{"sha"} },
    .{ .name = "avx2", .arch = .x86_64, .model = "x86_64_v3" },
    .{ .name = "portable", .arch = .x86_64, .model = "x86_64" },
};

/// aarch64 in preference order: Armv8.2 SHA3 (LLVM's sha3 also carries SHA-512) with the
/// Armv8 SHA2 instructions, Armv8 SHA2 alone, then portable.
pub const aarch64 = [_]Definition{
    .{ .name = "sha3", .arch = .aarch64, .model = "generic", .add = &.{ "sha2", "sha3" } },
    .{ .name = "sha2", .arch = .aarch64, .model = "generic", .add = &.{"sha2"} },
    .{ .name = "portable", .arch = .aarch64, .model = "generic" },
};

pub const wasm32 = [_]Definition{
    .{ .name = "portable", .arch = .wasm32, .model = "lime1" },
};

pub const variants_max = x86_64.len;

pub fn definitions(arch: Target.Cpu.Arch) []const Definition {
    return switch (arch) {
        .x86_64 => &x86_64,
        .aarch64 => &aarch64,
        .wasm32 => &wasm32,
        else => &.{},
    };
}

pub fn find(arch: Target.Cpu.Arch, name: []const u8) ?Definition {
    for (definitions(arch)) |definition| {
        if (std.mem.eql(u8, definition.name, name)) return definition;
    }
    return null;
}

fn featureIndex(arch: Target.Cpu.Arch, name: []const u8) Feature.Set.Index {
    for (arch.allFeaturesList(), 0..) |feature, index| {
        if (std.mem.eql(u8, feature.name, name)) return @intCast(index);
    }
    @panic("unknown CPU feature in a variant definition");
}

fn modelNamed(arch: Target.Cpu.Arch, name: []const u8) *const Target.Cpu.Model {
    for (arch.allCpuModels()) |model| {
        if (std.mem.eql(u8, model.name, name)) return model;
    }
    @panic("unknown CPU model in a variant definition");
}

pub fn featureSet(arch: Target.Cpu.Arch, names: []const []const u8) Feature.Set {
    var set: Feature.Set = .empty;
    for (names) |name| set.addFeature(featureIndex(arch, name));
    return set;
}

/// The CPU the definition compiles for, before the baseline rule of cpuFor.
pub fn definedCpu(definition: Definition) Target.Cpu {
    var cpu = modelNamed(definition.arch, definition.model).toCpu(definition.arch);
    cpu.features.addFeatureSet(featureSet(definition.arch, definition.add));
    cpu.features.populateDependencies(definition.arch.allFeaturesList());
    cpu.features.removeFeatureSet(featureSet(definition.arch, definition.sub));
    return cpu;
}

/// Tuning flags change code generation, not the instructions a CPU must have.
pub fn isTuning(name: []const u8) bool {
    const prefixes = [_][]const u8{ "fast_", "slow_", "false_deps_", "prefer_", "tuning_", "allow_light_", "fuse_", "use_postra_", "enable_select_" };
    for (prefixes) |prefix| {
        if (std.mem.startsWith(u8, name, prefix)) return true;
    }
    // ete and trbe are aarch64 trace units: system registers, never emitted by the compiler.
    const names = [_][]const u8{ "idivq_to_divl", "macrofusion", "vzeroupper", "branch_hint", "ete", "trbe" };
    for (names) |tuning| {
        if (std.mem.eql(u8, name, tuning)) return true;
    }
    return false;
}

/// Instruction-set features the variant needs beyond the baseline CPU.
pub fn required(definition: Definition, baseline: Target.Cpu) Feature.Set {
    var set = definedCpu(definition).features;
    set.removeFeatureSet(baseline.features);
    for (definition.arch.allFeaturesList(), 0..) |feature, index| {
        if (isTuning(feature.name)) set.removeFeature(@intCast(index));
    }
    return set;
}

/// A variant needing nothing beyond the baseline compiles for the baseline
/// CPU itself (a superset of what it defines, and tuned for the target OS).
pub fn cpuFor(definition: Definition, baseline: Target.Cpu) Target.Cpu {
    if (required(definition, baseline).isEmpty()) return baseline;
    return definedCpu(definition);
}

pub const List = struct {
    items: [variants_max]Definition = undefined,
    len: usize = 0,

    pub fn slice(list: *const List) []const Definition {
        return list.items[0..list.len];
    }
};

/// Variants a library for this baseline CPU contains, in preference order:
/// every definition up to the first that needs nothing beyond the baseline,
/// which therefore always runs; later ones could never be picked.
pub fn forBaseline(baseline: Target.Cpu) List {
    var list: List = .{};
    for (definitions(baseline.arch)) |definition| {
        list.items[list.len] = definition;
        list.len += 1;
        if (required(definition, baseline).isEmpty()) return list;
    }
    @panic("no variant runs on the baseline CPU");
}

test "every architecture ends in a variant the baseline runs" {
    const cases = [_]struct { Target.Cpu.Arch, Target.Os.Tag, usize }{
        .{ .x86_64, .linux, 6 },
        .{ .x86_64, .windows, 6 },
        .{ .x86_64, .macos, 6 },
        .{ .aarch64, .linux, 3 },
        .{ .aarch64, .windows, 3 },
        .{ .aarch64, .macos, 1 },
        .{ .wasm32, .freestanding, 1 },
    };
    for (cases) |case| {
        const baseline = Target.Cpu.baseline(case[0], Target.Os.Tag.defaultVersionRange(case[1], case[0], .none));
        const list = forBaseline(baseline);
        try std.testing.expectEqual(case[2], list.len);
        const last = list.slice()[list.len - 1];
        try std.testing.expect(required(last, baseline).isEmpty());
        for (list.slice()[0 .. list.len - 1]) |definition| {
            try std.testing.expect(!required(definition, baseline).isEmpty());
        }
    }
}

test "x86_64 variants require exactly their instruction sets" {
    const baseline = Target.Cpu.baseline(.x86_64, Target.Os.Tag.defaultVersionRange(.linux, .x86_64, .none));
    const avx512_sha = required(x86_64[0], baseline);
    const x86 = Target.x86.Feature;
    for ([_]x86{ .avx512f, .avx512bw, .avx512cd, .avx512dq, .avx512vl, .avx2, .bmi2, .fma, .sha, .ssse3, .popcnt }) |feature| {
        try std.testing.expect(avx512_sha.isEnabled(@backingInt(feature)));
    }
    try std.testing.expect(!definedCpu(x86_64[0]).has(.x86, .prefer_256_bit));
    try std.testing.expect(!required(x86_64[1], baseline).isEnabled(@backingInt(x86.sha)));
    try std.testing.expect(required(x86_64[2], baseline).isEnabled(@backingInt(x86.avx2)));
    try std.testing.expect(required(x86_64[2], baseline).isEnabled(@backingInt(x86.sha)));
    try std.testing.expect(!required(x86_64[3], baseline).isEnabled(@backingInt(x86.avx2)));
    try std.testing.expect(required(x86_64[3], baseline).isEnabled(@backingInt(x86.sha)));
    try std.testing.expect(!required(x86_64[4], baseline).isEnabled(@backingInt(x86.sha)));
    for (featureNames(.x86_64, required(x86_64[0], baseline))) |name| {
        try std.testing.expect(!isTuning(name));
    }
}

test "the aarch64 sha3 variant requires exactly sha2 and sha3" {
    const baseline = Target.Cpu.baseline(.aarch64, Target.Os.Tag.defaultVersionRange(.linux, .aarch64, .none));
    const aarch64_feature = Target.aarch64.Feature;
    const sha3 = required(aarch64[0], baseline);
    var expected: Feature.Set = .empty;
    expected.addFeature(@backingInt(aarch64_feature.sha2));
    expected.addFeature(@backingInt(aarch64_feature.sha3));
    try std.testing.expect(sha3.eql(expected));
    try std.testing.expect(!required(aarch64[1], baseline).isEnabled(@backingInt(aarch64_feature.sha3)));
}

fn featureNames(comptime arch: Target.Cpu.Arch, set: Feature.Set) []const []const u8 {
    const State = struct {
        var names: [256][]const u8 = undefined;
    };
    var count: usize = 0;
    for (arch.allFeaturesList(), 0..) |feature, index| {
        if (set.isEnabled(@intCast(index)) and count < State.names.len) {
            State.names[count] = feature.name;
            count += 1;
        }
    }
    return State.names[0..count];
}
