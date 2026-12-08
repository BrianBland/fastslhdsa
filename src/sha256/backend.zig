//! Single-stream backend selection: `native` is fixed at comptime from the target CPU features;
//! `detect` reads the running CPU so a generic build can select hardware paths explicitly.
const std = @import("std");
const sha256 = @import("../sha256.zig");
const x86 = @import("x86.zig");
const aarch64 = @import("aarch64.zig");
const scheduled = @import("scheduled.zig");
const options = @import("sha256_options");

/// -Dsha256_backend as given: auto, or the backend tests and benchmarks force.
pub const requested_name: []const u8 = @tagName(options.backend);
/// A forced portable or AVX2 build models a host without SHA instructions, so its
/// single-stream compression is portable too.
pub const hardware_allowed = !std.mem.eql(u8, requested_name, "portable") and
    !std.mem.eql(u8, requested_name, "avx2");
/// SIMD multi-block message scheduling runs on x86_64 AVX-512/AVX2 builds lacking SHA-NI
/// unless the portable backend was explicitly requested.
pub const scheduled_allowed = !std.mem.eql(u8, requested_name, "portable");

pub const Backend = enum {
    portable,
    x86_sha_ni,
    aarch64_sha2,
};

pub const native: Backend = if (hardware_allowed and x86.enabled_comptime)
    .x86_sha_ni
else if (hardware_allowed and aarch64.enabled_comptime)
    .aarch64_sha2
else
    .portable;

/// Whether the backend's code can be compiled for this target; runtime support is detect's job.
pub fn compiles(backend: Backend) bool {
    return switch (backend) {
        .portable => true,
        .x86_sha_ni => x86.compiles,
        .aarch64_sha2 => aarch64.compiles,
    };
}

/// The fastest single-stream backend the running CPU supports.
pub fn detect() Backend {
    if (x86.compiles and x86.detect()) return .x86_sha_ni;
    if (aarch64.compiles and aarch64.detect()) return .aarch64_sha2;
    return .portable;
}

pub fn compressWith(
    comptime backend: Backend,
    state: *sha256.State,
    block: *const [sha256.block_bytes]u8,
) void {
    comptime std.debug.assert(compiles(backend));
    switch (backend) {
        .portable => sha256.compressPortable(state, block),
        .x86_sha_ni => if (x86.compiles) x86.compress(state, block) else unreachable,
        .aarch64_sha2 => if (aarch64.compiles) aarch64.compress(state, block) else unreachable,
    }
}

pub fn compressBlocksWith(
    comptime backend: Backend,
    state: *sha256.State,
    blocks: []const [sha256.block_bytes]u8,
) void {
    comptime std.debug.assert(compiles(backend));
    switch (backend) {
        .portable => {
            if (comptime scheduled_allowed and scheduled.enabled_comptime) {
                if (blocks.len >= scheduled.blocks_min) {
                    scheduled.compressBlocks(state, blocks);
                    return;
                }
            }
            for (blocks) |*block| sha256.compressPortable(state, block);
        },
        .x86_sha_ni => if (x86.compiles) x86.compressMany(state, blocks) else unreachable,
        .aarch64_sha2 => if (aarch64.compiles) aarch64.compressMany(state, blocks) else unreachable,
    }
}

/// Runtime-selected compression. The backend must come from detect (or be portable):
/// selecting a backend the CPU lacks is a caller bug, not a recoverable condition.
pub fn compressRuntime(backend: Backend, state: *sha256.State, block: *const [sha256.block_bytes]u8) void {
    switch (backend) {
        inline else => |selected| {
            if (comptime !compiles(selected)) @panic("sha256 backend not compiled for this target");
            compressWith(selected, state, block);
        },
    }
}

const test_seed: u64 = 0x5a256_0001;
const test_blocks_count = 512;

test "detect agrees with the comptime native backend" {
    const detected = detect();
    try std.testing.expect(compiles(detected));
    if (native != .portable) try std.testing.expectEqual(native, detected);
    if (!hardware_allowed) try std.testing.expectEqual(Backend.portable, native);
}

test "runtime-selected backends match portable on random blocks" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    const random = prng.random();
    const backends = [_]Backend{ .portable, detect() };
    for (0..test_blocks_count) |_| {
        var block: [sha256.block_bytes]u8 = undefined;
        random.bytes(&block);
        var start: sha256.State = undefined;
        for (&start) |*word| word.* = random.int(u32);
        var expected = start;
        sha256.compressPortable(&expected, &block);
        for (backends) |selected| {
            var actual = start;
            compressRuntime(selected, &actual, &block);
            try std.testing.expectEqualSlices(u32, &expected, &actual);
        }
        var native_state = start;
        sha256.compress(&native_state, &block);
        try std.testing.expectEqualSlices(u32, &expected, &native_state);
    }
}

test "hash with the native backend matches std across lengths" {
    var data: [200]u8 = undefined;
    for (&data, 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 3);
    for (0..data.len + 1) |length| {
        var expected: [sha256.digest_bytes]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data[0..length], &expected, .{});
        var actual: [sha256.digest_bytes]u8 = undefined;
        sha256.hash(data[0..length], &actual);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
    }
}
