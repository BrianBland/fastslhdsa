//! Operating system randomness for key generation and hedged signing. Fails
//! closed: no fallback source, no partial fill reported as success.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const Error = error{RandomUnavailable};

/// Interrupted or short getrandom calls retried before giving up; requests
/// are at most a few hundred bytes, which getrandom returns whole once the
/// pool is initialised.
const attempts_max = 64;
/// getentropy returns at most this many bytes per call.
const getentropy_bytes_max = 256;
/// BCryptGenRandom flag: the system-preferred generator, no algorithm handle.
const bcrypt_use_system_preferred_rng = 0x00000002;

/// libSystem (macOS 10.12+): at most getentropy_bytes_max bytes per call, 0 on success.
extern "c" fn getentropy(buffer: [*]u8, buffer_len: usize) c_int;

extern "bcrypt" fn BCryptGenRandom(algorithm: ?*anyopaque, buffer: [*]u8, buffer_len: u32, flags: u32) callconv(.winapi) i32;

/// The JavaScript host fills len bytes at ptr from crypto.getRandomValues
/// and returns 0, or returns nonzero when it cannot.
extern "fastslhdsa" fn random_fill(ptr: [*]u8, len: usize) i32;

/// Fills buffer with fresh OS randomness; on failure the buffer is zeroed.
pub fn fill(buffer: []u8) Error!void {
    assert(buffer.len > 0);
    errdefer std.crypto.secureZero(u8, buffer);
    switch (builtin.os.tag) {
        .linux => try fillLinux(buffer),
        .macos, .ios, .tvos, .watchos, .visionos => try fillDarwin(buffer),
        .windows => try fillWindows(buffer),
        .freestanding => if (builtin.cpu.arch.isWasm()) {
            if (random_fill(buffer.ptr, buffer.len) != 0) return error.RandomUnavailable;
        } else @compileError("no randomness source for this target"),
        else => @compileError("no randomness source for this target"),
    }
}

fn fillLinux(buffer: []u8) Error!void {
    const linux = std.os.linux;
    var filled: usize = 0;
    for (0..attempts_max) |_| {
        if (filled == buffer.len) return;
        const rest = buffer[filled..];
        const result = linux.getrandom(rest.ptr, rest.len, 0);
        switch (linux.errno(result)) {
            .SUCCESS => {
                assert(result <= rest.len);
                filled += result;
            },
            .INTR => {},
            else => return error.RandomUnavailable,
        }
    }
    if (filled != buffer.len) return error.RandomUnavailable;
}

fn fillDarwin(buffer: []u8) Error!void {
    var filled: usize = 0;
    while (filled < buffer.len) {
        const chunk = @min(buffer.len - filled, getentropy_bytes_max);
        if (getentropy(buffer[filled..].ptr, chunk) != 0) return error.RandomUnavailable;
        filled += chunk;
    }
    assert(filled == buffer.len);
}

fn fillWindows(buffer: []u8) Error!void {
    const length = std.math.cast(u32, buffer.len) orelse return error.RandomUnavailable;
    if (BCryptGenRandom(null, buffer.ptr, length, bcrypt_use_system_preferred_rng) != 0) return error.RandomUnavailable;
}

test "fills every byte and differs between calls" {
    var first: [96]u8 = @splat(0);
    var second: [96]u8 = @splat(0);
    try fill(&first);
    try fill(&second);
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
}
