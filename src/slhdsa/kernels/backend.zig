//! Comptime choice of the SHA-256 backend behind the SLH-DSA hash kernels.
//!
//! auto (the default of -Dsha256_backend) reads the target CPU features: AVX-512 runs 32
//! transposed lanes, SHA-NI runs interleaved streams, AVX2 runs 8 transposed lanes, aarch64
//! SHA2 runs interleaved streams, anything else the portable scalar path. A forced backend the
//! target cannot run is a compile error, never a silent substitute.

const std = @import("std");
const builtin = @import("builtin");
const sha256_backend = @import("../../sha256/backend.zig");
const x86 = @import("../../sha256/x86.zig");
const aarch64 = @import("../../sha256/aarch64.zig");

pub const Backend = enum {
    /// The scalar reference path of hash.zig, one compression at a time.
    portable,
    /// x86 SHA extensions, streams_sha_x86 interleaved independent streams.
    sha_ni,
    /// Transposed multi-buffer over lanes_avx2 lanes of 256-bit vectors.
    avx2,
    /// Transposed multi-buffer over lanes_avx512 lanes of 512-bit vectors.
    avx512,
    /// Armv8 SHA2 instructions, streams_sha_aarch64 interleaved independent streams.
    aarch64,
};

pub const lanes_avx2 = 8;
pub const lanes_avx512 = 32;
/// One 512-bit vector per word: WOTS+ chains of one key pair and FORS root recovery.
pub const lanes_avx512_chains = 16;
/// Interleaved SHA streams: each holds two state and four schedule vectors (6 registers per stream),
/// so 4 streams fit the 32 vector registers of Armv8 without spilling.
pub const streams_sha_wide = 8;
pub const streams_sha_narrow = 4;

const has_avx512 = builtin.cpu.arch == .x86_64 and
    builtin.cpu.has(.x86, .avx512f) and
    builtin.cpu.has(.x86, .avx512vl);
const has_avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);

/// Streams of the x86 SHA-NI engine: wide when AVX-512 gives 32 vector registers.
pub const streams_sha_x86 = if (has_avx512) streams_sha_wide else streams_sha_narrow;
pub const streams_sha_aarch64 = streams_sha_narrow;

/// Whether the target's comptime CPU features run backend.
pub fn supported(backend: Backend) bool {
    return switch (backend) {
        .portable => true,
        .sha_ni => x86.enabled_comptime,
        .avx2 => has_avx2,
        .avx512 => has_avx512,
        .aarch64 => aarch64.enabled_comptime,
    };
}

fn automatic() Backend {
    if (supported(.avx512)) return .avx512;
    if (supported(.sha_ni)) return .sha_ni;
    if (supported(.avx2)) return .avx2;
    if (supported(.aarch64)) return .aarch64;
    return .portable;
}

fn requested() Backend {
    const name = sha256_backend.requested_name;
    if (std.mem.eql(u8, name, "auto")) return automatic();
    const backend = std.meta.stringToEnum(Backend, name) orelse
        @compileError("unknown sha256_backend " ++ name);
    if (!supported(backend)) @compileError("sha256_backend " ++ name ++ " needs CPU features the target lacks");
    return backend;
}

pub const selected: Backend = requested();

test "the selected backend runs on the target and auto prefers the widest" {
    try std.testing.expect(supported(selected));
    try std.testing.expect(supported(.portable));
    if (std.mem.eql(u8, sha256_backend.requested_name, "auto")) {
        try std.testing.expectEqual(automatic(), selected);
        if (has_avx512) try std.testing.expectEqual(Backend.avx512, selected);
    }
}
