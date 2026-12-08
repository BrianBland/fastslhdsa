//! Comptime choice of the Keccak multi-state width behind the SHAKE kernels.
//!
//! The target CPU features fix it: AVX-512 runs 8 states in 512-bit vectors, AVX2 4 in
//! 256-bit vectors, any other x86_64 2 in SSE2 vectors (measured 20% under the scalar
//! permutation per state on Zen 5 built for the x86_64 baseline), AArch64 NEON 4 (two in
//! 128-bit vectors and two in general registers, keccak.NeonScalar; the SHA3 instructions
//! when the target has them), anything else the scalar permutation one state at a time. Tests and benchmarks instantiate every width explicitly; a build for a narrower
//! CPU (-Dcpu=x86_64_v3, baseline) selects the narrower backend.

const std = @import("std");
const builtin = @import("builtin");

pub const Backend = enum {
    /// The scalar permutation of keccak.zig, one state at a time (the hash.zig path).
    portable,
    /// lanes_avx2 states in 256-bit vectors.
    avx2,
    /// lanes_avx512 states in 512-bit vectors.
    avx512,
    /// lanes_sse2 states in 128-bit vectors (x86_64 without AVX2).
    sse2,
    /// lanes_neon_sha3 states on Apple Silicon FEAT_SHA3: 3x2 NEON SHA3 + 2x1 scalar (3:2 cadence).
    neon_sha3,
    /// lanes_neon states: two in 128-bit vectors, two in general registers.
    neon,
};

pub const lanes_avx2 = 4;
pub const lanes_avx512 = 8;
pub const lanes_sse2 = 2;
pub const lanes_neon_sha3 = 8;
pub const lanes_neon = 4;

const has_avx512 = builtin.cpu.arch == .x86_64 and
    builtin.cpu.has(.x86, .avx512f) and
    builtin.cpu.has(.x86, .avx512vl);
const has_avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);
const has_sse2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .sse2);
const has_neon = builtin.cpu.arch == .aarch64 and builtin.cpu.has(.aarch64, .neon);
/// FEAT_SHA3 lets the NEON path fuse theta's parities (eor3), rotate-xor (rax1, xar) and chi (bcax).
pub const has_sha3 = has_neon and builtin.cpu.has(.aarch64, .sha3);
/// Apple cores run FEAT_SHA3 across every vector pipeline; Linux Neoverse V2 runs them on one of four.
pub const apple_sha3 = has_sha3 and (builtin.os.tag == .macos or std.mem.startsWith(u8, builtin.cpu.model.name, "apple_"));

pub fn supported(backend: Backend) bool {
    return switch (backend) {
        .portable => true,
        .avx2 => has_avx2,
        .avx512 => has_avx512,
        .sse2 => has_sse2,
        .neon_sha3 => apple_sha3,
        .neon => has_neon,
    };
}

fn widest() Backend {
    if (supported(.avx512)) return .avx512;
    if (supported(.avx2)) return .avx2;
    if (supported(.sse2)) return .sse2;
    if (supported(.neon_sha3)) return .neon_sha3;
    if (supported(.neon)) return .neon;
    return .portable;
}

pub const selected: Backend = widest();

/// States per multi-state permutation of backend.
pub fn lanesOf(backend: Backend) usize {
    return switch (backend) {
        .portable => 1,
        .avx2 => lanes_avx2,
        .avx512 => lanes_avx512,
        .sse2 => lanes_sse2,
        .neon_sha3 => lanes_neon_sha3,
        .neon => lanes_neon,
    };
}

test "the selected Keccak backend runs on the target and is the widest" {
    try std.testing.expect(supported(selected));
    try std.testing.expect(supported(.portable));
    if (has_avx512) try std.testing.expectEqual(Backend.avx512, selected);
    if (!has_avx512 and has_avx2) try std.testing.expectEqual(Backend.avx2, selected);
    try std.testing.expect(lanesOf(selected) >= 1);
}
