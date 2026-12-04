//! Multi-buffer hash kernels for SLH-DSA trees and chains.

const sha256 = @import("../../sha256.zig");
const Params = @import("../params.zig").Params;
pub const backend = @import("backend.zig");
pub const engine = @import("engine.zig");
pub const tweak = @import("tweak.zig");
pub const chain = @import("chain.zig");
pub const tree = @import("tree.zig");
pub const wots = @import("wots.zig");
pub const fors = @import("fors.zig");

/// The engine of a backend; portable has none (the scalar path of hash.zig).
pub fn EngineOf(comptime selected: backend.Backend) type {
    return switch (selected) {
        .portable => @compileError("the portable backend runs the scalar path"),
        .avx512 => engine.Transposed(backend.lanes_avx512),
        .avx2 => engine.Transposed(backend.lanes_avx2),
        .sha_ni => engine.Streams(sha256.x86, backend.streams_sha_x86),
        .aarch64 => engine.Streams(sha256.aarch64, backend.streams_sha_aarch64),
    };
}

/// Whether p's trees run on the kernels of the selected backend: SHA2 sets only, as the
/// SHAKE sets hash with Keccak.
pub fn enabled(comptime p: Params) bool {
    return p.family == .sha2 and backend.selected != .portable;
}

/// The tree kernels of p on the selected backend.
pub fn TreesOf(comptime p: Params) type {
    return tree.Trees(p, EngineOf(backend.selected));
}

/// The WOTS+ kernels of p on the selected backend.
pub fn WotsOf(comptime p: Params) type {
    return wots.Wots(p, EngineOf(backend.selected));
}

/// The FORS root recovery kernel of p (category 1) on the selected backend.
pub fn ForsOf(comptime p: Params) type {
    return fors.Fors(p, EngineOf(backend.selected));
}

test {
    _ = backend;
    _ = engine;
    _ = tweak;
    _ = chain;
    _ = tree;
    _ = wots;
    _ = fors;
    _ = @import("tests.zig");
}
