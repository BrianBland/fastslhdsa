//! Multi-buffer hash kernels for SLH-DSA trees and chains.

const sha256 = @import("../../sha256.zig");
const Params = @import("../params.zig").Params;
pub const backend = @import("backend.zig");
pub const engine = @import("engine.zig");
pub const engine512 = @import("engine512.zig");
pub const tweak = @import("tweak.zig");
pub const tweak512 = @import("tweak512.zig");
pub const chain = @import("chain.zig");
pub const tree = @import("tree.zig");
pub const wots = @import("wots.zig");
pub const fors = @import("fors.zig");
/// The SHAKE sets' kernels, on multi-state Keccak.
pub const shake = @import("shake/root.zig");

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

/// The engine of the WOTS+ chains of one key pair and of FORS root recovery: len chains
/// or k trees of a few dozen dependent steps, where the critical path is the longest chain
/// and the work is short. AVX-512 runs them on one vector of lanes per word, which halves the
/// time of each step against the paired vectors of the tree engine.
pub fn ChainEngineOf(comptime selected: backend.Backend) type {
    return switch (selected) {
        .avx512 => engine.Transposed(backend.lanes_avx512_chains),
        else => EngineOf(selected),
    };
}

/// Whether p's trees run on the kernels of the selected backend: SHA2 sets on the SHA-256
/// backend, SHAKE sets on the multi-state Keccak backend.
pub fn enabled(comptime p: Params) bool {
    return switch (p.family) {
        .sha2 => backend.selected != .portable,
        .shake => shake.enabled,
    };
}

/// The tree kernels of p on the selected backend.
pub fn TreesOf(comptime p: Params) type {
    if (p.family == .shake) return shake.TreesOf(p);
    return tree.Trees(p, EngineOf(backend.selected));
}

/// The WOTS+ kernels of p on the selected backend.
pub fn WotsOf(comptime p: Params) type {
    if (p.family == .shake) return shake.WotsOf(p);
    return wots.Wots(p, ChainEngineOf(backend.selected));
}

/// The FORS root recovery kernel of p on the selected backend.
pub fn ForsOf(comptime p: Params) type {
    if (p.family == .shake) return shake.ForsOf(p);
    return fors.Fors(p, ChainEngineOf(backend.selected));
}

test {
    _ = backend;
    _ = engine;
    _ = engine512;
    _ = tweak512;
    _ = tweak;
    _ = chain;
    _ = tree;
    _ = wots;
    _ = fors;
    _ = shake;
    _ = @import("tests.zig");
}
