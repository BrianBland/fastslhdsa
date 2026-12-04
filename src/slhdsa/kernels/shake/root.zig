//! Multi-state Keccak kernels for the trees and chains of the SHAKE parameter sets.

const Params = @import("../../params.zig").Params;
const keccak_backend = @import("../../../keccak/backend.zig");
pub const tweak = @import("tweak.zig");
pub const chain = @import("chain.zig");
pub const tree = @import("tree.zig");
pub const wots = @import("wots.zig");
pub const fors = @import("fors.zig");

/// Keccak states per kernel call on the selected backend.
pub const lanes = keccak_backend.lanesOf(keccak_backend.selected);

/// Whether the SHAKE kernels run on this target: a multi-state Keccak backend is selected.
pub const enabled = keccak_backend.selected != .portable;

pub fn TreesOf(comptime p: Params) type {
    return tree.Trees(p, lanes);
}

pub fn WotsOf(comptime p: Params) type {
    return wots.Wots(p, lanes);
}

pub fn ForsOf(comptime p: Params) type {
    return fors.Fors(p, lanes);
}

test {
    _ = tweak;
    _ = chain;
    _ = tree;
    _ = wots;
    _ = fors;
    _ = @import("tests.zig");
}
