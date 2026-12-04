//! The fault hook through the hash kernels: a planned flip at a hit of a
//! multi-buffer kernel must reach the result. Every hit of these points in a
//! small XMSS or FORS subtree feeds its root or authentication path, so a
//! flip that leaves both unchanged means the kernel dropped it (for example
//! a lane's bytes flipped in a copy that is never written back), and every
//! fault landing in that kernel would be counted as masked.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const fault = fastslhdsa.fault;
const slhdsa = fastslhdsa.slhdsa;
const simulation = @import("simulation.zig");

const p = slhdsa.params.sha2_128s;
const n = p.n;
const Xmss = slhdsa.xmss.Xmss(p);
const Fors = slhdsa.fors.Fors(p);
const Hash = slhdsa.hash.Hash(p);
const Address = slhdsa.address.Address;
/// Four leaves: narrower than every engine's lanes, so the narrow-batch path runs too.
const height = 2;
const flip_bit = 37;

const Tree = enum { xmss, fors };

pub fn check(sim: *simulation.Simulation, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed ^ 0x6b_e7_00_00);
    var sk_seed: [n]u8 = undefined;
    var pk_seed: [n]u8 = undefined;
    prng.random().bytes(&sk_seed);
    prng.random().bytes(&pk_seed);
    const context = Hash.init(&pk_seed);
    inline for (.{ fault.Point.xmss_node, fault.Point.wots_chain, fault.Point.wots_public_key }) |point| {
        try checkPoint(sim, .xmss, point, &context, &sk_seed);
    }
    try checkPoint(sim, .fors, .fors_node, &context, &sk_seed);
}

const Result = struct { auth: [height][n]u8, root: [n]u8 };

fn compute(tree: Tree, context: *const Hash, sk_seed: *const [n]u8) Result {
    var result: Result = undefined;
    switch (tree) {
        .xmss => {
            var address: Address = .{};
            address.setLayerAddress(1);
            address.setTreeAddress(3);
            Xmss.subtreeRootAndAuth(height, context, sk_seed, &address, 1, 5, &result.auth, &result.root);
        },
        .fors => {
            var address: Address = .{};
            address.setTreeAddress(3);
            address.setTypeAndClear(.fors_tree);
            address.setKeyPairAddress(5);
            Fors.subtreeRootAndAuth(height, context, sk_seed, &address, 2, 1, 5, &result.auth, &result.root);
        },
    }
    return result;
}

fn checkPoint(sim: *simulation.Simulation, tree: Tree, comptime point: fault.Point, context: *const Hash, sk_seed: *const [n]u8) !void {
    fault.begin(null);
    const clean = compute(tree, context, sk_seed);
    const census = fault.end();
    const hits = census.hits[@backingInt(point)];
    try sim.expect(hits > 0, "fault_kernel_hook", "a {s} subtree reached no {s} hit", .{ @tagName(tree), @tagName(point) });
    if (hits == 0) return;
    for ([_]u64{ 0, hits / 2, hits - 1 }) |occurrence| {
        fault.begin(.{ .point = point, .occurrence = occurrence, .bit = flip_bit });
        const faulted = compute(tree, context, sk_seed);
        const report = fault.end();
        try sim.expect(report.fired, "fault_kernel_hook", "{s} hit {d} of {d} in a {s} subtree not reached", .{ @tagName(point), occurrence, hits, @tagName(tree) });
        const changed = !std.mem.eql(u8, std.mem.asBytes(&clean), std.mem.asBytes(&faulted));
        try sim.expect(changed, "fault_kernel_hook", "a flip at {s} hit {d} of {d} left the {s} subtree unchanged (kernels {})", .{ @tagName(point), occurrence, hits, @tagName(tree), Xmss.uses_kernels });
    }
}
