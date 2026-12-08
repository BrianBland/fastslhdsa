//! The SHAKE kernels on 2, 4 and 8 Keccak states equal the scalar treehash, WOTS+ signing and
//! FORS for every SHAKE parameter set: roots, authentication paths, WOTS+ signatures and
//! FORS trees, full and as subtrees, including subtrees narrower than the lane count.

const std = @import("std");
const params = @import("../../params.zig");
const Address = @import("../../address.zig").Address;
const hash = @import("../../hash.zig");
const xmss = @import("../../xmss.zig");
const fors = @import("../../fors.zig");
const wots = @import("../../wots.zig");
const tree = @import("tree.zig");
const wots_kernel = @import("wots.zig");
const fors_kernel = @import("fors.zig");

const testing = std.testing;
const test_seed: u64 = 0x5a4b_e010;

const shake_sets = [_]params.Params{
    params.shake_128s, params.shake_128f, params.shake_192s,
    params.shake_192f, params.shake_256s, params.shake_256f,
};

fn Setup(comptime p: params.Params) type {
    return struct {
        pk_seed: [p.n]u8,
        sk_seed: [p.n]u8,
        context: hash.Hash(p),

        fn init(random: std.Random) @This() {
            var setup: @This() = undefined;
            random.bytes(&setup.pk_seed);
            random.bytes(&setup.sk_seed);
            setup.context = hash.Hash(p).init(&setup.pk_seed);
            return setup;
        }
    };
}

fn treeAddress(comptime p: params.Params, random: std.Random) Address {
    var address: Address = .{};
    address.setLayerAddress(random.uintLessThan(u32, p.d));
    address.setTreeAddress(random.int(u64) >> @intCast(64 - p.treeIndexBits()));
    return address;
}

fn expectXmssSubtree(comptime p: params.Params, comptime lanes: usize, comptime height: u32, random: std.Random) !void {
    const K = tree.Trees(p, lanes);
    const X = xmss.Xmss(p);
    const setup = Setup(p).init(random);
    const address = treeAddress(p, random);
    const subtree_index = random.uintLessThan(u32, X.leaf_count >> height);
    const target: ?u32 = if (random.boolean()) random.uintLessThan(u32, @as(u32, 1) << height) else null;
    var expected_auth: [height][p.n]u8 = undefined;
    var expected_root: [p.n]u8 = undefined;
    X.subtreeReference(height, &setup.context, &setup.sk_seed, &address, subtree_index, target, &expected_auth, &expected_root);
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    var auth: [height][p.n]u8 = undefined;
    var root: [p.n]u8 = undefined;
    K.subtree(.xmss, height, &kernel_context, &address, subtree_index, target, &auth, null, &root);
    try testing.expectEqualSlices(u8, &expected_root, &root);
    if (target != null) try testing.expectEqualSlices(u8, std.mem.asBytes(&expected_auth), std.mem.asBytes(&auth));
}

fn expectXmssSign(comptime p: params.Params, comptime lanes: usize, random: std.Random) !void {
    const K = tree.Trees(p, lanes);
    const X = xmss.Xmss(p);
    const setup = Setup(p).init(random);
    const address = treeAddress(p, random);
    const leaf_index = random.uintLessThan(u32, X.leaf_count);
    var message: [p.n]u8 = undefined;
    random.bytes(&message);
    var expected: X.Signature = undefined;
    var expected_root: [p.n]u8 = undefined;
    X.signReference(&setup.context, &message, &setup.sk_seed, leaf_index, &address, &expected, &expected_root);
    var lengths: [X.Wots.len]u32 = undefined;
    X.Wots.chainLengths(&message, &lengths);
    var signature: X.Signature = undefined;
    var root: [p.n]u8 = undefined;
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    K.subtree(.xmss, p.hp, &kernel_context, &address, 0, leaf_index, &signature.auth, .{ .lengths = &lengths, .signature = &signature.wots }, &root);
    try testing.expectEqualSlices(u8, &expected_root, &root);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&signature));
}

fn expectForsSubtree(comptime p: params.Params, comptime lanes: usize, comptime height: u32, random: std.Random) !void {
    const K = tree.Trees(p, lanes);
    const F = fors.Fors(p);
    const setup = Setup(p).init(random);
    var address: Address = .{};
    address.setTreeAddress(random.int(u64) >> @intCast(64 - p.treeIndexBits()));
    address.setTypeAndClear(.fors_tree);
    address.setKeyPairAddress(random.uintLessThan(u32, p.xmssLeaves()));
    const tree_number = random.uintLessThan(u32, p.k);
    const subtree_index = random.uintLessThan(u32, F.leaf_count >> height);
    const target: ?u32 = if (random.boolean()) random.uintLessThan(u32, @as(u32, 1) << height) else null;
    var expected_auth: [height][p.n]u8 = undefined;
    var expected_root: [p.n]u8 = undefined;
    F.subtreeReference(height, &setup.context, &setup.sk_seed, &address, tree_number, subtree_index, target, &expected_auth, &expected_root);
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    var auth: [height][p.n]u8 = undefined;
    var root: [p.n]u8 = undefined;
    const tree_offset = (tree_number << (p.a - height)) + subtree_index;
    K.subtree(.fors, height, &kernel_context, &address, tree_offset, target, &auth, null, &root);
    try testing.expectEqualSlices(u8, &expected_root, &root);
    if (target != null) try testing.expectEqualSlices(u8, std.mem.asBytes(&expected_auth), std.mem.asBytes(&auth));
}

fn expectWots(comptime p: params.Params, comptime lanes: usize, random: std.Random) !void {
    const K = wots_kernel.Wots(p, lanes);
    const W = wots.Wots(p);
    const setup = Setup(p).init(random);
    var address = treeAddress(p, random);
    address.setTypeAndClear(.wots_hash);
    address.setKeyPairAddress(random.uintLessThan(u32, p.xmssLeaves()));
    var message: [p.n]u8 = undefined;
    random.bytes(&message);
    var lengths: [W.len]u32 = undefined;
    W.chainLengths(&message, &lengths);
    var expected: W.Signature = undefined;
    W.signReference(&setup.context, &message, &setup.sk_seed, &address, &expected);
    var signature: W.Signature = undefined;
    K.sign(&setup.context, &lengths, &setup.sk_seed, &address, &signature);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&signature));
    var expected_ends = expected;
    for (&expected_ends, lengths, 0..) |*end, length, chain| {
        var chain_address = address;
        chain_address.setChainAddress(@intCast(chain));
        W.chain(&setup.context, end, length, W.w - 1 - length, &chain_address);
    }
    var ends = signature;
    K.ends(&setup.context, &lengths, &address, &ends);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected_ends), std.mem.asBytes(&ends));
}

fn expectForsRoots(comptime p: params.Params, comptime lanes: usize, random: std.Random) !void {
    const K = fors_kernel.Fors(p, lanes);
    const F = fors.Fors(p);
    const setup = Setup(p).init(random);
    var address: Address = .{};
    address.setTreeAddress(random.int(u64) >> @intCast(64 - p.treeIndexBits()));
    address.setTypeAndClear(.fors_tree);
    address.setKeyPairAddress(random.uintLessThan(u32, p.xmssLeaves()));
    var signature: F.Signature = undefined;
    random.bytes(std.mem.asBytes(&signature));
    var md: [F.message_bytes]u8 = undefined;
    random.bytes(&md);
    var expected: [p.n]u8 = undefined;
    F.publicKeyFromSignatureReference(&setup.context, &signature, &md, &address, &expected);
    var leaf_indices: [p.k]u32 = undefined;
    F.indices(&md, &leaf_indices);
    var roots: [p.k][p.n]u8 = undefined;
    K.roots(F.TreeSignature, &setup.context, &signature, &leaf_indices, &address, &roots);
    var actual: [p.n]u8 = undefined;
    F.compressRoots(&setup.context, &roots, &address, &actual);
    try testing.expectEqualSlices(u8, &expected, &actual);
}

/// The k trees together (signing and the public key alone) equal the scalar trees one by one.
fn expectForsTrees(comptime p: params.Params, comptime lanes: usize, random: std.Random) !void {
    const K = tree.Trees(p, lanes);
    const F = fors.Fors(p);
    const setup = Setup(p).init(random);
    var address: Address = .{};
    address.setTreeAddress(random.int(u64) >> @intCast(64 - p.treeIndexBits()));
    address.setTypeAndClear(.fors_tree);
    address.setKeyPairAddress(random.uintLessThan(u32, p.xmssLeaves()));
    var md: [F.message_bytes]u8 = undefined;
    random.bytes(&md);
    var leaf_indices: [p.k]u32 = undefined;
    F.indices(&md, &leaf_indices);
    var expected: F.Signature = undefined;
    var expected_roots: [p.k][p.n]u8 = undefined;
    for (&expected, leaf_indices, &expected_roots, 0..) |*tree_signature, leaf_index, *root, tree_index| {
        const tree_number: u32 = @intCast(tree_index);
        F.secret(&setup.context, &setup.sk_seed, &address, tree_number * F.leaf_count + leaf_index, &tree_signature.secret);
        F.subtreeReference(p.a, &setup.context, &setup.sk_seed, &address, tree_number, 0, leaf_index, &tree_signature.auth, root);
    }
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    var signature: F.Signature = undefined;
    var roots: [p.k][p.n]u8 = undefined;
    K.forsTrees(F.TreeSignature, &kernel_context, &address, &leaf_indices, &signature, &roots);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&signature));
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected_roots), std.mem.asBytes(&roots));
    var public_roots: [p.k][p.n]u8 = undefined;
    K.forsTrees(F.TreeSignature, &kernel_context, &address, null, null, &public_roots);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected_roots), std.mem.asBytes(&public_roots));
}

fn expectTreeNodes(comptime p: params.Params, comptime lanes: usize, random: std.Random) !void {
    const K = tree.Trees(p, lanes);
    const X = xmss.Xmss(p);
    const setup = Setup(p).init(random);
    const address = treeAddress(p, random);
    var expected: X.TreeNodes = undefined;
    X.treeNodesReference(&setup.context, &setup.sk_seed, &address, &expected);
    var nodes: X.TreeNodes = undefined;
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    K.treeNodes(p.hp, &kernel_context, &address, &nodes);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&nodes));
}

/// Small subtrees for every set, whole trees for the fast sets and for SHAKE-128s.
fn expectLanes(comptime lanes: usize, random: std.Random) !void {
    inline for (shake_sets) |p| {
        try expectXmssSubtree(p, lanes, 1, random);
        try expectXmssSubtree(p, lanes, 3, random);
        try expectForsSubtree(p, lanes, 2, random);
        try expectWots(p, lanes, random);
        try expectForsRoots(p, lanes, random);
        if (p.hp <= 4) {
            try expectForsSubtree(p, lanes, p.a, random);
            try expectTreeNodes(p, lanes, random);
            try expectForsTrees(p, lanes, random);
            try expectXmssSubtree(p, lanes, p.hp, random);
            try expectXmssSign(p, lanes, random);
        }
    }
    try expectXmssSign(params.shake_128s, lanes, random);
    try expectTreeNodes(params.shake_128s, lanes, random);
    try expectForsTrees(params.shake_128s, lanes, random);
    try expectForsSubtree(params.shake_128s, lanes, params.shake_128s.a, random);
}

test "SHAKE tree kernels on 8 Keccak states equal the scalar trees" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    try expectLanes(8, prng.random());
}

test "SHAKE tree kernels on 4 Keccak states equal the scalar trees" {
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    try expectLanes(4, prng.random());
}

test "SHAKE tree kernels on 2 Keccak states equal the scalar trees" {
    var prng = std.Random.DefaultPrng.init(test_seed + 2);
    try expectLanes(2, prng.random());
}
