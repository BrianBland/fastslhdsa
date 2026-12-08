//! The tree kernels on every engine the running CPU has equal the scalar treehash and WOTS+
//! signing for every SHA2 parameter set: roots, authentication paths, WOTS+ signatures and
//! FORS trees, full and as subtrees, including subtrees narrower than the lane count.

const std = @import("std");
const sha256 = @import("../../sha256.zig");
const params = @import("../params.zig");
const Address = @import("../address.zig").Address;
const hash = @import("../hash.zig");
const xmss = @import("../xmss.zig");
const fors = @import("../fors.zig");
const wots = @import("../wots.zig");
const engine = @import("engine.zig");
const tree = @import("tree.zig");

const testing = std.testing;
const test_seed: u64 = 0x5a256_e010;

const sha2_sets = [_]params.Params{
    params.sha2_128s, params.sha2_128f, params.sha2_192s,
    params.sha2_192f, params.sha2_256s, params.sha2_256f,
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

fn expectXmssSubtree(comptime p: params.Params, comptime E: type, comptime height: u32, random: std.Random) !void {
    const K = tree.Trees(p, E);
    const X = xmss.Xmss(p);
    const setup = Setup(p).init(random);
    const address = treeAddress(p, random);
    const subtree_count = X.leaf_count >> height;
    const subtree_index = random.uintLessThan(u32, subtree_count);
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

fn expectXmssSign(comptime p: params.Params, comptime E: type, random: std.Random) !void {
    const K = tree.Trees(p, E);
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

fn expectForsSubtree(comptime p: params.Params, comptime E: type, comptime height: u32, random: std.Random) !void {
    const K = tree.Trees(p, E);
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

fn expectWots(comptime p: params.Params, comptime E: type, random: std.Random) !void {
    const K = @import("wots.zig").Wots(p, E);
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

fn expectForsRoots(comptime p: params.Params, comptime E: type, random: std.Random) !void {
    const K = @import("fors.zig").Fors(p, E);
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
fn expectForsTrees(comptime p: params.Params, comptime E: type, random: std.Random) !void {
    const K = tree.Trees(p, E);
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

fn expectTreeNodes(comptime p: params.Params, comptime E: type, random: std.Random) !void {
    const K = tree.Trees(p, E);
    const X = xmss.Xmss(p);
    const setup = Setup(p).init(random);
    const address = treeAddress(p, random);
    var expected: X.TreeNodes = undefined;
    X.treeNodesReference(&setup.context, &setup.sk_seed, &address, &expected);
    var nodes: X.TreeNodes = undefined;
    const kernel_context = K.Context.init(&setup.context, &setup.sk_seed);
    K.treeNodes(p.hp, &kernel_context, &address, &nodes);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&nodes));
    var auth: X.Tree.AuthPath = undefined;
    var root: [p.n]u8 = undefined;
    X.subtreeReference(p.hp, &setup.context, &setup.sk_seed, &address, 0, 0, &auth, &root);
    try testing.expectEqualSlices(u8, &root, &nodes[X.tree_node_count - 1]);
    try testing.expectEqualSlices(u8, &auth[0], &nodes[X.treeNodeOffset(0, 1)]);
}

/// Small subtrees for every set, the whole tree for the fast sets and for SHA2-128s.
fn expectEngine(comptime E: type, random: std.Random) !void {
    inline for (sha2_sets) |p| {
        try expectXmssSubtree(p, E, 1, random);
        try expectXmssSubtree(p, E, 3, random);
        try expectForsSubtree(p, E, 2, random);
        try expectWots(p, E, random);
        try expectForsRoots(p, E, random);
        try expectForsSubtree(p, E, p.a, random);
        if (p.hp <= 4) {
            try expectTreeNodes(p, E, random);
            try expectForsTrees(p, E, random);
            try expectXmssSubtree(p, E, p.hp, random);
            try expectXmssSign(p, E, random);
        }
    }
    try expectXmssSign(params.sha2_128s, E, random);
    try expectTreeNodes(params.sha2_128s, E, random);
    try expectForsTrees(params.sha2_128s, E, random);
    try expectXmssSubtree(params.sha2_128s, E, 6, random);
}

test "tree kernels on 8 transposed lanes equal the scalar trees" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    try expectEngine(engine.Transposed(8), prng.random());
}

test "tree kernels on 32 transposed lanes equal the scalar trees" {
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    try expectEngine(engine.Transposed(32), prng.random());
}

test "chain kernels on 16 transposed lanes equal the scalar chains" {
    var prng = std.Random.DefaultPrng.init(test_seed + 5);
    const E = engine.Transposed(16);
    inline for (sha2_sets) |p| {
        try expectWots(p, E, prng.random());
        if (p.category == 1) try expectForsRoots(p, E, prng.random());
    }
}

test "tree kernels on SHA-NI streams equal the scalar trees" {
    if (!(sha256.x86.compiles and sha256.x86.detect())) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(test_seed + 2);
    try expectEngine(engine.Streams(sha256.x86, 8), prng.random());
}

test "tree kernels on 4 SHA-NI streams equal the scalar trees" {
    if (!(sha256.x86.compiles and sha256.x86.detect())) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(test_seed + 4);
    try expectEngine(engine.Streams(sha256.x86, 4), prng.random());
}

test "tree kernels on Armv8 SHA2 streams equal the scalar trees" {
    if (!(sha256.aarch64.compiles and sha256.aarch64.detect())) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(test_seed + 3);
    try expectEngine(engine.Streams(sha256.aarch64, 8), prng.random());
}
