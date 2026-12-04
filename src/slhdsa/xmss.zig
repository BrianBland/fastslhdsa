//! XMSS (FIPS 205 section 6): one tree of the hypertree.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const wots_mod = @import("wots.zig");
const merkle = @import("merkle.zig");
const kernels = @import("kernels/root.zig");

pub fn Xmss(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const leaf_count = p.xmssLeaves();
        pub const signature_bytes = p.xmssSignatureBytes();
        pub const Wots = wots_mod.Wots(p);
        pub const Tree = merkle.TreeHash(p, p.hp, .xmss_node);
        const Hash = hash.Hash(p);
        /// SHA2 sets build trees on the multi-buffer kernels of the selected backend; the
        /// portable backend and SHAKE sets use the scalar treehash over LeafSource.
        pub const uses_kernels = kernels.enabled(p);
        const Kernels = if (uses_kernels) kernels.TreesOf(p) else void;

        /// Views signature bytes as the WOTS+ signature and authentication path.
        pub const Signature = extern struct {
            wots: Wots.Signature,
            auth: Tree.AuthPath,
        };
        comptime {
            assert(@sizeOf(Signature) == signature_bytes);
        }

        /// The leaves of the tree at (layer, tree) of tree_address: WOTS+ public keys, numbered
        /// from first_leaf (the first leaf of a subtree).
        pub const LeafSource = struct {
            context: *const Hash,
            sk_seed: *const [n]u8,
            tree_address: Address,
            first_leaf: u32 = 0,

            pub fn leaves(self: *const LeafSource, first: u32, out: [][n]u8) void {
                assert(self.first_leaf + first + out.len <= leaf_count);
                var address = self.tree_address;
                address.setTypeAndClear(.wots_hash);
                for (out, 0..) |*leaf, offset| {
                    address.setKeyPairAddress(self.first_leaf + first + @as(u32, @intCast(offset)));
                    Wots.publicKey(self.context, self.sk_seed, &address, leaf);
                }
            }
        };

        /// Root and authentication path of leaf_index (algorithm 9 for every node).
        pub fn rootAndAuth(context: *const Hash, sk_seed: *const [n]u8, leaf_index: u32, tree_address: *const Address, auth: *Tree.AuthPath, root: *[n]u8) void {
            subtreeRootAndAuth(p.hp, context, sk_seed, tree_address, 0, leaf_index, auth, root);
        }

        /// The root alone of the tree at tree_address (layer and tree set).
        pub fn treeRoot(context: *const Hash, sk_seed: *const [n]u8, tree_address: *const Address, out: *[n]u8) void {
            var scratch: Tree.AuthPath = undefined;
            subtreeRootAndAuth(p.hp, context, sk_seed, tree_address, 0, null, &scratch, out);
        }

        /// Root of the subtree of the given height over leaves subtree_index * 2^height ..
        /// (subtree_index + 1) * 2^height, whose node at height j and position i has tree index
        /// subtree_index * 2^(height - j) + i; with leaf_index (within the whole tree, inside the
        /// subtree) also its authentication path up to the subtree root.
        pub fn subtreeRootAndAuth(comptime height: u32, context: *const Hash, sk_seed: *const [n]u8, tree_address: *const Address, subtree_index: u32, leaf_index: ?u32, auth: *[height][n]u8, root: *[n]u8) void {
            comptime assert(height >= 1);
            comptime assert(height <= p.hp);
            assert(subtree_index < leaf_count >> height);
            const target = localLeaf(height, subtree_index, leaf_index);
            if (uses_kernels) {
                const kernel_context = Kernels.Context.init(context, sk_seed);
                Kernels.subtree(.xmss, height, &kernel_context, tree_address, subtree_index, target, auth, null, root);
            } else {
                subtreeReference(height, context, sk_seed, tree_address, subtree_index, target, auth, root);
            }
        }

        fn localLeaf(comptime height: u32, subtree_index: u32, leaf_index: ?u32) ?u32 {
            const leaf = leaf_index orelse return null;
            assert(leaf < leaf_count);
            assert(leaf >> height == subtree_index);
            return leaf & ((@as(u32, 1) << height) - 1);
        }

        /// subtreeRootAndAuth on the scalar treehash, with target local to the subtree.
        pub fn subtreeReference(comptime height: u32, context: *const Hash, sk_seed: *const [n]u8, tree_address: *const Address, subtree_index: u32, target: ?u32, auth: *[height][n]u8, root: *[n]u8) void {
            const source: LeafSource = .{
                .context = context,
                .sk_seed = sk_seed,
                .tree_address = tree_address.*,
                .first_leaf = subtree_index << height,
            };
            var node_address = tree_address.*;
            node_address.setTypeAndClear(.tree);
            var scratch: [height][n]u8 = undefined;
            const auth_out = if (target != null) auth else &scratch;
            merkle.TreeHash(p, height, .xmss_node).compute(context, &source, subtree_index, target orelse 0, &node_address, auth_out, root);
        }

        /// Nodes of a whole XMSS tree, level-major: node i at height j is at
        /// 2 * leaf_count - (2 * leaf_count >> j) + i, the root last.
        pub const tree_node_count = 2 * leaf_count - 1;
        pub const TreeNodes = [tree_node_count][n]u8;

        pub fn treeNodeOffset(height: u32, index: u32) u32 {
            assert(height <= p.hp);
            assert(index < leaf_count >> @intCast(height));
            return 2 * leaf_count - ((2 * leaf_count) >> @intCast(height)) + index;
        }

        /// Every node of the tree at tree_address (layer and tree set), for key caches.
        pub fn treeNodes(context: *const Hash, sk_seed: *const [n]u8, tree_address: *const Address, nodes: *TreeNodes) void {
            if (uses_kernels) {
                const kernel_context = Kernels.Context.init(context, sk_seed);
                Kernels.treeNodes(p.hp, &kernel_context, tree_address, nodes);
            } else {
                treeNodesReference(context, sk_seed, tree_address, nodes);
            }
        }

        /// treeNodes on the scalar path: WOTS+ public keys, then H level by level.
        pub fn treeNodesReference(context: *const Hash, sk_seed: *const [n]u8, tree_address: *const Address, nodes: *TreeNodes) void {
            const source: LeafSource = .{ .context = context, .sk_seed = sk_seed, .tree_address = tree_address.* };
            source.leaves(0, nodes[0..leaf_count]);
            var node_address = tree_address.*;
            node_address.setTypeAndClear(.tree);
            for (1..p.hp + 1) |height_index| {
                const height: u32 = @intCast(height_index);
                node_address.setTreeHeight(height);
                const below = treeNodeOffset(height - 1, 0);
                const level = treeNodeOffset(height, 0);
                for (0..leaf_count >> @intCast(height)) |index| {
                    node_address.setTreeIndex(@intCast(index));
                    const out = &nodes[level + index];
                    context.h(&node_address, &nodes[below + 2 * index], &nodes[below + 2 * index + 1], out);
                    fault.inject(.xmss_node, out);
                }
            }
        }

        /// xmss_sign (algorithm 10); also returns the tree root it computed. The kernels read
        /// the WOTS+ signature off the signed leaf's chains while building the tree.
        pub fn sign(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, leaf_index: u32, tree_address: *const Address, signature: *Signature, root: *[n]u8) void {
            assert(leaf_index < leaf_count);
            if (uses_kernels) {
                var lengths: [Wots.len]u32 = undefined;
                Wots.chainLengths(message, &lengths);
                const kernel_context = Kernels.Context.init(context, sk_seed);
                const capture: Kernels.Capture = .{ .lengths = &lengths, .signature = &signature.wots };
                Kernels.subtree(.xmss, p.hp, &kernel_context, tree_address, 0, leaf_index, &signature.auth, capture, root);
                return;
            }
            signReference(context, message, sk_seed, leaf_index, tree_address, signature, root);
        }

        /// One XMSS tree of the hypertree: root, authentication path and WOTS+ signature.
        pub const treeSign = sign;

        /// xmss_sign on the scalar path.
        pub fn signReference(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, leaf_index: u32, tree_address: *const Address, signature: *Signature, root: *[n]u8) void {
            subtreeReference(p.hp, context, sk_seed, tree_address, 0, leaf_index, &signature.auth, root);
            var address = tree_address.*;
            address.setTypeAndClear(.wots_hash);
            address.setKeyPairAddress(leaf_index);
            Wots.signReference(context, message, sk_seed, &address, &signature.wots);
        }

        /// xmss_pkFromSig (algorithm 11).
        pub fn publicKeyFromSignature(context: *const Hash, leaf_index: u32, signature: *const Signature, message: *const [n]u8, tree_address: *const Address, root: *[n]u8) void {
            assert(leaf_index < leaf_count);
            var address = tree_address.*;
            address.setTypeAndClear(.wots_hash);
            address.setKeyPairAddress(leaf_index);
            var leaf: [n]u8 = undefined;
            Wots.publicKeyFromSignature(context, &signature.wots, message, &address, &leaf);
            address.setTypeAndClear(.tree);
            Tree.rootFromAuth(context, &leaf, 0, leaf_index, &signature.auth, &address, root);
        }
    };
}

const testing = std.testing;
const params = @import("params.zig");

/// xmss_node (algorithm 9), recursive as written in FIPS 205.
fn nodeRecursive(comptime p: params.Params, context: *const hash.Hash(p), sk_seed: *const [p.n]u8, index: u32, height: u32, tree_address: Address, out: *[p.n]u8) void {
    var address = tree_address;
    if (height == 0) {
        address.setTypeAndClear(.wots_hash);
        address.setKeyPairAddress(index);
        wots_mod.Wots(p).publicKey(context, sk_seed, &address, out);
        return;
    }
    var left: [p.n]u8 = undefined;
    var right: [p.n]u8 = undefined;
    nodeRecursive(p, context, sk_seed, 2 * index, height - 1, tree_address, &left);
    nodeRecursive(p, context, sk_seed, 2 * index + 1, height - 1, tree_address, &right);
    address.setTypeAndClear(.tree);
    address.setTreeHeight(height);
    address.setTreeIndex(index);
    context.h(&address, &left, &right, out);
}

test "treehash root and auth path match recursive xmss_node and verify" {
    const p = params.sha2_128f;
    const X = Xmss(p);
    const pk_seed: [p.n]u8 = @splat(7);
    const sk_seed: [p.n]u8 = @splat(8);
    const context = hash.Hash(p).init(&pk_seed);
    var tree_address: Address = .{};
    tree_address.setLayerAddress(4);
    tree_address.setTreeAddress(123);
    var expected_root: [p.n]u8 = undefined;
    nodeRecursive(p, &context, &sk_seed, 0, p.hp, tree_address, &expected_root);
    const message: [p.n]u8 = @splat(0x33);
    for (0..X.leaf_count) |leaf_index| {
        var signature: X.Signature = undefined;
        var root: [p.n]u8 = undefined;
        X.sign(&context, &message, &sk_seed, @intCast(leaf_index), &tree_address, &signature, &root);
        try testing.expectEqualSlices(u8, &expected_root, &root);
        for (0..p.hp) |level| {
            var sibling: [p.n]u8 = undefined;
            const sibling_index: u32 = @intCast((leaf_index >> @intCast(level)) ^ 1);
            nodeRecursive(p, &context, &sk_seed, sibling_index, @intCast(level), tree_address, &sibling);
            try testing.expectEqualSlices(u8, &sibling, &signature.auth[level]);
        }
        var recovered: [p.n]u8 = undefined;
        X.publicKeyFromSignature(&context, @intCast(leaf_index), &signature, &message, &tree_address, &recovered);
        try testing.expectEqualSlices(u8, &expected_root, &recovered);
    }
}
