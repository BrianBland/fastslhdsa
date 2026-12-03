//! XMSS (FIPS 205 section 6): one tree of the hypertree.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const wots_mod = @import("wots.zig");
const merkle = @import("merkle.zig");

pub fn Xmss(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const leaf_count = p.xmssLeaves();
        pub const signature_bytes = p.xmssSignatureBytes();
        pub const Wots = wots_mod.Wots(p);
        pub const Tree = merkle.TreeHash(p, p.hp, .xmss_node);
        const Hash = hash.Hash(p);

        /// Views signature bytes as the WOTS+ signature and authentication path.
        pub const Signature = extern struct {
            wots: Wots.Signature,
            auth: Tree.AuthPath,
        };
        comptime {
            assert(@sizeOf(Signature) == signature_bytes);
        }

        /// The leaves of the tree at (layer, tree) of tree_address: WOTS+ public keys.
        pub const LeafSource = struct {
            context: *const Hash,
            sk_seed: *const [n]u8,
            tree_address: Address,

            pub fn leaves(self: *const LeafSource, first: u32, out: [][n]u8) void {
                assert(first + out.len <= leaf_count);
                var address = self.tree_address;
                address.setTypeAndClear(.wots_hash);
                for (out, 0..) |*leaf, offset| {
                    address.setKeyPairAddress(first + @as(u32, @intCast(offset)));
                    Wots.publicKey(self.context, self.sk_seed, &address, leaf);
                }
            }
        };

        /// Root and authentication path of leaf_index (algorithm 9 for every node).
        pub fn rootAndAuth(context: *const Hash, sk_seed: *const [n]u8, leaf_index: u32, tree_address: *const Address, auth: *Tree.AuthPath, root: *[n]u8) void {
            assert(leaf_index < leaf_count);
            const source: LeafSource = .{ .context = context, .sk_seed = sk_seed, .tree_address = tree_address.* };
            var node_address = tree_address.*;
            node_address.setTypeAndClear(.tree);
            Tree.compute(context, &source, 0, leaf_index, &node_address, auth, root);
        }

        /// xmss_sign (algorithm 10); also returns the tree root it computed.
        pub fn sign(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, leaf_index: u32, tree_address: *const Address, signature: *Signature, root: *[n]u8) void {
            rootAndAuth(context, sk_seed, leaf_index, tree_address, &signature.auth, root);
            var address = tree_address.*;
            address.setTypeAndClear(.wots_hash);
            address.setKeyPairAddress(leaf_index);
            Wots.sign(context, message, sk_seed, &address, &signature.wots);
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
