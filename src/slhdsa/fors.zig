//! FORS few-time signatures (FIPS 205 section 8).

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const encoding = @import("encoding.zig");
const hash = @import("hash.zig");
const merkle = @import("merkle.zig");
const kernels = @import("kernels/root.zig");

pub fn Fors(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const k = p.k;
        pub const a = p.a;
        pub const leaf_count = p.forsLeaves();
        pub const message_bytes = p.forsMessageBytes();
        pub const signature_bytes = p.forsSignatureBytes();
        pub const Tree = merkle.TreeHash(p, a, .fors_node);
        const Hash = hash.Hash(p);
        /// Trees run on the multi-buffer kernels of the selected backend.
        pub const uses_kernels = kernels.enabled(p);
        const Kernels = if (uses_kernels) kernels.TreesOf(p) else void;
        /// The k roots are also recovered across the lanes: SHAKE sets on Keccak states, SHA2
        /// sets with H on SHA-256 lanes in category 1 and on the paired SHA-512 lanes otherwise.
        const uses_root_kernel = uses_kernels;
        const RootKernel = if (uses_root_kernel) kernels.ForsOf(p) else void;

        pub const TreeSignature = extern struct {
            secret: [n]u8,
            auth: Tree.AuthPath,
        };
        pub const Signature = [k]TreeSignature;
        comptime {
            assert(@sizeOf(Signature) == signature_bytes);
            assert(@as(u64, k) * leaf_count <= std.math.maxInt(u32));
        }

        /// Leaf indices of md: base_2^a(md, a, k) (algorithm 16, line 1).
        pub fn indices(md: *const [message_bytes]u8, out: *[k]u32) void {
            encoding.base2b(md, a, out);
            for (out) |index| assert(index < leaf_count);
        }

        /// fors_skGen (algorithm 14) for global leaf index global_index.
        pub fn secret(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, global_index: u32, out: *[n]u8) void {
            assert(global_index < k * leaf_count);
            var secret_address = address.*;
            secret_address.setTypeAndClear(.fors_prf);
            secret_address.setKeyPairAddress(address.getKeyPairAddress());
            secret_address.setTreeIndex(global_index);
            context.prf(&secret_address, sk_seed, out);
            fault.inject(.fors_secret, out);
        }

        /// The leaves of FORS tree tree_number: F of each secret value, numbered from
        /// first_leaf (the first leaf of a subtree) within the tree.
        pub const LeafSource = struct {
            context: *const Hash,
            sk_seed: *const [n]u8,
            address: Address,
            tree_number: u32,
            first_leaf: u32 = 0,

            pub fn leaves(self: *const LeafSource, first: u32, out: [][n]u8) void {
                assert(self.first_leaf + first + out.len <= leaf_count);
                var leaf_address = self.address;
                leaf_address.setTreeHeight(0);
                for (out, 0..) |*leaf, offset| {
                    const global_index = self.tree_number * leaf_count + self.first_leaf + first + @as(u32, @intCast(offset));
                    var value: [n]u8 = undefined;
                    secret(self.context, self.sk_seed, &self.address, global_index, &value);
                    leaf_address.setTreeIndex(global_index);
                    self.context.f(&leaf_address, &value, leaf);
                    fault.inject(.fors_node, leaf);
                }
            }
        };

        /// fors_sign (algorithm 16); also returns the FORS public key from the
        /// roots it computed. address has type FORS_TREE and the key pair set. The kernels
        /// climb the k trees together once each fits one chunk (Kernels.forsTrees).
        pub fn sign(context: *const Hash, md: *const [message_bytes]u8, sk_seed: *const [n]u8, address: *const Address, signature: *Signature, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            var leaf_indices: [k]u32 = undefined;
            indices(md, &leaf_indices);
            var roots: [k][n]u8 = undefined;
            if (uses_kernels) {
                const kernel_context = Kernels.Context.init(context, sk_seed);
                Kernels.forsTrees(TreeSignature, &kernel_context, address, &leaf_indices, signature, &roots);
            } else {
                for (signature, leaf_indices, &roots, 0..) |*tree_signature, leaf_index, *root, tree_index| {
                    treeSign(context, sk_seed, address, @intCast(tree_index), leaf_index, tree_signature, root);
                }
            }
            compressRoots(context, &roots, address, public_key);
        }

        /// The FORS public key alone: every tree root computed without
        /// authentication paths, then T_k. Signing compares it with the key
        /// sign returns, as an independent second computation.
        pub fn publicKey(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            var roots: [k][n]u8 = undefined;
            if (uses_kernels) {
                const kernel_context = Kernels.Context.init(context, sk_seed);
                Kernels.forsTrees(TreeSignature, &kernel_context, address, null, null, &roots);
            } else {
                var scratch: Tree.AuthPath = undefined;
                for (&roots, 0..) |*root, tree_number| {
                    subtreeRootAndAuth(a, context, sk_seed, address, @intCast(tree_number), 0, null, &scratch, root);
                }
            }
            compressRoots(context, &roots, address, public_key);
        }

        /// FORS tree tree_number: the revealed secret of leaf_index, its authentication path
        /// and the tree root.
        pub fn treeSign(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, tree_number: u32, leaf_index: u32, tree_signature: *TreeSignature, root: *[n]u8) void {
            assert(tree_number < k);
            assert(leaf_index < leaf_count);
            secret(context, sk_seed, address, tree_number * leaf_count + leaf_index, &tree_signature.secret);
            subtreeRootAndAuth(a, context, sk_seed, address, tree_number, 0, leaf_index, &tree_signature.auth, root);
        }

        /// Root of the subtree of the given height over leaves subtree_index * 2^height ..
        /// (subtree_index + 1) * 2^height of tree tree_number; its node at height j and position
        /// i has tree index ((tree_number * 2^(a - height)) + subtree_index) * 2^(height - j) + i.
        /// With leaf_index (within the FORS tree, inside the subtree) also the authentication
        /// path up to the subtree root.
        pub fn subtreeRootAndAuth(comptime height: u32, context: *const Hash, sk_seed: *const [n]u8, address: *const Address, tree_number: u32, subtree_index: u32, leaf_index: ?u32, auth: *[height][n]u8, root: *[n]u8) void {
            comptime assert(height >= 1);
            comptime assert(height <= a);
            assert(address.type == .fors_tree);
            assert(tree_number < k);
            assert(subtree_index < leaf_count >> height);
            const target = localLeaf(height, subtree_index, leaf_index);
            const tree_offset = (tree_number << (a - height)) + subtree_index;
            if (uses_kernels) {
                const kernel_context = Kernels.Context.init(context, sk_seed);
                Kernels.subtree(.fors, height, &kernel_context, address, tree_offset, target, auth, null, root);
            } else {
                subtreeReference(height, context, sk_seed, address, tree_number, subtree_index, target, auth, root);
            }
        }

        fn localLeaf(comptime height: u32, subtree_index: u32, leaf_index: ?u32) ?u32 {
            const leaf = leaf_index orelse return null;
            assert(leaf < leaf_count);
            assert(leaf >> height == subtree_index);
            return leaf & ((@as(u32, 1) << height) - 1);
        }

        /// subtreeRootAndAuth on the scalar treehash, with target local to the subtree.
        pub fn subtreeReference(comptime height: u32, context: *const Hash, sk_seed: *const [n]u8, address: *const Address, tree_number: u32, subtree_index: u32, target: ?u32, auth: *[height][n]u8, root: *[n]u8) void {
            const source: LeafSource = .{
                .context = context,
                .sk_seed = sk_seed,
                .address = address.*,
                .tree_number = tree_number,
                .first_leaf = subtree_index << height,
            };
            var node_address = address.*;
            var scratch: [height][n]u8 = undefined;
            const auth_out = if (target != null) auth else &scratch;
            const tree_offset = (tree_number << (a - height)) + subtree_index;
            merkle.TreeHash(p, height, .fors_node).compute(context, &source, tree_offset, target orelse 0, &node_address, auth_out, root);
        }

        /// fors_pkFromSig (algorithm 17).
        pub fn publicKeyFromSignature(context: *const Hash, signature: *const Signature, md: *const [message_bytes]u8, address: *const Address, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            if (!uses_root_kernel) return publicKeyFromSignatureReference(context, signature, md, address, public_key);
            var leaf_indices: [k]u32 = undefined;
            indices(md, &leaf_indices);
            var roots: [k][n]u8 = undefined;
            RootKernel.roots(TreeSignature, context, signature, &leaf_indices, address, &roots);
            compressRoots(context, &roots, address, public_key);
        }

        /// fors_pkFromSig on the scalar path, one tree at a time.
        pub fn publicKeyFromSignatureReference(context: *const Hash, signature: *const Signature, md: *const [message_bytes]u8, address: *const Address, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            var leaf_indices: [k]u32 = undefined;
            indices(md, &leaf_indices);
            var roots: [k][n]u8 = undefined;
            for (signature, leaf_indices, &roots, 0..) |*tree_signature, leaf_index, *root, tree_index| {
                const tree_number: u32 = @intCast(tree_index);
                var node_address = address.*;
                node_address.setTreeHeight(0);
                node_address.setTreeIndex(tree_number * leaf_count + leaf_index);
                var leaf: [n]u8 = undefined;
                context.f(&node_address, &tree_signature.secret, &leaf);
                Tree.rootFromAuth(context, &leaf, tree_number, leaf_index, &tree_signature.auth, &node_address, root);
            }
            compressRoots(context, &roots, address, public_key);
        }

        pub fn compressRoots(context: *const Hash, roots: *const [k][n]u8, address: *const Address, public_key: *[n]u8) void {
            var roots_address = address.*;
            roots_address.setTypeAndClear(.fors_roots);
            roots_address.setKeyPairAddress(address.getKeyPairAddress());
            context.t(&roots_address, std.mem.asBytes(roots), public_key);
            fault.inject(.fors_root, public_key);
        }
    };
}

const testing = std.testing;
const params = @import("params.zig");

test "FORS leaves use the global index i * 2^a + idx and sign/verify round trips" {
    const p = params.sha2_128f;
    const F = Fors(p);
    const pk_seed: [p.n]u8 = @splat(1);
    const sk_seed: [p.n]u8 = @splat(2);
    const context = hash.Hash(p).init(&pk_seed);
    var address: Address = .{};
    address.setTreeAddress(0x55);
    address.setTypeAndClear(.fors_tree);
    address.setKeyPairAddress(3);
    var md: [F.message_bytes]u8 = undefined;
    for (&md, 0..) |*byte, index| byte.* = @truncate(index *% 37 +% 11);
    var signature: F.Signature = undefined;
    var public_key: [p.n]u8 = undefined;
    F.sign(&context, &md, &sk_seed, &address, &signature, &public_key);
    var leaf_indices: [F.k]u32 = undefined;
    F.indices(&md, &leaf_indices);
    for (leaf_indices, 0..) |leaf_index, tree_index| {
        var expected: [p.n]u8 = undefined;
        var secret_address = address;
        secret_address.setTypeAndClear(.fors_prf);
        secret_address.setKeyPairAddress(3);
        secret_address.setTreeIndex(@intCast(tree_index * F.leaf_count + leaf_index));
        context.prf(&secret_address, &sk_seed, &expected);
        try testing.expectEqualSlices(u8, &expected, &signature[tree_index].secret);
    }
    var recovered: [p.n]u8 = undefined;
    F.publicKeyFromSignature(&context, &signature, &md, &address, &recovered);
    try testing.expectEqualSlices(u8, &public_key, &recovered);
    md[0] ^= 0x80;
    F.publicKeyFromSignature(&context, &signature, &md, &address, &recovered);
    try testing.expect(!std.mem.eql(u8, &public_key, &recovered));
}
