//! Caller-owned cache of the top hypertree layers of one key.
//!
//! KeyCache(p, cached_layers, lowest_height) holds, for each of the top
//! cached_layers layers, every XMSS tree of that layer with its nodes at
//! heights lowest_height..h', and for every leaf of the layers above the
//! lowest cached one the WOTS+ signature of the root of the tree below it.
//! Signing then computes only the fresh layers below, one WOTS+ signature of
//! the top fresh root, and, when lowest_height > 0, in each cached layer the
//! one height-lowest_height subtree holding the signing leaf (its root is
//! checked against the stored node); the rest is copied.
//!
//! The cache is secret material derived from SK.seed: zeroize it when done.
//! Building checks the top root against PK.root and every cached WOTS+
//! signature against the leaf it must chain to, and builds every tree below
//! the top layer twice and compares, so a fault while building never makes a
//! cached layer sign a wrong root (docs/HARDENING.md).

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const merkle = @import("merkle.zig");
const xmss_mod = @import("xmss.zig");
const hardening = @import("hardening.zig");

pub const BuildError = error{ KeyInconsistent, FaultDetected };

/// Trees of h' > 5 store nodes from height 5 up: 1/32 of the nodes, and the
/// signing leaf's 32-leaf subtree is one multi-buffer job at sign time.
/// Smaller trees store every node.
pub const lowest_height_default = 5;

pub fn lowestHeightDefault(comptime p: Params) u32 {
    return if (p.hp > lowest_height_default) lowest_height_default else 0;
}

pub fn KeyCache(comptime p: Params, comptime cached_layers: u32, comptime lowest_height: u32) type {
    comptime assert(cached_layers >= 1);
    comptime assert(cached_layers < p.d);
    comptime assert(cached_layers * p.hp < 64);
    comptime assert(lowest_height <= p.hp);
    return struct {
        const Self = @This();
        pub const n = p.n;
        pub const Hash = hash.Hash(p);
        pub const Xmss = xmss_mod.Xmss(p);
        pub const Wots = Xmss.Wots;
        pub const leaf_count = Xmss.leaf_count;
        pub const lowest_stored_height = lowest_height;
        /// Stored nodes at the lowest stored height: subtrees of 2^lowest_height leaves.
        pub const subtree_count = leaf_count >> lowest_height;
        /// Nodes of one tree from the lowest stored height to the root.
        pub const tree_node_count = 2 * subtree_count - 1;
        pub const Tree = [tree_node_count][n]u8;
        pub const lowest_layer = p.d - cached_layers;
        pub const tree_count = treeOffset(cached_layers);
        pub const signature_count = signatureOffset(cached_layers - 1);
        const leaf_mask: u64 = leaf_count - 1;
        pub const trees_bytes = tree_count * @sizeOf(Tree);
        pub const trees_inline = trees_bytes <= std.math.maxInt(u32);
        pub const TreeStorage = if (trees_inline) [tree_count]Tree else []Tree;

        /// Inline when it fits one Zig type (at most 4 GiB); otherwise the
        /// caller points trees at tree_count Trees of its own before build.
        trees: TreeStorage,
        signatures: [signature_count]Wots.Signature,
        pk_seed: [n]u8,
        pk_root: [n]u8,
        built: bool,

        /// Trees of the cached layer depth below the top layer: 2^(depth h').
        fn treesAtDepth(depth: u32) u64 {
            return @as(u64, 1) << @intCast(depth * p.hp);
        }

        fn treeOffset(depth: u32) u64 {
            var offset: u64 = 0;
            for (0..depth) |above| offset += treesAtDepth(@intCast(above));
            return offset;
        }

        /// One cached signature per leaf of every cached layer above the lowest.
        fn signatureOffset(depth: u32) u64 {
            var offset: u64 = 0;
            for (0..depth) |above| offset += treesAtDepth(@intCast(above + 1));
            return offset;
        }

        fn depthOf(layer: u32) u32 {
            assert(layer >= lowest_layer);
            assert(layer < p.d);
            return p.d - 1 - layer;
        }

        /// Offset of the first stored node at height within a Tree.
        pub fn levelOffset(height: u32) u32 {
            assert(height >= lowest_height);
            assert(height <= p.hp);
            return 2 * subtree_count - (2 * subtree_count >> @intCast(height - lowest_height));
        }

        pub fn tree(self: *const Self, layer: u32, tree_index: u64) *const Tree {
            const depth = depthOf(layer);
            assert(tree_index < treesAtDepth(depth));
            assert(self.built);
            return &self.trees[@intCast(treeOffset(depth) + tree_index)];
        }

        pub fn node(self: *const Self, layer: u32, tree_index: u64, height: u32, index: u32) *const [n]u8 {
            assert(index < leaf_count >> @intCast(height));
            return &self.tree(layer, tree_index)[levelOffset(height) + index];
        }

        pub fn root(self: *const Self, layer: u32, tree_index: u64) *const [n]u8 {
            return &self.tree(layer, tree_index)[tree_node_count - 1];
        }

        /// The authentication path of leaf_index from the lowest stored height up.
        pub fn authPath(self: *const Self, layer: u32, tree_index: u64, leaf_index: u32, auth: *[p.hp - lowest_height][n]u8) void {
            assert(leaf_index < leaf_count);
            for (auth, lowest_height..) |*sibling, height| {
                const sibling_index = (leaf_index >> @intCast(height)) ^ 1;
                sibling.* = self.node(layer, tree_index, @intCast(height), sibling_index).*;
            }
        }

        /// The WOTS+ signature, by leaf leaf_index of tree tree_index at
        /// layer, of the root of tree (tree_index 2^h' + leaf_index) below.
        pub fn wotsSignature(self: *const Self, layer: u32, tree_index: u64, leaf_index: u32) *const Wots.Signature {
            if (comptime signature_count == 0) unreachable;
            assert(layer > lowest_layer);
            assert(leaf_index < leaf_count);
            assert(self.built);
            const depth = depthOf(layer);
            assert(tree_index < treesAtDepth(depth));
            return &self.signatures[@intCast(signatureOffset(depth) + (tree_index << @intCast(p.hp)) + leaf_index)];
        }

        /// Whether the cache was built for the key with this PK.seed and PK.root.
        pub fn matches(self: *const Self, pk_seed: *const [n]u8, pk_root: *const [n]u8) bool {
            return self.built and
                std.crypto.timing_safe.eql([n]u8, self.pk_seed, pk_seed.*) and
                std.crypto.timing_safe.eql([n]u8, self.pk_root, pk_root.*);
        }

        pub fn zeroize(self: *Self) void {
            self.built = false;
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.trees[0..]));
            std.crypto.secureZero(u8, std.mem.asBytes(&self.signatures));
        }

        /// Builds the cache for secret_key = SK.seed || SK.prf || PK.seed ||
        /// PK.root with runner (a pool or pool.Serial), hardened.
        pub fn build(self: *Self, runner: anytype, secret_key: *const [p.secretKeyBytes()]u8) BuildError!void {
            return self.buildMode(runner, secret_key, .hardened);
        }

        /// build in mode; unhardened builds no twin trees (an explicit
        /// opt-in, never the default). The top root is checked against
        /// PK.root in both modes.
        pub fn buildMode(self: *Self, runner: anytype, secret_key: *const [p.secretKeyBytes()]u8, comptime mode: hardening.Mode) BuildError!void {
            assert(self.trees.len == tree_count);
            self.built = false;
            self.pk_seed = secret_key[2 * n .. 3 * n].*;
            self.pk_root = secret_key[3 * n .. 4 * n].*;
            var builder: Builder = .{
                .cache = self,
                .context = Hash.init(&self.pk_seed),
                .sk_seed = secret_key[0..n].*,
                .twins = hardening.checks(mode),
                .fault_detected = .init(false),
            };
            defer std.crypto.secureZero(u8, &builder.sk_seed);
            errdefer self.zeroize();
            runner.run(&builder, Builder.treeJob, @intCast(tree_count));
            runner.run(&builder, Builder.signatureJob, @intCast(signature_count));
            if (builder.fault_detected.load(.acquire)) return error.FaultDetected;
            const top_root = &self.trees[0][tree_node_count - 1];
            if (!std.crypto.timing_safe.eql([n]u8, top_root.*, self.pk_root)) return error.KeyInconsistent;
            self.built = true;
        }

        const Builder = struct {
            cache: *Self,
            context: Hash,
            sk_seed: [n]u8,
            twins: bool,
            fault_detected: std.atomic.Value(bool),

            fn treeJob(self: *Builder, job: u32) void {
                assert(job < tree_count);
                var depth: u32 = 0;
                while (job >= treeOffset(depth + 1)) depth += 1;
                assert(depth < cached_layers);
                const tree_index = job - treeOffset(depth);
                const layer = p.d - 1 - depth;
                const nodes = &self.cache.trees[job];
                buildTree(&self.context, &self.sk_seed, layer, tree_index, nodes);
                // The top tree's root is checked against PK.root after the build.
                if (!self.twins or depth == 0) return;
                var twin: Tree = undefined;
                buildTree(&self.context, &self.sk_seed, layer, tree_index, &twin);
                if (!std.mem.eql(u8, std.mem.asBytes(nodes), std.mem.asBytes(&twin))) self.fault_detected.store(true, .release);
            }

            fn signatureJob(self: *Builder, job: u32) void {
                if (comptime signature_count == 0) unreachable;
                assert(job < signature_count);
                var depth: u32 = 0;
                while (job >= signatureOffset(depth + 1)) depth += 1;
                assert(depth + 1 < cached_layers);
                const below = job - signatureOffset(depth);
                const tree_index = below >> @intCast(p.hp);
                const leaf_index: u32 = @intCast(below & leaf_mask);
                const layer = p.d - 1 - depth;
                const message = &self.cache.trees[@intCast(treeOffset(depth + 1) + below)][tree_node_count - 1];
                var address: Address = .{};
                address.setLayerAddress(layer);
                address.setTreeAddress(tree_index);
                address.setTypeAndClear(.wots_hash);
                address.setKeyPairAddress(leaf_index);
                const signature = &self.cache.signatures[job];
                Wots.sign(&self.context, message, &self.sk_seed, &address, signature);
                const nodes = &self.cache.trees[@intCast(treeOffset(depth) + tree_index)];
                if (!self.signatureChains(signature, message, layer, tree_index, leaf_index, nodes)) {
                    self.fault_detected.store(true, .release);
                }
            }

            /// Whether signature chains to the stored node above leaf_index at
            /// the lowest stored height (the leaf itself when every node is stored).
            fn signatureChains(self: *const Builder, signature: *const Wots.Signature, message: *const [n]u8, layer: u32, tree_index: u64, leaf_index: u32, nodes: *const Tree) bool {
                var address: Address = .{};
                address.setLayerAddress(layer);
                address.setTreeAddress(tree_index);
                address.setTypeAndClear(.wots_hash);
                address.setKeyPairAddress(leaf_index);
                var leaf: [n]u8 = undefined;
                Wots.publicKeyFromSignature(&self.context, signature, message, &address, &leaf);
                const subtree_index = leaf_index >> @intCast(lowest_height);
                const stored = &nodes[levelOffset(lowest_height) + subtree_index];
                if (lowest_height == 0) return std.mem.eql(u8, &leaf, stored);
                var tree_address: Address = .{};
                tree_address.setLayerAddress(layer);
                tree_address.setTreeAddress(tree_index);
                var auth: [lowest_height][n]u8 = undefined;
                var subtree_root: [n]u8 = undefined;
                Xmss.subtreeRootAndAuth(lowest_height, &self.context, &self.sk_seed, &tree_address, subtree_index, leaf_index, &auth, &subtree_root);
                var climbed: [n]u8 = undefined;
                var node_address = tree_address;
                node_address.setTypeAndClear(.tree);
                merkle.TreeHash(p, lowest_height, .xmss_node).rootFromAuth(&self.context, &leaf, subtree_index, leaf_index & ((@as(u32, 1) << lowest_height) - 1), &auth, &node_address, &climbed);
                return std.mem.eql(u8, &climbed, stored) and std.mem.eql(u8, &subtree_root, stored);
            }
        };

        /// The stored nodes of the XMSS tree (layer, tree_index): every node
        /// from the tree kernels, or the subtree roots at the lowest stored
        /// height and each level above by H.
        pub fn buildTree(context: *const Hash, sk_seed: *const [n]u8, layer: u32, tree_index: u64, nodes: *Tree) void {
            var tree_address: Address = .{};
            tree_address.setLayerAddress(layer);
            tree_address.setTreeAddress(tree_index);
            if (lowest_height == 0) {
                comptime assert(@sizeOf(Tree) == @sizeOf(Xmss.TreeNodes));
                Xmss.treeNodes(context, sk_seed, &tree_address, nodes);
                return;
            }
            var scratch: [lowest_height][n]u8 = undefined;
            for (nodes[0..subtree_count], 0..) |*subtree_root, subtree_index| {
                Xmss.subtreeRootAndAuth(lowest_height, context, sk_seed, &tree_address, @intCast(subtree_index), null, &scratch, subtree_root);
            }
            var node_address = tree_address;
            node_address.setTypeAndClear(.tree);
            for (lowest_height + 1..p.hp + 1) |height_index| {
                const height: u32 = @intCast(height_index);
                const children = levelOffset(height - 1);
                const parents = levelOffset(height);
                for (0..leaf_count >> @intCast(height)) |node_index| {
                    node_address.setTreeHeight(height);
                    node_address.setTreeIndex(@intCast(node_index));
                    const parent = &nodes[parents + node_index];
                    context.h(&node_address, &nodes[children + 2 * node_index], &nodes[children + 2 * node_index + 1], parent);
                    fault.inject(.xmss_node, parent);
                }
            }
        }
    };
}
