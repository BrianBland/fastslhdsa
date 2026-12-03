//! Caller-owned cache of the top hypertree layers of one key.
//!
//! KeyCache(p, cached_layers) holds, for each of the top cached_layers
//! layers, every XMSS tree of that layer with all its nodes, and for every
//! leaf of the layers above the lowest cached one the WOTS+ signature of the
//! root of the tree below it. Signing then computes only the fresh layers
//! below, one WOTS+ signature of the top fresh root, and copies the rest.
//!
//! The cache is secret material derived from SK.seed: zeroize it when done.
//! Building checks the top root against PK.root and every cached WOTS+
//! signature against the leaf it must chain to; with redundant (default) it
//! also builds every tree twice and compares, so a fault while building
//! never makes a cached layer sign a wrong root.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const merkle = @import("merkle.zig");
const xmss_mod = @import("xmss.zig");

pub const BuildOptions = struct {
    /// Build every cached tree twice and compare every node.
    redundant: bool = true,
};

pub const BuildError = error{ KeyInconsistent, FaultDetected };

pub fn KeyCache(comptime p: Params, comptime cached_layers: u32) type {
    comptime assert(cached_layers >= 1);
    comptime assert(cached_layers < p.d);
    comptime assert(cached_layers * p.hp < 64);
    return struct {
        const Self = @This();
        pub const n = p.n;
        pub const Hash = hash.Hash(p);
        pub const Xmss = xmss_mod.Xmss(p);
        pub const Wots = Xmss.Wots;
        pub const leaf_count = Xmss.leaf_count;
        /// Nodes of one tree, level by level from the leaves: 2^(h'+1) - 1.
        pub const tree_node_count = 2 * leaf_count - 1;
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

        /// Offset of the first node at height within a Tree.
        fn levelOffset(height: u32) u32 {
            assert(height <= p.hp);
            return 2 * leaf_count - (2 * leaf_count >> @intCast(height));
        }

        pub fn tree(self: *const Self, layer: u32, tree_index: u64) *const Tree {
            const depth = depthOf(layer);
            assert(tree_index < treesAtDepth(depth));
            assert(self.built);
            return &self.trees[@intCast(treeOffset(depth) + tree_index)];
        }

        pub fn root(self: *const Self, layer: u32, tree_index: u64) *const [n]u8 {
            return &self.tree(layer, tree_index)[tree_node_count - 1];
        }

        pub fn authPath(self: *const Self, layer: u32, tree_index: u64, leaf_index: u32, auth: *Xmss.Tree.AuthPath) void {
            assert(leaf_index < leaf_count);
            const nodes = self.tree(layer, tree_index);
            for (auth, 0..) |*sibling, height| {
                const sibling_index = (leaf_index >> @intCast(height)) ^ 1;
                sibling.* = nodes[levelOffset(@intCast(height)) + sibling_index];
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
        /// PK.root with runner (a pool or pool.Serial).
        pub fn build(self: *Self, runner: anytype, secret_key: *const [p.secretKeyBytes()]u8, options: BuildOptions) BuildError!void {
            assert(self.trees.len == tree_count);
            self.built = false;
            self.pk_seed = secret_key[2 * n .. 3 * n].*;
            self.pk_root = secret_key[3 * n .. 4 * n].*;
            var builder: Builder = .{
                .cache = self,
                .context = Hash.init(&self.pk_seed),
                .sk_seed = secret_key[0..n].*,
                .redundant = options.redundant,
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
            redundant: bool,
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
                if (!self.redundant) return;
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
                var public_key: [n]u8 = undefined;
                Wots.publicKeyFromSignature(&self.context, signature, message, &address, &public_key);
                const leaf = &self.cache.trees[@intCast(treeOffset(depth) + tree_index)][leaf_index];
                if (!std.mem.eql(u8, &public_key, leaf)) self.fault_detected.store(true, .release);
            }
        };

        /// Every node of the XMSS tree (layer, tree_index): leaves by batches
        /// from the leaf source, then each level by H.
        pub fn buildTree(context: *const Hash, sk_seed: *const [n]u8, layer: u32, tree_index: u64, nodes: *Tree) void {
            var tree_address: Address = .{};
            tree_address.setLayerAddress(layer);
            tree_address.setTreeAddress(tree_index);
            const source: Xmss.LeafSource = .{ .context = context, .sk_seed = sk_seed, .tree_address = tree_address };
            const batch = @min(leaf_count, merkle.leaf_batch_max);
            var first: u32 = 0;
            while (first < leaf_count) : (first += batch) source.leaves(first, nodes[first..][0..batch]);
            var node_address = tree_address;
            node_address.setTypeAndClear(.tree);
            for (1..p.hp + 1) |height_index| {
                const height: u32 = @intCast(height_index);
                const children = levelOffset(height - 1);
                const parents = levelOffset(height);
                for (0..leaf_count >> @intCast(height)) |node_index| {
                    node_address.setTreeHeight(height);
                    node_address.setTreeIndex(@intCast(node_index));
                    const node = &nodes[parents + node_index];
                    context.h(&node_address, &nodes[children + 2 * node_index], &nodes[children + 2 * node_index + 1], node);
                    fault.inject(.xmss_node, node);
                }
            }
        }
    };
}
