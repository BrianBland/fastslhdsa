//! Job-decomposed signing: after a prepare step (R, H_msg and the indices,
//! done by the caller) one signature is a fixed number of independent jobs.
//!
//! Tree jobs: each fresh hypertree layer's XMSS tree and each FORS tree is
//! split into subtrees; a job computes one subtree root and, when it holds the
//! signing leaf, the low levels of that leaf's authentication path. combine
//! then climbs the few levels above the subtrees, so every layer root and the
//! FORS public key are known; cached layers come from a KeyCache. Hardened,
//! twin jobs compute every fresh root a second time (all but an uncached top
//! layer, which is checked against PK.root) and the FORS public key, and
//! combine compares them before anything signs them. WOTS jobs then sign, at
//! every layer, the root of the layer below (the FORS public key at layer 0).
//! finish checks the cached path up to PK.root.
//!
//! Every job writes only its own slots (subtree roots and its part of the
//! signature), so jobs may run in any order on any thread and the signature
//! is byte-identical to sequential signing. A claimed flag per job asserts
//! that each job runs exactly once.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const xmss_mod = @import("xmss.zig");
const fors_mod = @import("fors.zig");
const hypertree_mod = @import("hypertree.zig");
const cache_mod = @import("cache.zig");
const hardening = @import("hardening.zig");

/// How finely trees split into jobs.
pub const Shape = struct {
    /// XMSS subtree jobs are at most 2^5 leaves: 16 jobs per 128s/192s
    /// layer, enough to balance a few dozen cores; every job still fills
    /// whole multi-buffer leaf batches.
    xmss_subtree_height_max: u32 = 5,
    /// FORS subtree jobs are at most 2^10 leaves (two PRF/F calls per leaf).
    fors_subtree_height_max: u32 = 10,
    /// The last XMSS layers in job order split one level finer (twice the
    /// jobs of half the size), so threads finishing the coarse jobs at
    /// different times still end together instead of waiting on a final
    /// round of whole subtrees.
    xmss_tail_layers: u32 = 1,
    /// Lowest node height a KeyCache stores; null picks
    /// cache.lowestHeightDefault.
    cache_lowest_height: ?u32 = null,
};

pub const Error = error{ FaultDetected, CacheMismatch };

const Copy = enum(u1) { primary, twin };
const copies = 2;

/// Root of the height-h subtree whose nodes are tree_number' = tree_number
/// * 2^(H-h) + subtree at its top, as a node of the full height-H tree; auth
/// gets the path of local_leaf inside the subtree.
fn climb(
    comptime p: Params,
    comptime node_point: fault.Point,
    context: *const hash.Hash(p),
    nodes: [][p.n]u8,
    base_height: u32,
    total_height: u32,
    tree_number: u32,
    leaf_index: u32,
    node_address: *Address,
    auth_upper: ?[][p.n]u8,
    root: *[p.n]u8,
) void {
    assert(std.math.isPowerOfTwo(nodes.len));
    assert(base_height + std.math.log2_int(usize, nodes.len) == total_height);
    var count: u32 = @intCast(nodes.len);
    var height = base_height;
    var position = leaf_index >> @intCast(base_height);
    while (count > 1) {
        if (auth_upper) |auth| auth[height - base_height] = nodes[position ^ 1];
        height += 1;
        count /= 2;
        position >>= 1;
        for (0..count) |pair| {
            const node_index: u32 = @intCast(pair);
            node_address.setTreeHeight(height);
            node_address.setTreeIndex((tree_number << @intCast(total_height - height)) + node_index);
            context.h(node_address, &nodes[2 * pair], &nodes[2 * pair + 1], &nodes[pair]);
            fault.inject(node_point, &nodes[pair]);
        }
    }
    assert(height == total_height);
    assert(position == 0);
    root.* = nodes[0];
}

pub fn Schedule(comptime p: Params, comptime cached_layers: u32, comptime shape: Shape) type {
    comptime assert(cached_layers < p.d);
    comptime assert(shape.xmss_subtree_height_max >= 1);
    comptime assert(shape.fors_subtree_height_max >= 1);
    return struct {
        const Self = @This();
        pub const n = p.n;
        pub const Hash = hash.Hash(p);
        pub const Xmss = xmss_mod.Xmss(p);
        pub const Wots = Xmss.Wots;
        pub const Fors = fors_mod.Fors(p);
        pub const Hypertree = hypertree_mod.Hypertree(p);
        pub const cache_lowest_height = shape.cache_lowest_height orelse cache_mod.lowestHeightDefault(p);
        pub const Cache = if (cached_layers > 0) cache_mod.KeyCache(p, cached_layers, cache_lowest_height) else void;
        pub const CachePointer = if (cached_layers > 0) *const Cache else void;

        /// R || SIG_FORS || SIG_HT.
        pub const Layout = extern struct {
            randomizer: [n]u8,
            fors: Fors.Signature,
            hypertree: Hypertree.Signature,
        };
        comptime {
            assert(@sizeOf(Layout) == p.signatureBytes());
        }

        pub const fresh_layers = p.d - cached_layers;
        pub const xmss_subtree_height = @min(p.hp, shape.xmss_subtree_height_max);
        pub const xmss_subtree_count: u32 = 1 << (p.hp - xmss_subtree_height);
        pub const fors_subtree_height = @min(p.a, shape.fors_subtree_height_max);
        pub const fors_subtree_count: u32 = 1 << (p.a - fors_subtree_height);
        /// Fresh layers whose root has a twin: all, except the top layer when
        /// nothing is cached, whose root is checked against PK.root instead.
        pub const twin_layers = if (cached_layers == 0) fresh_layers - 1 else fresh_layers;
        /// Layer copies (primary layers, then twin layers when hardened) at
        /// the end of the XMSS jobs that split into subtrees one level lower.
        pub const xmss_tail_layers = if (xmss_subtree_height >= 2) @min(shape.xmss_tail_layers, fresh_layers) else 0;
        pub const xmss_tail_height = if (xmss_tail_layers > 0) xmss_subtree_height - 1 else xmss_subtree_height;
        pub const xmss_tail_count: u32 = 1 << (p.hp - xmss_tail_height);
        /// Extra jobs from splitting the tail layers.
        pub const xmss_tail_extra = xmss_tail_layers * (xmss_tail_count - xmss_subtree_count);
        pub const xmss_job_count = fresh_layers * xmss_subtree_count + xmss_tail_extra;
        pub const xmss_twin_job_count = twin_layers * xmss_subtree_count;
        pub const fors_job_count = p.k * fors_subtree_count;
        /// One job per cached layer recomputes the signing leaf's subtree
        /// below the lowest stored height.
        pub const cached_subtree_job_count = if (cached_layers > 0 and cache_lowest_height > 0) cached_layers else 0;
        pub const tree_job_count_max = xmss_job_count + xmss_twin_job_count + cached_subtree_job_count + copies * fors_job_count;
        /// Fresh WOTS signatures: every layer, or the fresh layers plus the
        /// lowest cached layer, which signs the top fresh root.
        pub const wots_job_count = if (cached_layers == 0) p.d else fresh_layers + 1;
        const leaf_mask: u64 = Xmss.leaf_count - 1;

        /// What the caller derived from M' in the prepare step.
        pub const Request = struct {
            sk_seed: *const [n]u8,
            pk_seed: *const [n]u8,
            pk_root: *const [n]u8,
            md: *const [Fors.message_bytes]u8,
            tree_index: u64,
            leaf_index: u32,
        };

        pub const Phase = enum { idle, trees, wots };

        phase: Phase = .idle,
        mode: hardening.Mode,
        /// Permutes the order jobs are handed out in (simulation hook); null
        /// keeps index order. The signature does not depend on it.
        order_seed: ?u64,
        context: Hash,
        sk_seed: [n]u8,
        pk_root: [n]u8,
        layout: *Layout,
        cache: CachePointer,
        fors_address: Address,
        fors_leaf_indices: [p.k]u32,
        layer_tree: [p.d]u64,
        layer_leaf: [p.d]u32,
        xmss_subtree_roots: [copies][fresh_layers][xmss_tail_count][n]u8,
        fors_subtree_roots: [copies][p.k][fors_subtree_count][n]u8,
        layer_roots: [p.d][n]u8,
        cached_subtree_roots: [cached_subtree_job_count][n]u8,
        fors_public_key: [n]u8,
        tree_job_count: u32,
        tree_order: [tree_job_count_max]u32,
        wots_order: [wots_job_count]u32,
        tree_claimed: [tree_job_count_max]std.atomic.Value(bool),
        wots_claimed: [wots_job_count]std.atomic.Value(bool),

        pub const init: Self = .{
            .mode = .hardened,
            .order_seed = null,
            .context = undefined,
            .sk_seed = undefined,
            .pk_root = undefined,
            .layout = undefined,
            .cache = undefined,
            .fors_address = undefined,
            .fors_leaf_indices = undefined,
            .layer_tree = undefined,
            .layer_leaf = undefined,
            .xmss_subtree_roots = undefined,
            .fors_subtree_roots = undefined,
            .layer_roots = undefined,
            .cached_subtree_roots = undefined,
            .fors_public_key = undefined,
            .tree_job_count = 0,
            .tree_order = undefined,
            .wots_order = undefined,
            .tree_claimed = undefined,
            .wots_claimed = undefined,
        };

        /// Runs all jobs of one hardened signature on runner (a pool or
        /// pool.Serial). layout.randomizer is the caller's; everything else
        /// is written here.
        pub fn sign(self: *Self, runner: anytype, request: *const Request, cache: CachePointer, layout: *Layout) Error!void {
            return self.signMode(runner, request, cache, layout, .hardened);
        }

        pub fn signMode(self: *Self, runner: anytype, request: *const Request, cache: CachePointer, layout: *Layout, comptime mode: hardening.Mode) Error!void {
            self.begin(request, cache, mode, layout);
            errdefer self.reset();
            runner.run(self, runTreeSlot, self.tree_job_count);
            try self.combine();
            runner.run(self, runWotsSlot, wots_job_count);
            try self.finish();
            assert(self.phase == .idle);
        }

        fn begin(self: *Self, request: *const Request, cache: CachePointer, mode: hardening.Mode, layout: *Layout) void {
            assert(self.phase == .idle);
            assert(Hypertree.tree_index_bits == 64 or request.tree_index >> @intCast(Hypertree.tree_index_bits) == 0);
            assert(request.leaf_index < Xmss.leaf_count);
            self.mode = mode;
            self.context = Hash.init(request.pk_seed);
            self.sk_seed = request.sk_seed.*;
            self.pk_root = request.pk_root.*;
            self.layout = layout;
            self.cache = cache;
            self.fors_address = .{};
            self.fors_address.setTreeAddress(request.tree_index);
            self.fors_address.setTypeAndClear(.fors_tree);
            self.fors_address.setKeyPairAddress(request.leaf_index);
            Fors.indices(request.md, &self.fors_leaf_indices);
            self.splitLayers(request.tree_index, request.leaf_index);
            self.tree_job_count = if (self.twins()) tree_job_count_max else xmss_job_count + cached_subtree_job_count + fors_job_count;
            assert(self.tree_job_count <= tree_job_count_max);
            for (self.tree_order[0..self.tree_job_count], 0..) |*slot, job| slot.* = @intCast(job);
            for (&self.wots_order, 0..) |*slot, job| slot.* = @intCast(job);
            if (self.order_seed) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                prng.random().shuffle(u32, self.tree_order[0..self.tree_job_count]);
                prng.random().shuffle(u32, &self.wots_order);
            }
            if (comptime std.debug.runtime_safety) {
                for (&self.tree_claimed) |*claimed| claimed.* = .init(false);
                for (&self.wots_claimed) |*claimed| claimed.* = .init(false);
            }
            self.phase = .trees;
        }

        fn splitLayers(self: *Self, tree_index: u64, leaf_index: u32) void {
            var layer_tree = tree_index;
            var layer_leaf = leaf_index;
            for (&self.layer_tree, &self.layer_leaf) |*tree, *leaf| {
                tree.* = layer_tree;
                leaf.* = layer_leaf;
                layer_leaf = @intCast(layer_tree & leaf_mask);
                layer_tree >>= @intCast(p.hp);
            }
            assert(layer_tree == 0);
        }

        /// Whether this signing computes and compares twin roots.
        fn twins(self: *const Self) bool {
            return hardening.checks(self.mode);
        }

        /// Zeroes the secret seed and returns to idle; the state may sign again.
        pub fn reset(self: *Self) void {
            std.crypto.secureZero(u8, &self.sk_seed);
            self.phase = .idle;
        }

        pub fn runTreeSlot(self: *Self, slot: u32) void {
            assert(self.phase == .trees);
            assert(slot < self.tree_job_count);
            const job = self.tree_order[slot];
            if (comptime std.debug.runtime_safety) {
                const claimed_before = self.tree_claimed[job].swap(true, .acq_rel);
                assert(!claimed_before);
            }
            self.runTreeJob(job);
        }

        pub fn runWotsSlot(self: *Self, slot: u32) void {
            assert(self.phase == .wots);
            assert(slot < wots_job_count);
            const layer = self.wots_order[slot];
            if (comptime std.debug.runtime_safety) {
                const claimed_before = self.wots_claimed[layer].swap(true, .acq_rel);
                assert(!claimed_before);
            }
            self.signLayer(layer);
        }

        /// Jobs in index order, largest first: the cached layers' signing
        /// subtrees, XMSS subtrees (primary, then the twin layers' when
        /// hardened, the last xmss_tail_layers of them split finer), then
        /// FORS subtrees (primary, then twin when hardened).
        fn runTreeJob(self: *Self, job_index: u32) void {
            if (job_index < cached_subtree_job_count) return self.cachedSubtree(job_index);
            const job = job_index - cached_subtree_job_count;
            const xmss_end = xmss_job_count + if (self.twins()) xmss_twin_job_count else 0;
            if (job < xmss_end) {
                const coarse_units = self.xmssUnits() - xmss_tail_layers;
                const coarse_jobs = coarse_units * xmss_subtree_count;
                if (job < coarse_jobs) {
                    self.xmssUnitSubtree(job / xmss_subtree_count, job % xmss_subtree_count);
                } else {
                    const index = job - coarse_jobs;
                    self.xmssUnitSubtree(coarse_units + index / xmss_tail_count, index % xmss_tail_count);
                }
            } else {
                const fors_job = job - xmss_end;
                const copy: Copy = @fromBackingInt(@intCast(fors_job / fors_job_count));
                assert(copy == .primary or self.twins());
                const index = fors_job % fors_job_count;
                self.forsSubtree(copy, index / fors_subtree_count, index % fors_subtree_count);
            }
        }

        fn layerAddress(self: *const Self, layer: u32) Address {
            var address: Address = .{};
            address.setLayerAddress(layer);
            address.setTreeAddress(self.layer_tree[layer]);
            return address;
        }

        /// XMSS layer copies in job order: the primary layers, then the twin
        /// layers when hardened.
        fn xmssUnits(self: *const Self) u32 {
            return fresh_layers + if (self.twins()) twin_layers else 0;
        }

        fn unitCopy(unit: u32) Copy {
            return if (unit < fresh_layers) .primary else .twin;
        }

        fn unitLayer(unit: u32) u32 {
            return if (unit < fresh_layers) unit else unit - fresh_layers;
        }

        /// Whether this layer copy is one of the last xmss_tail_layers in job
        /// order, split into subtrees of xmss_tail_height.
        fn isTail(self: *const Self, copy: Copy, layer: u32) bool {
            const unit = if (copy == .primary) layer else fresh_layers + layer;
            return unit + xmss_tail_layers >= self.xmssUnits();
        }

        fn xmssUnitSubtree(self: *Self, unit: u32, subtree: u32) void {
            assert(unit < self.xmssUnits());
            const copy = unitCopy(unit);
            const layer = unitLayer(unit);
            if (self.isTail(copy, layer)) {
                self.xmssSubtree(xmss_tail_height, copy, layer, subtree);
            } else {
                self.xmssSubtree(xmss_subtree_height, copy, layer, subtree);
            }
        }

        fn xmssSubtree(self: *Self, comptime height: u32, copy: Copy, layer: u32, subtree: u32) void {
            assert(layer < fresh_layers);
            assert(copy == .primary or layer < twin_layers);
            assert(subtree < @as(u32, 1) << (p.hp - height));
            const tree_address = self.layerAddress(layer);
            const leaf = self.layer_leaf[layer];
            const signs_leaf = copy == .primary and leaf >> @intCast(height) == subtree;
            var scratch: [height][n]u8 = undefined;
            const auth = if (signs_leaf) self.layout.hypertree[layer].auth[0..height] else &scratch;
            const root = &self.xmss_subtree_roots[@backingInt(copy)][layer][subtree];
            Xmss.subtreeRootAndAuth(height, &self.context, &self.sk_seed, &tree_address, subtree, if (signs_leaf) leaf else null, auth, root);
        }

        /// The low authentication path of the signing leaf in cached layer
        /// fresh_layers + index, from its subtree below the stored nodes.
        fn cachedSubtree(self: *Self, index: u32) void {
            if (comptime cached_subtree_job_count == 0) unreachable;
            assert(index < cached_subtree_job_count);
            const layer = fresh_layers + index;
            const tree_address = self.layerAddress(layer);
            const leaf = self.layer_leaf[layer];
            const auth = self.layout.hypertree[layer].auth[0..cache_lowest_height];
            const subtree = leaf >> @intCast(cache_lowest_height);
            Xmss.subtreeRootAndAuth(cache_lowest_height, &self.context, &self.sk_seed, &tree_address, subtree, leaf, auth, &self.cached_subtree_roots[index]);
        }

        fn forsSubtree(self: *Self, copy: Copy, tree: u32, subtree: u32) void {
            assert(tree < p.k);
            assert(subtree < fors_subtree_count);
            const leaf = self.fors_leaf_indices[tree];
            const signs_leaf = copy == .primary and leaf >> @intCast(fors_subtree_height) == subtree;
            const tree_signature = &self.layout.fors[tree];
            if (signs_leaf) {
                Fors.secret(&self.context, &self.sk_seed, &self.fors_address, tree * Fors.leaf_count + leaf, &tree_signature.secret);
            }
            var scratch: [fors_subtree_height][n]u8 = undefined;
            const auth = if (signs_leaf) tree_signature.auth[0..fors_subtree_height] else &scratch;
            const root = &self.fors_subtree_roots[@backingInt(copy)][tree][subtree];
            Fors.subtreeRootAndAuth(fors_subtree_height, &self.context, &self.sk_seed, &self.fors_address, tree, subtree, if (signs_leaf) leaf else null, auth, root);
        }

        /// After every tree job: FORS public key and the root of every layer,
        /// each compared with its twin when hardened before any is signed.
        fn combine(self: *Self) Error!void {
            assert(self.phase == .trees);
            if (comptime std.debug.runtime_safety) {
                for (self.tree_claimed[0..self.tree_job_count]) |*claimed| assert(claimed.load(.acquire));
            }
            self.forsPublicKey(.primary, &self.fors_public_key);
            for (self.layer_roots[0..fresh_layers], 0..) |*root, layer| self.layerRoot(.primary, @intCast(layer), root);
            if (self.twins()) try self.compareTwins();
            if (cached_layers == 0) {
                if (!std.crypto.timing_safe.eql([n]u8, self.layer_roots[p.d - 1], self.pk_root)) return error.FaultDetected;
            } else {
                try self.copyCachedLayers();
            }
            self.phase = .wots;
        }

        /// The twin FORS public key and twin layer roots, from the twin
        /// jobs' separate subtree roots, against the primary ones.
        fn compareTwins(self: *Self) Error!void {
            var fors_public_key: [n]u8 = undefined;
            self.forsPublicKey(.twin, &fors_public_key);
            if (!std.crypto.timing_safe.eql([n]u8, fors_public_key, self.fors_public_key)) return error.FaultDetected;
            for (self.layer_roots[0..twin_layers], 0..) |*primary, layer| {
                var root: [n]u8 = undefined;
                self.layerRoot(.twin, @intCast(layer), &root);
                if (!std.crypto.timing_safe.eql([n]u8, root, primary.*)) return error.FaultDetected;
            }
        }

        fn forsPublicKey(self: *Self, copy: Copy, public_key: *[n]u8) void {
            var roots: [p.k][n]u8 = undefined;
            for (&roots, 0..) |*root, tree| {
                var nodes = self.fors_subtree_roots[@backingInt(copy)][tree];
                var node_address = self.fors_address;
                const auth_upper: ?[][n]u8 = if (copy == .primary) self.layout.fors[tree].auth[fors_subtree_height..] else null;
                climb(p, .fors_node, &self.context, &nodes, fors_subtree_height, p.a, @intCast(tree), self.fors_leaf_indices[tree], &node_address, auth_upper, root);
            }
            var roots_address = self.fors_address;
            roots_address.setTypeAndClear(.fors_roots);
            roots_address.setKeyPairAddress(self.fors_address.getKeyPairAddress());
            self.context.t(&roots_address, std.mem.asBytes(&roots), public_key);
            fault.inject(.fors_root, public_key);
        }

        fn layerRoot(self: *Self, copy: Copy, layer: u32, root: *[n]u8) void {
            const height: u32 = if (self.isTail(copy, layer)) xmss_tail_height else xmss_subtree_height;
            var nodes = self.xmss_subtree_roots[@backingInt(copy)][layer];
            var node_address = self.layerAddress(layer);
            node_address.setTypeAndClear(.tree);
            const auth_upper: ?[][n]u8 = if (copy == .primary) self.layout.hypertree[layer].auth[height..] else null;
            climb(p, .xmss_node, &self.context, nodes[0 .. @as(u32, 1) << @intCast(p.hp - height)], height, p.hp, 0, self.layer_leaf[layer], &node_address, auth_upper, root);
            fault.inject(.hypertree_root, root);
        }

        /// Authentication paths, roots and the WOTS signatures of the cached
        /// layers above the lowest cached one.
        fn copyCachedLayers(self: *Self) Error!void {
            comptime assert(cached_layers > 0);
            for (fresh_layers..p.d) |layer_index| {
                const layer: u32 = @intCast(layer_index);
                const tree = self.layer_tree[layer];
                const leaf = self.layer_leaf[layer];
                const layer_signature = &self.layout.hypertree[layer];
                const stored_auth = layer_signature.auth[cache_lowest_height..];
                self.cache.authPath(layer, tree, leaf, stored_auth);
                fault.inject(.cache_entry, std.mem.sliceAsBytes(stored_auth));
                if (cache_lowest_height > 0) {
                    const stored = self.cache.node(layer, tree, cache_lowest_height, leaf >> @intCast(cache_lowest_height));
                    const computed = &self.cached_subtree_roots[layer - fresh_layers];
                    if (!std.crypto.timing_safe.eql([n]u8, stored.*, computed.*)) return error.CacheMismatch;
                }
                self.layer_roots[layer] = self.cache.root(layer, tree).*;
                fault.inject(.cache_entry, &self.layer_roots[layer]);
                if (layer > fresh_layers) {
                    layer_signature.wots = self.cache.wotsSignature(layer, tree, leaf).*;
                    fault.inject(.cache_entry, std.mem.asBytes(&layer_signature.wots));
                }
            }
        }

        /// WOTS+ signature at layer of the root below (FORS public key at 0).
        fn signLayer(self: *Self, layer: u32) void {
            assert(layer < wots_job_count);
            const message = if (layer == 0) &self.fors_public_key else &self.layer_roots[layer - 1];
            var address = self.layerAddress(layer);
            address.setTypeAndClear(.wots_hash);
            address.setKeyPairAddress(self.layer_leaf[layer]);
            Wots.sign(&self.context, message, &self.sk_seed, &address, &self.layout.hypertree[layer].wots);
        }

        fn finish(self: *Self) Error!void {
            assert(self.phase == .wots);
            if (comptime std.debug.runtime_safety) {
                for (&self.wots_claimed) |*claimed| assert(claimed.load(.acquire));
            }
            defer self.reset();
            if (cached_layers > 0 and hardening.checks(self.mode)) try self.checkCachedPath();
        }

        /// xmss_pkFromSig from the top fresh root through every cached layer
        /// of the signature, matching each cached root and finally PK.root.
        fn checkCachedPath(self: *const Self) Error!void {
            comptime assert(cached_layers > 0);
            var node = self.layer_roots[fresh_layers - 1];
            for (fresh_layers..p.d) |layer_index| {
                const layer: u32 = @intCast(layer_index);
                const address = self.layerAddress(layer);
                var root: [n]u8 = undefined;
                Xmss.publicKeyFromSignature(&self.context, self.layer_leaf[layer], &self.layout.hypertree[layer], &node, &address, &root);
                if (!std.crypto.timing_safe.eql([n]u8, root, self.layer_roots[layer])) return error.CacheMismatch;
                node = root;
            }
            if (!std.crypto.timing_safe.eql([n]u8, node, self.pk_root)) return error.CacheMismatch;
        }
    };
}
