//! XMSS and FORS (sub)trees on lane_count Keccak states: leaves lanes at a time (WOTS+ chains
//! of lanes key pairs in lockstep, or FORS PRF then F), then each Merkle level lanes parents at
//! a time from transposed children, with the authentication path read out of the levels.
//!
//! A subtree of height up to subtree_height_max keeps its leaves as one transposed level; a
//! taller one is built from subtrees of that height whose roots form the lower level of the rest.
//! The k FORS trees of a signature climb alone only until a level fits one chunk; the levels
//! above are reduced across the trees (forsTrees), in full chunks but for each level's last.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../../../fault.zig");
const Params = @import("../../params.zig").Params;
const address_mod = @import("../../address.zig");
const Address = address_mod.Address;
const hash_mod = @import("../../hash.zig");
const tweak = @import("tweak.zig");
const chain_mod = @import("chain.zig");

pub const subtree_height_max = 9;

pub const Kind = enum { xmss, fors };

pub fn Trees(comptime p: Params, comptime lane_count: usize) type {
    comptime assert(p.family == .shake);
    return struct {
        pub const n = p.n;
        pub const lanes = lane_count;
        const T = tweak.Tweak(lane_count, n);
        const Chains = chain_mod.Chains(lane_count, n);
        const Index = T.Index;
        const Value = T.Value;
        const Hash = hash_mod.Hash(p);
        const len = p.len();
        const w = p.w();
        const zero_index: Index = @splat(0);

        pub const Context = struct {
            seed: T.Seed,
            sk_seed: Value,

            pub fn init(hash: *const Hash, sk_seed: *const [n]u8) Context {
                return .{ .seed = T.seedOf(&hash.pk_seed), .sk_seed = T.splatBytes(sk_seed) };
            }
        };

        /// The WOTS+ signature of the signed leaf, read from its chains as they pass lengths.
        pub const Capture = struct {
            lengths: *const [len]u32,
            signature: *[len][n]u8,
        };

        fn chunksFor(comptime count: u32) u32 {
            return @max(1, count / lanes);
        }

        inline fn injectLanes(comptime point: fault.Point, value: *Value, valid: usize) void {
            if (comptime !fault.enabled) return;
            for (0..valid) |lane| {
                var bytes: [n]u8 = undefined;
                T.laneBytes(value, lane, &bytes);
                fault.inject(point, &bytes);
                T.setLaneBytes(value, lane, &bytes);
            }
        }

        /// Steps before the captured value of chain: its signature length when capturing.
        fn splitSteps(capture: ?Capture, chain: usize) u32 {
            const target = capture orelse return 0;
            assert(target.lengths[chain] < w);
            return target.lengths[chain];
        }

        fn captureLane(capture: ?Capture, lane: usize, chain: usize, steps: u32, value: *const Value) void {
            const target = capture orelse return;
            if (target.lengths[chain] != steps) return;
            T.laneBytes(value, lane, &target.signature[chain]);
        }

        /// WOTS+ public keys of key pairs first .. first + lanes of the tree at tree_address.
        fn wotsLeaves(context: *const Context, tree_address: *const Address, first: u32, valid: usize, capture: ?Capture, capture_lane: usize) Value {
            var prf_uniform = T.uniformOf(tree_address);
            prf_uniform.type = .wots_prf;
            var hash_uniform = prf_uniform;
            hash_uniform.type = .wots_hash;
            const key_pairs = T.iota(first);
            var ends: [len]Value = undefined;
            for (&ends, 0..) |*end, chain| {
                const chains: Index = @splat(@intCast(chain));
                const prf_address = T.addressWords(prf_uniform, key_pairs, chains, zero_index);
                var value = T.single(T.value_words, &context.seed, &prf_address, &context.sk_seed);
                const address = T.addressWords(hash_uniform, key_pairs, chains, zero_index);
                const split = splitSteps(capture, chain);
                Chains.chain(&context.seed, &address, 0, split, &value, valid, true);
                captureLane(capture, capture_lane, chain, split, &value);
                Chains.chain(&context.seed, &address, split, w - 1 - split, &value, valid, true);
                end.* = value;
            }
            var uniform = T.uniformOf(tree_address);
            uniform.type = .wots_pk;
            const pk_address = T.addressWords(uniform, key_pairs, zero_index, zero_index);
            var leaf = T.multiBlock(len * T.value_words, &context.seed, &pk_address, @ptrCast(&ends));
            injectLanes(.wots_public_key, &leaf, valid);
            return leaf;
        }

        /// FORS leaves F(PRF(index)) of global indices first .. first + lanes.
        fn forsLeaves(context: *const Context, fors_address: *const Address, first: u32, valid: usize) Value {
            const key_pairs: Index = @splat(fors_address.key_pair);
            const indices = T.iota(first);
            var prf_uniform = T.uniformOf(fors_address);
            prf_uniform.type = .fors_prf;
            const prf_address = T.addressWords(prf_uniform, key_pairs, zero_index, indices);
            var secret = T.single(T.value_words, &context.seed, &prf_address, &context.sk_seed);
            injectLanes(.fors_secret, &secret, valid);
            var leaf_uniform = prf_uniform;
            leaf_uniform.type = .fors_tree;
            const leaf_address = T.addressWords(leaf_uniform, key_pairs, zero_index, indices);
            var leaf = T.single(T.value_words, &context.seed, &leaf_address, &secret);
            injectLanes(.fors_node, &leaf, valid);
            return leaf;
        }

        fn deinterleave(comptime odd: bool) [lanes]i32 {
            var mask: [lanes]i32 = undefined;
            for (&mask, 0..) |*index, lane| {
                const source = 2 * lane + @intFromBool(odd);
                index.* = if (source < lanes) @intCast(source) else ~@as(i32, @intCast(source - lanes));
            }
            return mask;
        }

        const even_mask = deinterleave(false);
        const odd_mask = deinterleave(true);

        /// The parents of children pairs (2j, 2j + 1) of left_chunk then right_chunk.
        fn parents(context: *const Context, node_address: *const Address, height: u32, first_index: u32, left_chunk: *const Value, right_chunk: *const Value) Value {
            var input: [2 * T.value_words]T.Word = undefined;
            inline for (0..T.value_words) |index| {
                input[index] = @shuffle(u64, left_chunk[index], right_chunk[index], even_mask);
                input[T.value_words + index] = @shuffle(u64, left_chunk[index], right_chunk[index], odd_mask);
            }
            const address = T.addressWords(T.uniformOf(node_address), @splat(node_address.key_pair), @splat(height), T.iota(first_index));
            return T.single(2 * T.value_words, &context.seed, &address, &input);
        }

        /// Where reduce leaves the top of a subtree: its root, or the block of the level where
        /// its nodes first fit one chunk (FORS trees climb together from there).
        const Top = union(enum) { root: *[n]u8, block: *Value };

        /// Reduces count nodes at base_height of the subtree of height top_height and index
        /// tree_offset (among subtrees of that height) to its root, or to the level of at most
        /// lanes nodes for a block, filling auth from base_height up when target (the leaf's
        /// ancestor at base_height) is given.
        fn reduce(
            comptime point: fault.Point,
            context: *const Context,
            node_address: *const Address,
            nodes: []Value,
            count: u32,
            base_height: u32,
            top_height: u32,
            tree_offset: u32,
            target: ?u32,
            auth: [][n]u8,
            nodes_out: ?[][n]u8,
            top: Top,
        ) void {
            assert(std.math.isPowerOfTwo(count));
            if (nodes_out) |out| assert(out.len == 2 * count - 1);
            if (top == .block) assert(nodes_out == null);
            var out_offset: usize = 0;
            assert(base_height + std.math.log2_int(u32, count) == top_height);
            assert(nodes.len == @max(1, count / lanes));
            const stop_count: u32 = switch (top) {
                .root => 1,
                .block => @min(lanes, count),
            };
            var level_count = count;
            var height = base_height;
            while (level_count > stop_count) : ({
                level_count /= 2;
                height += 1;
            }) {
                if (target) |leaf| {
                    const sibling = (leaf >> @intCast(height - base_height)) ^ 1;
                    T.laneBytes(&nodes[sibling / lanes], sibling % lanes, &auth[height - base_height]);
                }
                if (nodes_out) |out| {
                    storeLevel(nodes, level_count, out[out_offset..][0..level_count]);
                    out_offset += level_count;
                }
                const first_index = tree_offset << @intCast(top_height - height - 1);
                parentLevel(point, context, node_address, nodes, level_count, height, first_index);
            }
            assert(height + std.math.log2_int(u32, stop_count) == top_height);
            switch (top) {
                .block => |block| block.* = nodes[0],
                .root => |root| {
                    T.laneBytes(&nodes[0], 0, root);
                    if (nodes_out) |out| {
                        assert(out_offset == out.len - 1);
                        out[out_offset] = root.*;
                    }
                },
            }
        }

        /// The level_count / 2 parents at height + 1 of a level of level_count nodes at height
        /// (index first_index * 2 first), in place: parent chunk c from child chunks 2c and
        /// 2c + 1, or from 2c alone when the level ends inside it.
        fn parentLevel(comptime point: fault.Point, context: *const Context, node_address: *const Address, nodes: []Value, level_count: u32, height: u32, first_index: u32) void {
            assert(level_count >= 2);
            assert(level_count % 2 == 0);
            const child_chunks = (level_count + lanes - 1) / lanes;
            assert(nodes.len >= child_chunks);
            const parent_count = level_count / 2;
            for (0..(parent_count + lanes - 1) / lanes) |chunk| {
                const valid = @min(lanes, parent_count - chunk * lanes);
                const right = @min(2 * chunk + 1, child_chunks - 1);
                const chunk_first = first_index + @as(u32, @intCast(chunk * lanes));
                var parent = parents(context, node_address, height + 1, chunk_first, &nodes[2 * chunk], &nodes[right]);
                injectLanes(point, &parent, valid);
                nodes[chunk] = parent;
            }
        }

        fn storeLevel(nodes: []const Value, count: u32, out: [][n]u8) void {
            assert(out.len == count);
            for (out, 0..) |*node, index| T.laneBytes(&nodes[index / lanes], index % lanes, node);
        }

        fn leafChunk(comptime kind: Kind, context: *const Context, address: *const Address, first: u32, valid: usize, capture: ?Capture, capture_lane: usize) Value {
            return switch (kind) {
                .xmss => wotsLeaves(context, address, first, valid, capture, capture_lane),
                .fors => forsLeaves(context, address, first, valid),
            };
        }

        /// Root of the subtree of height (index tree_offset among subtrees of that height) and,
        /// when target (leaf within the subtree) is given, its authentication path and the
        /// capture of its WOTS+ signature. Leaf and node indices are global as in FIPS 205.
        pub fn subtree(
            comptime kind: Kind,
            comptime height: u32,
            context: *const Context,
            address: *const Address,
            tree_offset: u32,
            target: ?u32,
            auth: *[height][n]u8,
            capture: ?Capture,
            root: *[n]u8,
        ) void {
            if (target) |leaf| assert(leaf < @as(u32, 1) << height);
            if (height > subtree_height_max) return subtreeSplit(kind, height, context, address, tree_offset, target, auth, capture, .{ .root = root });
            subtreeLevels(kind, height, context, address, tree_offset, target, auth, capture, null, .{ .root = root });
        }

        /// Every node of the XMSS tree at tree_address, level-major: the leaves, then each
        /// height in turn, the root last.
        pub fn treeNodes(comptime height: u32, context: *const Context, tree_address: *const Address, nodes: *[2 * (1 << height) - 1][n]u8) void {
            comptime assert(height <= subtree_height_max);
            var auth: [height][n]u8 = undefined;
            var root: [n]u8 = undefined;
            subtreeLevels(.xmss, height, context, tree_address, 0, null, &auth, null, nodes, .{ .root = &root });
            assert(std.mem.eql(u8, &root, &nodes[nodes.len - 1]));
        }

        /// The level of a FORS (sub)tree of height where forsBlock stops: the lowest whose nodes
        /// fit one chunk, counting a taller tree from the roots of its subtree_height_max parts.
        pub fn forsBlockHeight(comptime height: u32) u32 {
            const base: u32 = if (height > subtree_height_max) subtree_height_max else 0;
            return height - std.math.log2_int(u32, @min(lanes, @as(u32, 1) << @intCast(height - base)));
        }

        /// The nodes at forsBlockHeight(height) of the FORS subtree of height (index tree_offset
        /// among subtrees of that height), in the lanes of block, and the authentication path
        /// below that height when target (leaf within the subtree) is given.
        pub fn forsBlock(comptime height: u32, context: *const Context, fors_address: *const Address, tree_offset: u32, target: ?u32, auth: *[height][n]u8, block: *Value) void {
            assert(fors_address.type == .fors_tree);
            if (target) |leaf| assert(leaf < @as(u32, 1) << height);
            if (height > subtree_height_max) return subtreeSplit(.fors, height, context, fors_address, tree_offset, target, auth, null, .{ .block = block });
            subtreeLevels(.fors, height, context, fors_address, tree_offset, target, auth, null, null, .{ .block = block });
        }

        /// The k FORS trees at fors_address (type FORS_TREE, key pair set): their roots and,
        /// with leaf_indices, each tree's secret and authentication path as fors_sign gives them
        /// (FIPS 205 algorithm 16). TreeSignature has the fields secret: [n]u8 and auth:
        /// [a][n]u8. Each tree climbs alone until its level fits one chunk; from there the k
        /// levels lie side by side as one level of consecutive node indices (tree t's node i at
        /// height j has index t * 2^(a - j) + i), reduced lanes parents at a time across the trees
        /// instead of in part-empty chunks per tree.
        pub fn forsTrees(
            comptime TreeSignature: type,
            context: *const Context,
            fors_address: *const Address,
            leaf_indices: ?*const [p.k]u32,
            signature: ?*[p.k]TreeSignature,
            roots: *[p.k][n]u8,
        ) void {
            assert(fors_address.type == .fors_tree);
            assert((leaf_indices == null) == (signature == null));
            const height = p.a;
            const block_height = comptime forsBlockHeight(height);
            const block_count: u32 = 1 << (height - block_height);
            var forest: [(p.k * block_count + lanes - 1) / lanes]Value = @splat(@splat(T.zero));
            var scratch: [height][n]u8 = undefined;
            for (0..p.k) |tree| {
                const target: ?u32 = if (leaf_indices) |leaves| leaves[tree] else null;
                const auth = if (signature) |trees| &trees[tree].auth else &scratch;
                var block: Value = undefined;
                forsBlock(height, context, fors_address, @intCast(tree), target, auth, &block);
                if (block_count == lanes) {
                    forest[tree] = block;
                } else for (0..block_count) |lane| {
                    var node: [n]u8 = undefined;
                    T.laneBytes(&block, lane, &node);
                    const flat = tree * block_count + lane;
                    T.setLaneBytes(&forest[flat / lanes], flat % lanes, &node);
                }
            }
            var level_count: u32 = p.k * block_count;
            var tree_nodes: u32 = block_count;
            var level: u32 = block_height;
            while (level < height) : ({
                level_count /= 2;
                tree_nodes /= 2;
                level += 1;
            }) {
                if (leaf_indices) |leaves| for (leaves, signature.?, 0..) |leaf, *tree_signature, tree| {
                    assert(leaf < @as(u32, 1) << height);
                    const flat = tree * tree_nodes + ((leaf >> @intCast(level)) ^ 1);
                    T.laneBytes(&forest[flat / lanes], flat % lanes, &tree_signature.auth[level]);
                };
                parentLevel(.fors_node, context, fors_address, &forest, level_count, level, 0);
            }
            assert(tree_nodes == 1);
            assert(level_count == p.k);
            for (roots, 0..) |*root, tree| T.laneBytes(&forest[tree / lanes], tree % lanes, root);
            if (signature) |trees| forsSecrets(TreeSignature, context, fors_address, leaf_indices.?, trees);
        }

        /// The revealed secrets PRF(t * 2^a + leaf_indices[t]) of the k trees, lanes trees a batch.
        fn forsSecrets(comptime TreeSignature: type, context: *const Context, fors_address: *const Address, leaf_indices: *const [p.k]u32, signature: *[p.k]TreeSignature) void {
            const key_pairs: Index = @splat(fors_address.key_pair);
            var prf_uniform = T.uniformOf(fors_address);
            prf_uniform.type = .fors_prf;
            var first: u32 = 0;
            while (first < p.k) : (first += lanes) {
                const valid = @min(lanes, p.k - first);
                var indices: [lanes]u32 = @splat(0);
                for (indices[0..valid], leaf_indices[first..][0..valid], first..) |*index, leaf, tree| {
                    assert(leaf < @as(u32, 1) << p.a);
                    index.* = (@as(u32, @intCast(tree)) << p.a) + leaf;
                }
                const prf_address = T.addressWords(prf_uniform, key_pairs, zero_index, indices);
                var secret = T.single(T.value_words, &context.seed, &prf_address, &context.sk_seed);
                injectLanes(.fors_secret, &secret, valid);
                for (signature[first..][0..valid], 0..) |*tree_signature, lane| T.laneBytes(&secret, lane, &tree_signature.secret);
            }
        }

        fn subtreeLevels(
            comptime kind: Kind,
            comptime height: u32,
            context: *const Context,
            address: *const Address,
            tree_offset: u32,
            target: ?u32,
            auth: *[height][n]u8,
            capture: ?Capture,
            nodes_out: ?[][n]u8,
            top: Top,
        ) void {
            comptime assert(height <= subtree_height_max);
            const leaf_count: u32 = 1 << height;
            var nodes: [chunksFor(leaf_count)]Value = undefined;
            const valid = @min(lanes, leaf_count);
            for (&nodes, 0..) |*chunk, index| {
                const first_local: u32 = @intCast(index * lanes);
                const in_chunk = if (target) |leaf| leaf / lanes == index else false;
                const chunk_capture = if (in_chunk) capture else null;
                const capture_lane = if (target) |leaf| leaf % lanes else 0;
                chunk.* = leafChunk(kind, context, address, (tree_offset << height) + first_local, valid, chunk_capture, capture_lane);
            }
            var node_address = address.*;
            if (kind == .xmss) node_address.setTypeAndClear(.tree);
            const point: fault.Point = if (kind == .xmss) .xmss_node else .fors_node;
            reduce(point, context, &node_address, &nodes, leaf_count, 0, height, tree_offset, target, auth, nodes_out, top);
        }

        fn subtreeSplit(
            comptime kind: Kind,
            comptime height: u32,
            context: *const Context,
            address: *const Address,
            tree_offset: u32,
            target: ?u32,
            auth: *[height][n]u8,
            capture: ?Capture,
            top: Top,
        ) void {
            comptime assert(height > subtree_height_max);
            const low = subtree_height_max;
            const part_count: u32 = 1 << (height - low);
            var roots: [chunksFor(part_count)]Value = @splat(@splat(T.zero));
            for (0..part_count) |part| {
                const part_index: u32 = @intCast(part);
                const in_part = if (target) |leaf| leaf >> low == part_index else false;
                const part_target: ?u32 = if (in_part) target.? & ((1 << low) - 1) else null;
                var part_root: [n]u8 = undefined;
                subtree(kind, low, context, address, (tree_offset << (height - low)) + part_index, part_target, auth[0..low], capture, &part_root);
                T.setLaneBytes(&roots[part / lanes], part % lanes, &part_root);
            }
            var node_address = address.*;
            if (kind == .xmss) node_address.setTypeAndClear(.tree);
            const point: fault.Point = if (kind == .xmss) .xmss_node else .fors_node;
            const upper_target: ?u32 = if (target) |leaf| leaf >> low else null;
            reduce(point, context, &node_address, &roots, part_count, low, height, tree_offset, upper_target, auth[low..], null, top);
        }
    };
}
