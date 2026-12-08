//! XMSS and FORS (sub)trees on a hash engine: leaves lanes at a time (WOTS+ chains of
//! lanes key pairs in lockstep, or FORS PRF then F), then each Merkle level lanes parents at a
//! time from transposed children, with the authentication path read out of the levels.
//!
//! A subtree of height up to subtree_height_max keeps its leaves as one transposed level; a
//! taller one is built from subtrees of that height whose roots form the lower level of the rest.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../../fault.zig");
const sha256 = @import("../../sha256.zig");
const sha512 = @import("../../sha512.zig");
const Params = @import("../params.zig").Params;
const address_mod = @import("../address.zig");
const Address = address_mod.Address;
const hash_mod = @import("../hash.zig");
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");
const chain_mod = @import("chain.zig");
const engine512 = @import("engine512.zig");
const tweak512 = @import("tweak512.zig");

pub const subtree_height_max = 9;
const rounds_uniform_wots = chain_mod.rounds_uniform;
/// Also the key pair's low half with the height's high half, and the height's low half with
/// the index's high half, uniform for lanes aligned to the lane count.
const rounds_uniform_node = 5;
const half_bits = 16;
/// 64-bit words of node addresses uniform for lanes aligned to the lane count: layer, tree,
/// type and key pair with the height's high half.
const rounds_uniform_node_sha512 = 2;

pub const Kind = enum { xmss, fors };

pub fn Trees(comptime p: Params, comptime E: type) type {
    comptime assert(p.family == .sha2);
    return struct {
        pub const n = p.n;
        pub const lanes = E.lanes;
        pub const Engine = E;
        const T = tweak.Tweak(E, n);
        const Chains = chain_mod.Chains(E, n);
        const Word = T.Word;
        const Value = T.Value;
        const Hash = hash_mod.Hash(p);
        /// Category 1 computes H and T with SHA-256 too; categories 3 and 5 use SHA-512 there,
        /// on the SHA-512 engine paired with E over the same lanes.
        const tree_hash_sha256 = p.category == 1;
        const X = if (tree_hash_sha256) void else tweak512.Tweak512(E, engine512.Paired(E), n);
        const len = p.len();
        const w = p.w();
        const zero: Word = @splat(0);
        /// Narrower SHA-256 engines for small batches (small -f trees and upper Merkle levels)
        /// when the primary engine runs 32 lanes (two 512-bit registers per word).
        const has_narrow_sha256 = tree_hash_sha256 and lanes == 32;
        const NarrowE = if (has_narrow_sha256) engine.Transposed(16) else void;
        const NarrowT = if (has_narrow_sha256) tweak.Tweak(NarrowE, n) else void;
        const has_sha_ni_8 = has_narrow_sha256 and sha256.backend.hardware_allowed and sha256.x86.enabled_comptime;
        const ShaNi8E = if (has_sha_ni_8) engine.Streams(sha256.x86, 8) else void;
        const ShaNi8T = if (has_sha_ni_8) tweak.Tweak(ShaNi8E, n) else void;
        const has_narrow_sha512 = !tree_hash_sha256 and lanes == 32;
        const Narrow512_8 = if (has_narrow_sha512) tweak512.Tweak512(engine.Transposed(8), engine512.Grouped(8, 8), n) else void;
        const Narrow512_16 = if (has_narrow_sha512) tweak512.Tweak512(engine.Transposed(16), engine512.Grouped(16, 16), n) else void;
        const use_scalar_small_parents = tree_hash_sha256 and sha256.backend.hardware_allowed and sha256.x86.enabled_comptime;

        pub const Context = struct {
            hash: *const Hash,
            sk_seed: Value,

            pub fn init(hash: *const Hash, sk_seed: *const [n]u8) Context {
                return .{ .hash = hash, .sk_seed = T.splatBytes(sk_seed) };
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

        /// The rounds prefix of the uniform leading words, recomputed only when they change.
        fn PrefixCacheOf(comptime Prefix: type, comptime State: type, comptime UniformWord: type) type {
            return struct {
                const Cache = @This();
                prefix: Prefix,
                valid: bool = false,

                fn get(cache: *Cache, midstate: *const State, comptime count: usize, words: *const [count]UniformWord) *const Prefix {
                    if (!cache.valid or !std.mem.eql(UniformWord, cache.prefix.words[0..count], words)) {
                        cache.prefix = Prefix.init(midstate, words);
                        cache.valid = true;
                    }
                    assert(cache.prefix.rounds_done == count);
                    return &cache.prefix;
                }
            };
        }

        const PrefixCache = PrefixCacheOf(engine.RoundsPrefix, sha256.State, u32);
        /// The prefix cache of H: SHA-256 for category 1, SHA-512 otherwise.
        const NodePrefixCache = if (tree_hash_sha256) PrefixCache else PrefixCacheOf(engine512.RoundsPrefix, sha512.State, u64);

        fn midstateOf(context: *const Context) *const sha256.State {
            return &context.hash.midstate_sha256;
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

        /// Word 4 of node and FORS addresses is uniform over the valid lanes of an aligned
        /// batch; the rest compute garbage, so the word is that of lane 0 everywhere.
        fn alignUniformWord(address: *T.AddressWords, valid: usize) void {
            const word = T.laneWord(address[4], 0);
            for (1..valid) |lane| assert(T.laneWord(address[4], lane) == word);
            address[4] = @splat(word);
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

        /// WOTS+ public keys of the valid key pairs first .. first + valid when they are fewer
        /// than the lanes: their valid * len chains run as flat jobs (key pair major) across
        /// the lanes, and the chain ends are regrouped one key pair per lane for T_len.
        fn wotsLeavesFlat(context: *const Context, tree_address: *const Address, first: u32, valid: usize, capture: ?Capture, capture_lane: usize) Value {
            assert(valid >= 1);
            assert(valid < lanes);
            assert(capture_lane < valid);
            if (comptime lanes == 32) {
                if (valid <= 8) return wotsLeavesFlatWidth(8, context, tree_address, first, valid, capture, capture_lane);
                if (valid <= 16) return wotsLeavesFlatWidth(16, context, tree_address, first, valid, capture, capture_lane);
            }
            return wotsLeavesFlatWidth(lanes, context, tree_address, first, valid, capture, capture_lane);
        }

        /// Flat WOTS+ leaves storing endpoints into an end_lanes-wide buffer (fitting L1d and
        /// feeding T_len directly at end_lanes width without widening/narrowing).
        fn wotsLeavesFlatWidth(comptime end_lanes: usize, context: *const Context, tree_address: *const Address, first: u32, valid: usize, capture: ?Capture, capture_lane: usize) Value {
            comptime assert(end_lanes <= lanes);
            assert(valid <= end_lanes);
            var prf_uniform = T.uniformOf(tree_address);
            prf_uniform.type = .wots_prf;
            var hash_uniform = prf_uniform;
            hash_uniform.type = .wots_hash;
            const first_words = T.addressWords(prf_uniform, @splat(first), zero, zero);
            const prf_prefix = engine.RoundsPrefix.init(midstateOf(context), &T.uniformWords(rounds_uniform_wots, &first_words));
            const hash_first_words = T.addressWords(hash_uniform, @splat(first), zero, zero);
            const hash_prefix = engine.RoundsPrefix.init(midstateOf(context), &T.uniformWords(rounds_uniform_wots, &hash_first_words));
            const jobs_count: u32 = @intCast(valid * len);
            var ends: [len][T.value_words]@Vector(end_lanes, u32) = undefined;
            // Lane words of ends written in place: a read-modify-write of whole vectors per
            // lane stalls on store forwarding.
            const end_words: *[len][T.value_words][end_lanes]u32 = @ptrCast(&ends);
            var job_first: u32 = 0;
            var kp: u32 = first;
            var ch: u32 = 0;
            while (job_first < jobs_count) : (job_first += lanes) {
                const batch_valid = @min(lanes, jobs_count - job_first);
                var key_pair_lanes: [lanes]u32 = @splat(first);
                var chain_lanes: [lanes]u32 = @splat(0);
                for (0..batch_valid) |lane| {
                    key_pair_lanes[lane] = kp;
                    chain_lanes[lane] = ch;
                    ch += 1;
                    if (ch == len) {
                        ch = 0;
                        kp += 1;
                    }
                }
                const prf_address = T.addressWords(prf_uniform, key_pair_lanes, chain_lanes, zero);
                var value = context.sk_seed;
                Chains.chain(&prf_prefix, &prf_address, 0, 1, &value, batch_valid, false);
                const address = T.addressWords(hash_uniform, key_pair_lanes, chain_lanes, zero);
                const capture_first = first + @as(u32, @intCast(capture_lane));
                const captures = capture != null and std.mem.indexOfScalar(u32, key_pair_lanes[0..batch_valid], capture_first) != null;
                if (captures) {
                    captureFlat(capture.?, &key_pair_lanes, &chain_lanes, capture_first, batch_valid, 0, &value);
                    for (0..w - 1) |step| {
                        Chains.chain(&hash_prefix, &address, @intCast(step), 1, &value, batch_valid, true);
                        captureFlat(capture.?, &key_pair_lanes, &chain_lanes, capture_first, batch_valid, @intCast(step + 1), &value);
                    }
                } else {
                    Chains.chain(&hash_prefix, &address, 0, w - 1, &value, batch_valid, true);
                }
                var value_words: [T.value_words][lanes]u32 = undefined;
                inline for (0..T.value_words) |index| value_words[index] = value[index];
                for (0..batch_valid) |lane| {
                    const key_pair_lane = key_pair_lanes[lane] - first;
                    assert(key_pair_lane < valid);
                    inline for (0..T.value_words) |index| {
                        end_words[chain_lanes[lane]][index][key_pair_lane] = value_words[index][lane];
                    }
                }
            }
            var leaf = publicKeysWidth(end_lanes, context, tree_address, first, &ends, valid);
            injectLanes(.wots_public_key, &leaf, valid);
            return leaf;
        }

        /// The captured key pair's chains in a flat batch whose value is steps along.
        fn captureFlat(target: Capture, key_pair_lanes: *const [lanes]u32, chain_lanes: *const [lanes]u32, capture_key_pair: u32, batch_valid: usize, steps: u32, value: *const Value) void {
            for (0..batch_valid) |lane| {
                if (key_pair_lanes[lane] != capture_key_pair) continue;
                const chain = chain_lanes[lane];
                assert(target.lengths[chain] < w);
                if (target.lengths[chain] == steps) T.laneBytes(value, lane, &target.signature[chain]);
            }
        }

        /// WOTS+ public keys of key pairs first .. first + lanes of the tree at tree_address.
        fn wotsLeaves(context: *const Context, tree_address: *const Address, first: u32, valid: usize, capture: ?Capture, capture_lane: usize) Value {
            var prf_uniform = T.uniformOf(tree_address);
            prf_uniform.type = .wots_prf;
            var hash_uniform = prf_uniform;
            hash_uniform.type = .wots_hash;
            const key_pairs = T.iota(first);
            const prf_words = T.addressWords(prf_uniform, key_pairs, zero, zero);
            if (Chains.packed_streams) {
                const batch = Chains.Packed.WotsBatch.init(midstateOf(context), &prf_words, &T.addressWords(hash_uniform, key_pairs, zero, zero), &context.sk_seed);
                if (tree_hash_sha256) {
                    var pk_uniform = T.uniformOf(tree_address);
                    pk_uniform.type = .wots_pk;
                    const pk_address = T.addressWords(pk_uniform, key_pairs, zero, zero);
                    const capture_lengths: ?*const [len]u32 = if (capture) |target| target.lengths else null;
                    const capture_sig: ?*[len][n]u8 = if (capture) |target| target.signature else null;
                    var leaf = batch.runPublicKeysSha256(len, w - 1, &pk_address, capture_lengths, capture_lane, capture_sig, valid);
                    injectLanes(.wots_public_key, &leaf, valid);
                    return leaf;
                }
                var ends: [len]Value = undefined;
                if (capture) |target| {
                    for (&ends, 0..) |*end, chain| {
                        assert(target.lengths[chain] < w);
                        batch.runChain(@intCast(chain), w - 1, target.lengths[chain], capture_lane, &target.signature[chain], valid, end);
                    }
                } else {
                    for (&ends, 0..) |*end, chain| {
                        batch.runChain(@intCast(chain), w - 1, null, capture_lane, null, valid, end);
                    }
                }
                var leaf = publicKeys(context, tree_address, key_pairs, &ends, valid);
                injectLanes(.wots_public_key, &leaf, valid);
                return leaf;
            }
            const prf_prefix = engine.RoundsPrefix.init(midstateOf(context), &T.uniformWords(rounds_uniform_wots, &prf_words));
            const hash_words = T.addressWords(hash_uniform, key_pairs, zero, zero);
            const hash_prefix = engine.RoundsPrefix.init(midstateOf(context), &T.uniformWords(rounds_uniform_wots, &hash_words));
            var ends: [len]Value = undefined;
            for (&ends, 0..) |*end, chain| {
                const chains: Word = @splat(@intCast(chain));
                const prf_address = T.addressWords(prf_uniform, key_pairs, chains, zero);
                var value = context.sk_seed;
                Chains.chain(&prf_prefix, &prf_address, 0, 1, &value, valid, false);
                const address = T.addressWords(hash_uniform, key_pairs, chains, zero);
                const split = splitSteps(capture, chain);
                Chains.chain(&hash_prefix, &address, 0, split, &value, valid, true);
                captureLane(capture, capture_lane, chain, split, &value);
                Chains.chain(&hash_prefix, &address, split, w - 1 - split, &value, valid, true);
                end.* = value;
            }
            var leaf = publicKeys(context, tree_address, key_pairs, &ends, valid);
            injectLanes(.wots_public_key, &leaf, valid);
            return leaf;
        }

        fn lowLanesMask(comptime count: usize) [count]i32 {
            var mask: [count]i32 = undefined;
            for (&mask, 0..) |*slot, index| slot.* = @intCast(index);
            return mask;
        }

        fn widenLanesMask(comptime count: usize) [lanes]i32 {
            var mask: [lanes]i32 = undefined;
            for (&mask, 0..) |*slot, index| slot.* = if (index < count) @intCast(index) else ~@as(i32, 0);
            return mask;
        }

        fn widenValue(comptime count: usize, value: *const [T.value_words]@Vector(count, u32)) Value {
            const zero_narrow: @Vector(count, u32) = @splat(0);
            var out: Value = undefined;
            inline for (0..T.value_words) |index| out[index] = @shuffle(u32, value[index], zero_narrow, widenLanesMask(count));
            return out;
        }

        /// T_len of the chain ends of every lane at end_lanes width.
        fn publicKeysWidth(comptime end_lanes: usize, context: *const Context, tree_address: *const Address, first: u32, ends: *const [len][T.value_words]@Vector(end_lanes, u32), valid: usize) Value {
            var uniform = T.uniformOf(tree_address);
            uniform.type = .wots_pk;
            if (comptime end_lanes == 8 and has_sha_ni_8) {
                const narrow_zero: ShaNi8T.Word = @splat(0);
                const narrow_addr = ShaNi8T.addressWords(uniform, ShaNi8T.iota(first), narrow_zero, narrow_zero);
                const out = ShaNi8T.multiBlock(len * T.value_words, midstateOf(context), &narrow_addr, @ptrCast(ends));
                return widenValue(8, &out);
            }
            if (comptime end_lanes == 8 and has_narrow_sha256) {
                var ends16: [len]NarrowT.Value = undefined;
                const zero8: @Vector(8, u32) = @splat(0);
                const pad_mask = comptime blk: {
                    var mask: [16]i32 = undefined;
                    for (&mask, 0..) |*slot, index| slot.* = if (index < 8) @intCast(index) else ~@as(i32, 0);
                    break :blk mask;
                };
                for (&ends16, ends) |*dst, *src| {
                    inline for (0..T.value_words) |index| dst[index] = @shuffle(u32, src[index], zero8, pad_mask);
                }
                const narrow_zero: NarrowT.Word = @splat(0);
                const narrow_addr = NarrowT.addressWords(uniform, NarrowT.iota(first), narrow_zero, narrow_zero);
                const out = NarrowT.multiBlock(len * T.value_words, midstateOf(context), &narrow_addr, @ptrCast(&ends16));
                return widenValue(16, &out);
            }
            if (comptime end_lanes == 16 and has_narrow_sha256) {
                const narrow_zero: NarrowT.Word = @splat(0);
                const narrow_addr = NarrowT.addressWords(uniform, NarrowT.iota(first), narrow_zero, narrow_zero);
                const out = NarrowT.multiBlock(len * T.value_words, midstateOf(context), &narrow_addr, @ptrCast(ends));
                return widenValue(16, &out);
            }
            if (comptime end_lanes == 8 and has_narrow_sha512) {
                const NarrowT8 = tweak.Tweak(engine.Transposed(8), n);
                const narrow_zero: NarrowT8.Word = @splat(0);
                const narrow_addr = NarrowT8.addressWords(uniform, NarrowT8.iota(first), narrow_zero, narrow_zero);
                const out = Narrow512_8.multiBlock(len * T.value_words, &context.hash.midstate_sha512, &narrow_addr, @ptrCast(ends), valid);
                return widenValue(8, &out);
            }
            if (comptime end_lanes == 16 and has_narrow_sha512) {
                const NarrowT16 = tweak.Tweak(engine.Transposed(16), n);
                const narrow_zero: NarrowT16.Word = @splat(0);
                const narrow_addr = NarrowT16.addressWords(uniform, NarrowT16.iota(first), narrow_zero, narrow_zero);
                const out = Narrow512_16.multiBlock(len * T.value_words, &context.hash.midstate_sha512, &narrow_addr, @ptrCast(ends), valid);
                return widenValue(16, &out);
            }
            const address = T.addressWords(uniform, T.iota(first), zero, zero);
            if (tree_hash_sha256) {
                return T.multiBlock(len * T.value_words, midstateOf(context), &address, @ptrCast(ends));
            }
            return X.multiBlock(len * T.value_words, &context.hash.midstate_sha512, &address, @ptrCast(ends), valid);
        }

        /// T_len of the chain ends of every lane.
        fn publicKeys(context: *const Context, tree_address: *const Address, key_pairs: Word, ends: *const [len]Value, valid: usize) Value {
            var uniform = T.uniformOf(tree_address);
            uniform.type = .wots_pk;
            const address = T.addressWords(uniform, key_pairs, zero, zero);
            if (tree_hash_sha256) {
                return T.multiBlock(len * T.value_words, midstateOf(context), &address, @ptrCast(ends));
            }
            return X.multiBlock(len * T.value_words, &context.hash.midstate_sha512, &address, @ptrCast(ends), valid);
        }

        /// FORS leaves F(PRF(index)) of global indices first .. first + lanes.
        fn forsLeaves(context: *const Context, fors_address: *const Address, first: u32, valid: usize, prf_cache: *PrefixCache, leaf_cache: *PrefixCache) Value {
            const key_pairs: Word = @splat(fors_address.key_pair);
            const indices = T.iota(first);
            var prf_uniform = T.uniformOf(fors_address);
            prf_uniform.type = .fors_prf;
            var prf_address = T.addressWords(prf_uniform, key_pairs, zero, indices);
            alignUniformWord(&prf_address, valid);
            const prf_prefix = prf_cache.get(midstateOf(context), rounds_uniform_node, &T.uniformWords(rounds_uniform_node, &prf_address));
            var secret = T.single(T.value_words, rounds_uniform_node, prf_prefix, &prf_address, &context.sk_seed);
            injectLanes(.fors_secret, &secret, valid);
            var leaf_uniform = prf_uniform;
            leaf_uniform.type = .fors_tree;
            var leaf_address = T.addressWords(leaf_uniform, key_pairs, zero, indices);
            alignUniformWord(&leaf_address, valid);
            const leaf_prefix = leaf_cache.get(midstateOf(context), rounds_uniform_node, &T.uniformWords(rounds_uniform_node, &leaf_address));
            var leaf = T.single(T.value_words, rounds_uniform_node, leaf_prefix, &leaf_address, &secret);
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
        fn parents(context: *const Context, node_address: *const Address, height: u32, first_index: u32, valid: usize, left_chunk: *const Value, right_chunk: *const Value, cache: *NodePrefixCache) Value {
            var input: [2 * T.value_words]Word = undefined;
            inline for (0..T.value_words) |index| {
                input[index] = @shuffle(u32, left_chunk[index], right_chunk[index], even_mask);
                input[T.value_words + index] = @shuffle(u32, left_chunk[index], right_chunk[index], odd_mask);
            }
            const indices = T.iota(first_index);
            const uniform = T.uniformOf(node_address);
            var address = T.addressWords(uniform, @splat(node_address.key_pair), @splat(height), indices);
            alignUniformWord(&address, valid);
            if (tree_hash_sha256) {
                const prefix = cache.get(midstateOf(context), rounds_uniform_node, &T.uniformWords(rounds_uniform_node, &address));
                if (comptime has_narrow_sha256) {
                    if (valid <= 16) {
                        var narrow_addr: NarrowT.AddressWords = undefined;
                        inline for (0..tweak.address_words) |index| narrow_addr[index] = @shuffle(u32, address[index], undefined, lowLanesMask(16));
                        var narrow_input: [2 * T.value_words]NarrowT.Word = undefined;
                        inline for (0..2 * T.value_words) |index| narrow_input[index] = @shuffle(u32, input[index], undefined, lowLanesMask(16));
                        const out = NarrowT.single(2 * T.value_words, rounds_uniform_node, prefix, &narrow_addr, &narrow_input);
                        return widenValue(16, &out);
                    }
                }
                return T.single(2 * T.value_words, rounds_uniform_node, prefix, &address, &input);
            }
            const prefix = cache.get(&context.hash.midstate_sha512, rounds_uniform_node_sha512, &X.uniformWords(rounds_uniform_node_sha512, &address));
            return X.single(2 * T.value_words, rounds_uniform_node_sha512, prefix, &address, &input, valid);
        }

        /// Reduces count nodes at base_height of the subtree of height top_height and index
        /// tree_offset (among subtrees of that height) to its root, filling auth from
        /// base_height up when target (the leaf's ancestor at base_height) is given.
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
            root: *[n]u8,
        ) void {
            assert(std.math.isPowerOfTwo(count));
            if (nodes_out) |out| assert(out.len == 2 * count - 1);
            var out_offset: usize = 0;
            assert(base_height + std.math.log2_int(u32, count) == top_height);
            assert(nodes.len == @max(1, count / lanes));
            var cache: NodePrefixCache = .{ .prefix = undefined };
            var level_count = count;
            var height = base_height;
            while (level_count > 1) : ({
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
                const parent_count = level_count / 2;
                const valid = @min(lanes, parent_count);
                const first_index = tree_offset << @intCast(top_height - height - 1);
                const scalar_limit: u32 = if (use_scalar_small_parents) 4 else 1;
                if (parent_count <= scalar_limit and lanes > 1) {
                    var addr = node_address.*;
                    addr.setTreeHeight(height + 1);
                    var parent: Value = @splat(zero);
                    for (0..parent_count) |pair| {
                        var left_bytes: [n]u8 = undefined;
                        var right_bytes: [n]u8 = undefined;
                        T.laneBytes(&nodes[(2 * pair) / lanes], (2 * pair) % lanes, &left_bytes);
                        T.laneBytes(&nodes[(2 * pair + 1) / lanes], (2 * pair + 1) % lanes, &right_bytes);
                        addr.setTreeIndex(first_index + @as(u32, @intCast(pair)));
                        var out_bytes: [n]u8 = undefined;
                        context.hash.h(&addr, &left_bytes, &right_bytes, &out_bytes);
                        fault.inject(point, &out_bytes);
                        T.setLaneBytes(&parent, pair, &out_bytes);
                    }
                    nodes[0] = parent;
                } else {
                    for (0..@max(1, parent_count / lanes)) |chunk| {
                        const paired = level_count >= 2 * lanes;
                        const left = if (paired) 2 * chunk else 0;
                        const right = if (paired) 2 * chunk + 1 else 0;
                        var parent = parents(context, node_address, height + 1, first_index + @as(u32, @intCast(chunk * lanes)), valid, &nodes[left], &nodes[right], &cache);
                        injectLanes(point, &parent, valid);
                        nodes[chunk] = parent;
                    }
                }
            }
            assert(height == top_height);
            T.laneBytes(&nodes[0], 0, root);
            if (nodes_out) |out| {
                assert(out_offset == out.len - 1);
                out[out_offset] = root.*;
            }
        }

        fn storeLevel(nodes: []const Value, count: u32, out: [][n]u8) void {
            assert(out.len == count);
            for (out, 0..) |*node, index| T.laneBytes(&nodes[index / lanes], index % lanes, node);
        }

        fn leafChunk(
            comptime kind: Kind,
            context: *const Context,
            address: *const Address,
            first: u32,
            valid: usize,
            capture: ?Capture,
            capture_lane: usize,
            caches: *[2]PrefixCache,
        ) Value {
            return switch (kind) {
                .xmss => if (valid < lanes)
                    wotsLeavesFlat(context, address, first, valid, capture, capture_lane)
                else
                    wotsLeaves(context, address, first, valid, capture, capture_lane),
                .fors => forsLeaves(context, address, first, valid, &caches[0], &caches[1]),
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
            if (height > subtree_height_max) return subtreeSplit(kind, height, context, address, tree_offset, target, auth, capture, root);
            subtreeLevels(kind, height, context, address, tree_offset, target, auth, capture, null, root);
        }

        /// Every node of the XMSS tree at tree_address, level-major: the leaves, then each
        /// height in turn, the root last.
        pub fn treeNodes(comptime height: u32, context: *const Context, tree_address: *const Address, nodes: *[2 * (1 << height) - 1][n]u8) void {
            comptime assert(height <= subtree_height_max);
            var auth: [height][n]u8 = undefined;
            var root: [n]u8 = undefined;
            subtreeLevels(.xmss, height, context, tree_address, 0, null, &auth, null, nodes, &root);
            assert(std.mem.eql(u8, &root, &nodes[nodes.len - 1]));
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
            root: *[n]u8,
        ) void {
            comptime assert(height <= subtree_height_max);
            const leaf_count: u32 = 1 << height;
            var nodes: [chunksFor(leaf_count)]Value = undefined;
            const valid = @min(lanes, leaf_count);
            if (kind == .fors and Chains.packed_streams) {
                const key_pairs: Word = @splat(address.key_pair);
                var prf_uniform = T.uniformOf(address);
                prf_uniform.type = .fors_prf;
                var leaf_uniform = prf_uniform;
                leaf_uniform.type = .fors_tree;
                const prf_addr = T.addressWords(prf_uniform, key_pairs, zero, zero);
                const leaf_addr = T.addressWords(leaf_uniform, key_pairs, zero, zero);
                const fors_batch = Chains.Packed.ForsBatch.init(midstateOf(context), &prf_addr, &leaf_addr, &context.sk_seed);
                for (&nodes, 0..) |*chunk, index| {
                    const first_local: u32 = @intCast(index * lanes);
                    chunk.* = fors_batch.runLeaves((tree_offset << height) + first_local, valid);
                }
            } else {
                var caches: [2]PrefixCache = @splat(.{ .prefix = undefined });
                for (&nodes, 0..) |*chunk, index| {
                    const first_local: u32 = @intCast(index * lanes);
                    const in_chunk = if (target) |leaf| leaf / lanes == index else false;
                    const chunk_capture = if (in_chunk) capture else null;
                    const capture_lane = if (target) |leaf| leaf % lanes else 0;
                    chunk.* = leafChunk(kind, context, address, (tree_offset << height) + first_local, valid, chunk_capture, capture_lane, &caches);
                }
            }
            var node_address = address.*;
            if (kind == .xmss) node_address.setTypeAndClear(.tree);
            const point: fault.Point = if (kind == .xmss) .xmss_node else .fors_node;
            reduce(point, context, &node_address, &nodes, leaf_count, 0, height, tree_offset, target, auth, nodes_out, root);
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
            root: *[n]u8,
        ) void {
            comptime assert(height > subtree_height_max);
            const low = subtree_height_max;
            const part_count: u32 = 1 << (height - low);
            var roots: [chunksFor(part_count)]Value = @splat(@splat(zero));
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
            reduce(point, context, &node_address, &roots, part_count, low, height, tree_offset, upper_target, auth[low..], null, root);
        }
    };
}
