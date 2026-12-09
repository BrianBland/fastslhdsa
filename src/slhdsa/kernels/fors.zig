//! FORS public key recovery (FIPS 205 algorithm 17) with the k trees across the lanes: one
//! batch hashes every tree's leaf, then climbs all their authentication paths level by level.
//! F is SHA-256; H is SHA-256 in category 1 and SHA-512 on the paired engine otherwise.

const std = @import("std");
const assert = std.debug.assert;
const Params = @import("../params.zig").Params;
const Address = @import("../address.zig").Address;
const hash_mod = @import("../hash.zig");
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");
const engine512 = @import("engine512.zig");
const tweak512 = @import("tweak512.zig");
const chain_mod = @import("chain.zig");
const sha512 = @import("../../sha512.zig");

/// ADRSc words uniform across trees: layer, tree, type and key pair with the height's high half.
const rounds_uniform = 4;
/// The same ADRSc bytes as 64-bit words of the SHA-512 block of H.
const rounds_uniform_sha512 = 2;

pub fn Fors(comptime p: Params, comptime E: type) type {
    comptime assert(p.family == .sha2);
    return struct {
        const n = p.n;
        const a = p.a;
        const k = p.k;
        const leaf_count = p.forsLeaves();
        const T = tweak.Tweak(E, n);
        const Word = T.Word;
        const Value = T.Value;
        const lanes = E.lanes;
        const Hash = hash_mod.Hash(p);
        const zero: Word = @splat(0);
        const tree_hash_sha256 = p.category == 1;
        const X = if (tree_hash_sha256) void else tweak512.Tweak512(E, engine512.Paired(E), n);
        const NodePrefix = if (tree_hash_sha256) engine.RoundsPrefix else engine512.RoundsPrefix;
        const Chains = chain_mod.Chains(E, n);
        const W = if (tree_hash_sha256) void else engine512.Paired(E);
        const half_bits = 16;
        const word_bytes = 4;

        const Packed = if (Chains.packed_streams) struct {
            const arch = E.arch;
            const Vector = arch.Vector;
            const P = Chains.Packed;
            const has_high = T.value_words > 4;
            const wide_words = n / 8;
            const h_bits_512: u64 = @as(u64, sha512.block_bytes + 22 + 2 * n) * 8;
            const pad_512: u64 = 0x0000_0000_0000_8000;

            fn readNode512(bytes: *const [n]u8) [wide_words]u64 {
                var out: [wide_words]u64 = undefined;
                inline for (0..wide_words) |i| out[i] = std.mem.readInt(u64, bytes[i * 8 ..][0..8], .big);
                return out;
            }

            fn writeNode512(words: *const [wide_words]u64, out: *[n]u8) void {
                inline for (0..wide_words) |i| std.mem.writeInt(u64, out[i * 8 ..][0..8], words[i], .big);
            }

            fn hBlockWords512(w0: W.arch.Vector, w4: u32, hash_word: u32, left: *const [wide_words]u64, right: *const [wide_words]u64) W.arch.BlockWords {
                const head: u64 = (@as(u64, w4) << 32) | @as(u64, hash_word);
                if (comptime n == 24) {
                    const l0 = left[0];
                    const l1 = left[1];
                    const l2 = left[2];
                    const r0 = right[0];
                    const r1 = right[1];
                    const r2 = right[2];
                    return .{
                        w0,
                        .{ head | (l0 >> 48), (l0 << 16) | (l1 >> 48) },
                        .{ (l1 << 16) | (l2 >> 48), (l2 << 16) | (r0 >> 48) },
                        .{ (r0 << 16) | (r1 >> 48), (r1 << 16) | (r2 >> 48) },
                        .{ (r2 << 16) | pad_512, 0 },
                        .{ 0, 0 },
                        .{ 0, 0 },
                        .{ 0, h_bits_512 },
                    };
                } else {
                    comptime assert(n == 32);
                    const l0 = left[0];
                    const l1 = left[1];
                    const l2 = left[2];
                    const l3 = left[3];
                    const r0 = right[0];
                    const r1 = right[1];
                    const r2 = right[2];
                    const r3 = right[3];
                    return .{
                        w0,
                        .{ head | (l0 >> 48), (l0 << 16) | (l1 >> 48) },
                        .{ (l1 << 16) | (l2 >> 48), (l2 << 16) | (l3 >> 48) },
                        .{ (l3 << 16) | (r0 >> 48), (r0 << 16) | (r1 >> 48) },
                        .{ (r1 << 16) | (r2 >> 48), (r2 << 16) | (r3 >> 48) },
                        .{ (r3 << 16) | pad_512, 0 },
                        .{ 0, 0 },
                        .{ 0, h_bits_512 },
                    };
                }
            }

            fn roots(
                comptime TreeSignature: type,
                context: *const Hash,
                signature: *const [k]TreeSignature,
                leaf_indices: *const [k]u32,
                address: *const Address,
                out: *[k][n]u8,
            ) void {
                assert(address.type == .fors_tree);
                const uniform = T.uniformOf(address);
                const key_pairs: Word = @splat(address.key_pair);
                const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
                const midstate_256 = arch.pack(&context.midstate_sha256);
                const w0_256: Vector = .{ prefix_words[0][0], prefix_words[1][0], prefix_words[2][0], prefix_words[3][0] };
                const q0_256 = arch.quad0(midstate_256, w0_256);

                if (comptime tree_hash_sha256) {
                    var first: u32 = 0;
                    while (first < k) : (first += lanes) {
                        const valid = @min(lanes, k - first);
                        var indices: [lanes]u32 = @splat(0);
                        var words: [lanes]arch.BlockWords = undefined;
                        for (0..valid) |lane| {
                            const leaf = leaf_indices[first + lane];
                            assert(leaf < leaf_count);
                            indices[lane] = leaf;
                            var d0: Vector = undefined;
                            var d1: Vector = @splat(0);
                            P.readDigestBytes(&signature[first + lane].secret, &d0, &d1);
                            const tree_index = ((first + @as(u32, @intCast(lane))) << a) + leaf;
                            words[lane] = P.blockWords(w0_256, tree_index >> half_bits, d0, d1, (tree_index & 0xffff) << half_bits);
                        }
                        var states: [lanes]arch.Packed = undefined;
                        arch.compressStreamsAfterQuad0UniformAllValid(lanes, midstate_256, q0_256, &words, &states, valid);
                        var node: [lanes]Vector = undefined;
                        for (0..valid) |lane| node[lane] = P.digestLow(states[lane]);
                        for (0..a) |level| {
                            const height_hi: u32 = (@as(u32, @intCast(level)) + 1) << half_bits;
                            const shift: u5 = @intCast(level);
                            const parent_shift: u5 = @intCast(a - level - 1);
                            for (0..valid) |lane| {
                                var sib: Vector = undefined;
                                var sib_hi: Vector = @splat(0);
                                P.readDigestBytes(&signature[first + lane].auth[level], &sib, &sib_hi);
                                const is_right = ((indices[lane] >> shift) & 1) == 1;
                                const left = if (is_right) sib else node[lane];
                                const right = if (is_right) node[lane] else sib;
                                const tree_index = ((first + @as(u32, @intCast(lane))) << parent_shift) + (indices[lane] >> (shift + 1));
                                words[lane] = P.hBlockWords256(w0_256, height_hi | (tree_index >> half_bits), left, right, (tree_index & 0xffff) << half_bits);
                            }
                            arch.compressStreamsAfterQuad0UniformAllValid(lanes, midstate_256, q0_256, &words, &states, valid);
                            for (0..valid) |lane| node[lane] = P.digestLow(states[lane]);
                        }
                        for (0..valid) |lane| P.writeDigestBytes(node[lane], @splat(0), &out[first + lane]);
                    }
                    return;
                }

                if (comptime W.is_streams) {
                    const midstate_512 = W.arch.pack(&context.midstate_sha512);
                    const w0_512: W.arch.Vector = .{
                        (@as(u64, w0_256[0]) << 32) | w0_256[1],
                        (@as(u64, w0_256[2]) << 32) | w0_256[3],
                    };
                    const step0_512 = W.arch.step0(midstate_512, w0_512);
                    var first: u32 = 0;
                    while (first < k) : (first += lanes) {
                        const valid = @min(lanes, k - first);
                        var indices: [lanes]u32 = @splat(0);
                        var words_256: [lanes]arch.BlockWords = undefined;
                        for (0..valid) |lane| {
                            const leaf = leaf_indices[first + lane];
                            assert(leaf < leaf_count);
                            indices[lane] = leaf;
                            var d0: Vector = undefined;
                            var d1: Vector = @splat(0);
                            P.readDigestBytes(&signature[first + lane].secret, &d0, &d1);
                            const tree_index = ((first + @as(u32, @intCast(lane))) << a) + leaf;
                            words_256[lane] = P.blockWords(w0_256, tree_index >> half_bits, d0, d1, (tree_index & 0xffff) << half_bits);
                        }
                        var states_256: [lanes]arch.Packed = undefined;
                        arch.compressStreamsAfterQuad0UniformAllValid(lanes, midstate_256, q0_256, &words_256, &states_256, valid);
                        var node: [lanes][wide_words]u64 = undefined;
                        for (0..valid) |lane| {
                            const d0 = P.digestLow(states_256[lane]);
                            const d1 = P.digestHigh(states_256[lane]);
                            node[lane][0] = (@as(u64, d0[0]) << 32) | d0[1];
                            node[lane][1] = (@as(u64, d0[2]) << 32) | d0[3];
                            node[lane][2] = (@as(u64, d1[0]) << 32) | d1[1];
                            if (comptime n == 32) node[lane][3] = (@as(u64, d1[2]) << 32) | d1[3];
                        }
                        var words_512: [lanes]W.arch.BlockWords = undefined;
                        var states_512: [lanes]W.arch.Packed = undefined;
                        for (0..a) |level| {
                            const height_hi: u32 = (@as(u32, @intCast(level)) + 1) << half_bits;
                            const shift: u5 = @intCast(level);
                            const parent_shift: u5 = @intCast(a - level - 1);
                            for (0..valid) |lane| {
                                const sib = readNode512(&signature[first + lane].auth[level]);
                                const is_right = ((indices[lane] >> shift) & 1) == 1;
                                const left = if (is_right) &sib else &node[lane];
                                const right = if (is_right) &node[lane] else &sib;
                                const tree_index = ((first + @as(u32, @intCast(lane))) << parent_shift) + (indices[lane] >> (shift + 1));
                                words_512[lane] = hBlockWords512(w0_512, height_hi | (tree_index >> half_bits), (tree_index & 0xffff) << half_bits, left, right);
                            }
                            W.arch.compressStreamsAfterStep0UniformValid(lanes, midstate_512, step0_512, &words_512, &states_512, valid);
                            for (0..valid) |lane| {
                                node[lane][0] = states_512[lane][0][0];
                                node[lane][1] = states_512[lane][0][1];
                                node[lane][2] = states_512[lane][1][0];
                                if (comptime n == 32) node[lane][3] = states_512[lane][1][1];
                            }
                        }
                        for (0..valid) |lane| writeNode512(&node[lane], &out[first + lane]);
                    }
                    return;
                }

                // x86_64 SHA-NI (packed SHA-256 F) paired with grouped AVX2/AVX-512 SHA-512 H.
                const node_prefix = nodePrefix(context, &prefix_words);
                var first: u32 = 0;
                while (first < k) : (first += lanes) {
                    const valid = @min(lanes, k - first);
                    var indices_array: [lanes]u32 = @splat(0);
                    var words_256: [lanes]arch.BlockWords = undefined;
                    for (0..valid) |lane| {
                        const leaf = leaf_indices[first + lane];
                        assert(leaf < leaf_count);
                        indices_array[lane] = leaf;
                        var d0: Vector = undefined;
                        var d1: Vector = @splat(0);
                        P.readDigestBytes(&signature[first + lane].secret, &d0, &d1);
                        const tree_index = ((first + @as(u32, @intCast(lane))) << a) + leaf;
                        words_256[lane] = P.blockWords(w0_256, tree_index >> half_bits, d0, d1, (tree_index & 0xffff) << half_bits);
                    }
                    var states_256: [lanes]arch.Packed = undefined;
                    arch.compressStreamsAfterQuad0UniformAllValid(lanes, midstate_256, q0_256, &words_256, &states_256, valid);
                    var node: Value = @splat(zero);
                    for (0..valid) |lane| {
                        const d0 = P.digestLow(states_256[lane]);
                        const d1 = P.digestHigh(states_256[lane]);
                        inline for (0..4) |j| {
                            var lane_words: [lanes]u32 = node[j];
                            lane_words[lane] = d0[j];
                            node[j] = lane_words;
                        }
                        inline for (4..T.value_words) |j| {
                            var lane_words: [lanes]u32 = node[j];
                            lane_words[lane] = d1[j - 4];
                            node[j] = lane_words;
                        }
                    }
                    const trees = T.iota(first);
                    const indices: Word = indices_array;
                    for (0..a) |level| {
                        var sibling_rows: [lanes]*const [n]u8 = @splat(&signature[first].auth[level]);
                        for (0..valid) |lane| sibling_rows[lane] = &signature[first + lane].auth[level];
                        const sibling = T.transposeBytes(&sibling_rows);
                        node = parent(&node_prefix, uniform, key_pairs, trees, indices, @intCast(level), &node, &sibling, valid);
                    }
                    for (0..valid) |lane| T.laneBytes(&node, lane, &out[first + lane]);
                }
            }
        } else void;

        fn nodePrefix(context: *const Hash, prefix_words: *const T.AddressWords) NodePrefix {
            if (tree_hash_sha256) return engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds_uniform, prefix_words));
            return engine512.RoundsPrefix.init(&context.midstate_sha512, &X.uniformWords(rounds_uniform_sha512, prefix_words));
        }

        /// The k roots from each tree's secret and authentication path. TreeSignature has the
        /// fields secret: [n]u8 and auth: [a][n]u8; address has type FORS_TREE and the key pair.
        pub fn roots(
            comptime TreeSignature: type,
            context: *const Hash,
            signature: *const [k]TreeSignature,
            leaf_indices: *const [k]u32,
            address: *const Address,
            out: *[k][n]u8,
        ) void {
            assert(address.type == .fors_tree);
            if (Chains.packed_streams) {
                Packed.roots(TreeSignature, context, signature, leaf_indices, address, out);
                return;
            }
            const uniform = T.uniformOf(address);
            const key_pairs: Word = @splat(address.key_pair);
            const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
            const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds_uniform, &prefix_words));
            const node_prefix = nodePrefix(context, &prefix_words);
            var first: u32 = 0;
            while (first < k) : (first += lanes) {
                const valid = @min(lanes, k - first);
                var secret_rows: [lanes]*const [n]u8 = @splat(&signature[first].secret);
                var indices_array: [lanes]u32 = @splat(0);
                for (0..valid) |lane| {
                    secret_rows[lane] = &signature[first + lane].secret;
                    indices_array[lane] = leaf_indices[first + lane];
                    assert(indices_array[lane] < leaf_count);
                }
                const secrets = T.transposeBytes(&secret_rows);
                const trees = T.iota(first);
                const indices: Word = indices_array;
                const leaf_address = T.addressWords(uniform, key_pairs, zero, (trees << @splat(a)) + indices);
                var node = T.single(T.value_words, rounds_uniform, &prefix, &leaf_address, &secrets);
                for (0..a) |level| {
                    var sibling_rows: [lanes]*const [n]u8 = @splat(&signature[first].auth[level]);
                    for (0..valid) |lane| sibling_rows[lane] = &signature[first + lane].auth[level];
                    const sibling = T.transposeBytes(&sibling_rows);
                    node = parent(&node_prefix, uniform, key_pairs, trees, indices, @intCast(level), &node, &sibling, valid);
                }
                for (0..valid) |lane| T.laneBytes(&node, lane, &out[first + lane]);
            }
        }

        fn parent(prefix: *const NodePrefix, uniform: T.Uniform, key_pairs: Word, trees: Word, indices: Word, level: u5, node: *const Value, sibling: *const Value, valid: usize) Value {
            const one: Word = @splat(1);
            const is_right = ((indices >> @splat(level)) & one) == one;
            var input: [2 * T.value_words]Word = undefined;
            inline for (0..T.value_words) |index| {
                input[index] = @select(u32, is_right, sibling[index], node[index]);
                input[T.value_words + index] = @select(u32, is_right, node[index], sibling[index]);
            }
            const height: Word = @splat(@as(u32, level) + 1);
            const parent_shift: @Vector(lanes, u5) = @splat(@intCast(a - @as(u32, level) - 1));
            const tree_index = (trees << parent_shift) + (indices >> @splat(level + 1));
            const address = T.addressWords(uniform, key_pairs, height, tree_index);
            if (tree_hash_sha256) return T.single(2 * T.value_words, rounds_uniform, prefix, &address, &input);
            return X.single(2 * T.value_words, rounds_uniform_sha512, prefix, &address, &input, valid);
        }
    };
}
