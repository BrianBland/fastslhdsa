//! FORS public key recovery (FIPS 205 algorithm 17) with the k trees across the lanes: one
//! batch hashes every tree's leaf, then climbs all their authentication paths level by level.
//! Category 1 only, where H is SHA-256 like F.

const std = @import("std");
const assert = std.debug.assert;
const Params = @import("../params.zig").Params;
const Address = @import("../address.zig").Address;
const hash_mod = @import("../hash.zig");
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");

/// ADRSc words uniform across trees: layer, tree, type and key pair with the height's high half.
const rounds_uniform = 4;

pub fn Fors(comptime p: Params, comptime E: type) type {
    comptime assert(p.family == .sha2);
    comptime assert(p.category == 1);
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
            const uniform = T.uniformOf(address);
            const key_pairs: Word = @splat(address.key_pair);
            const prefix_words = T.addressWords(uniform, key_pairs, zero, zero);
            const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds_uniform, &prefix_words));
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
                    node = parent(&prefix, uniform, key_pairs, trees, indices, @intCast(level), &node, &sibling);
                }
                for (0..valid) |lane| T.laneBytes(&node, lane, &out[first + lane]);
            }
        }

        fn parent(prefix: *const engine.RoundsPrefix, uniform: T.Uniform, key_pairs: Word, trees: Word, indices: Word, level: u5, node: *const Value, sibling: *const Value) Value {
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
            return T.single(2 * T.value_words, rounds_uniform, prefix, &address, &input);
        }
    };
}
