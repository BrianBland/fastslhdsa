//! FORS public key recovery (FIPS 205 algorithm 17) with the k trees across lane_count
//! Keccak states: one batch hashes every tree's leaf, then climbs all their authentication
//! paths level by level.

const std = @import("std");
const assert = std.debug.assert;
const Params = @import("../../params.zig").Params;
const Address = @import("../../address.zig").Address;
const hash_mod = @import("../../hash.zig");
const tweak = @import("tweak.zig");

pub fn Fors(comptime p: Params, comptime lane_count: usize) type {
    comptime assert(p.family == .shake);
    return struct {
        const n = p.n;
        const a = p.a;
        const k = p.k;
        const leaf_count = p.forsLeaves();
        const T = tweak.Tweak(lane_count, n);
        const Index = T.Index;
        const Value = T.Value;
        const lanes = lane_count;
        const Hash = hash_mod.Hash(p);
        const zero_index: Index = @splat(0);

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
            const base_address = T.baseAddressWords(T.uniformOf(address), @splat(address.key_pair));
            const seed = T.seedOf(&context.pk_seed);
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
                const indices: Index = indices_array;
                const leaf_address = T.withChainHash(&base_address, zero_index, (trees << @splat(a)) + indices);
                var node = T.singleValid(T.value_words, &seed, &leaf_address, &secrets, valid);
                for (0..a) |level| {
                    var sibling_rows: [lanes]*const [n]u8 = @splat(&signature[first].auth[level]);
                    for (0..valid) |lane| sibling_rows[lane] = &signature[first + lane].auth[level];
                    const sibling = T.transposeBytes(&sibling_rows);
                    node = parent(&seed, &base_address, trees, indices, @intCast(level), &node, &sibling, valid);
                }
                for (0..valid) |lane| T.laneBytes(&node, lane, &out[first + lane]);
            }
        }

        fn parent(seed: *const T.Seed, base_address: *const T.AddressWords, trees: Index, indices: Index, level: u5, node: *const Value, sibling: *const Value, valid: usize) Value {
            const one: Index = @splat(1);
            const is_right = ((indices >> @splat(level)) & one) == one;
            var input: [2 * T.value_words]T.Word = undefined;
            inline for (0..T.value_words) |index| {
                input[index] = @select(u64, is_right, sibling[index], node[index]);
                input[T.value_words + index] = @select(u64, is_right, node[index], sibling[index]);
            }
            const height: Index = @splat(@as(u32, level) + 1);
            const parent_shift: @Vector(lanes, u5) = @splat(@intCast(a - @as(u32, level) - 1));
            const tree_index = (trees << parent_shift) + (indices >> @splat(level + 1));
            const address = T.withChainHash(base_address, height, tree_index);
            return T.singleValid(2 * T.value_words, seed, &address, &input, valid);
        }
    };
}
