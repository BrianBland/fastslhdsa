//! Merkle root and authentication path by treehash over batches of leaves.
//!
//! The leaf source is the boundary where XMSS (WOTS+ public keys) and FORS
//! (F of secret values) leaves are produced: leaves(first, out) fills
//! out.len consecutive leaves, so faster backends can compute a batch at once.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");

pub const leaf_batch_max = 16;

pub fn TreeHash(comptime p: Params, comptime height: u32, comptime node_point: fault.Point) type {
    comptime assert(height >= 1 and height <= 31);
    return struct {
        pub const n = p.n;
        pub const leaf_count: u32 = @as(u32, 1) << height;
        pub const batch = @min(leaf_count, leaf_batch_max);
        pub const AuthPath = [height][n]u8;
        const Hash = hash.Hash(p);

        /// Root of tree tree_number (global node index offset, FORS only) and the
        /// authentication path of leaf_index. node_address has the tree type set.
        pub fn compute(
            context: *const Hash,
            leaf_source: anytype,
            tree_number: u32,
            leaf_index: u32,
            node_address: *Address,
            auth: *AuthPath,
            root: *[n]u8,
        ) void {
            assert(leaf_index < leaf_count);
            var stack: [height + 1][n]u8 = undefined;
            var stack_heights: [height + 1]u32 = undefined;
            var depth: usize = 0;
            var leaves: [batch][n]u8 = undefined;
            var first: u32 = 0;
            while (first < leaf_count) : (first += batch) {
                leaf_source.leaves(first, &leaves);
                for (&leaves, 0..) |*leaf, offset| {
                    var node = leaf.*;
                    var node_height: u32 = 0;
                    var node_index: u32 = first + @as(u32, @intCast(offset));
                    while (true) {
                        if (node_height < height and node_index == (leaf_index >> @intCast(node_height)) ^ 1) {
                            auth[node_height] = node;
                        }
                        if (depth == 0 or stack_heights[depth - 1] != node_height) break;
                        depth -= 1;
                        node_index >>= 1;
                        node_height += 1;
                        assert(node_height <= height);
                        node_address.setTreeHeight(node_height);
                        node_address.setTreeIndex((tree_number << @intCast(height - node_height)) + node_index);
                        context.h(node_address, &stack[depth], &node, &node);
                        fault.inject(node_point, &node);
                    }
                    stack[depth] = node;
                    stack_heights[depth] = node_height;
                    depth += 1;
                    assert(depth <= height + 1);
                }
            }
            assert(depth == 1);
            assert(stack_heights[0] == height);
            root.* = stack[0];
        }

        /// Climbs from node at leaf_index along auth to the root; tree_number
        /// offsets the global node index as in compute.
        pub fn rootFromAuth(
            context: *const Hash,
            leaf: *const [n]u8,
            tree_number: u32,
            leaf_index: u32,
            auth: *const AuthPath,
            node_address: *Address,
            root: *[n]u8,
        ) void {
            assert(leaf_index < leaf_count);
            var node = leaf.*;
            var node_index = leaf_index;
            for (auth, 0..) |*sibling, level| {
                const node_height: u32 = @intCast(level + 1);
                const is_right = node_index & 1 == 1;
                node_index >>= 1;
                node_address.setTreeHeight(node_height);
                node_address.setTreeIndex((tree_number << @intCast(height - node_height)) + node_index);
                if (is_right) {
                    context.h(node_address, sibling, &node, &node);
                } else {
                    context.h(node_address, &node, sibling, &node);
                }
            }
            assert(node_index == 0);
            root.* = node;
        }
    };
}
