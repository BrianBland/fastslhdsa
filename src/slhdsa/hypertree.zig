//! Hypertree (FIPS 205 section 7): d layers of XMSS trees.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const hash = @import("hash.zig");
const xmss_mod = @import("xmss.zig");

pub fn Hypertree(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const Xmss = xmss_mod.Xmss(p);
        pub const Signature = [p.d]Xmss.Signature;
        pub const signature_bytes = p.hypertreeSignatureBytes();
        pub const tree_index_bits = p.treeIndexBits();
        const leaf_mask: u64 = Xmss.leaf_count - 1;
        const Hash = hash.Hash(p);

        comptime {
            assert(@sizeOf(Signature) == signature_bytes);
        }

        fn treeIndexValid(tree_index: u64) bool {
            return tree_index_bits == 64 or tree_index >> @intCast(tree_index_bits) == 0;
        }

        /// ht_sign (algorithm 12); returns the top tree root it computed (PK.root
        /// when the secret key is consistent).
        pub fn sign(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, tree_index: u64, leaf_index: u32, signature: *Signature, top_root: *[n]u8) void {
            assert(treeIndexValid(tree_index));
            assert(leaf_index < Xmss.leaf_count);
            var address: Address = .{};
            var root = message.*;
            var layer_tree = tree_index;
            var layer_leaf = leaf_index;
            for (signature, 0..) |*layer_signature, layer| {
                address.setLayerAddress(@intCast(layer));
                address.setTreeAddress(layer_tree);
                var layer_root: [n]u8 = undefined;
                Xmss.sign(context, &root, sk_seed, layer_leaf, &address, layer_signature, &layer_root);
                fault.inject(.hypertree_root, &layer_root);
                root = layer_root;
                layer_leaf = @intCast(layer_tree & leaf_mask);
                layer_tree >>= @intCast(p.hp);
            }
            assert(layer_tree == 0);
            top_root.* = root;
        }

        /// ht_sign that checks every layer root before the layer above signs
        /// it: below the top, against a second computation of the root alone
        /// (separate pass and buffers); at the top, against pk_root. On a
        /// mismatch the signature is partly written and FaultDetected.
        pub fn signChecked(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, tree_index: u64, leaf_index: u32, pk_root: *const [n]u8, signature: *Signature) error{FaultDetected}!void {
            assert(treeIndexValid(tree_index));
            assert(leaf_index < Xmss.leaf_count);
            var address: Address = .{};
            var root = message.*;
            var layer_tree = tree_index;
            var layer_leaf = leaf_index;
            for (signature, 0..) |*layer_signature, layer| {
                address.setLayerAddress(@intCast(layer));
                address.setTreeAddress(layer_tree);
                var layer_root: [n]u8 = undefined;
                Xmss.sign(context, &root, sk_seed, layer_leaf, &address, layer_signature, &layer_root);
                fault.inject(.hypertree_root, &layer_root);
                var expected: [n]u8 = undefined;
                if (layer + 1 == p.d) {
                    expected = pk_root.*;
                } else {
                    Xmss.treeRoot(context, sk_seed, &address, &expected);
                    fault.inject(.hypertree_root, &expected);
                }
                if (!std.crypto.timing_safe.eql([n]u8, layer_root, expected)) return error.FaultDetected;
                root = layer_root;
                layer_leaf = @intCast(layer_tree & leaf_mask);
                layer_tree >>= @intCast(p.hp);
            }
            assert(layer_tree == 0);
            assert(std.mem.eql(u8, &root, pk_root));
        }

        /// ht_verify (algorithm 13).
        pub fn verify(context: *const Hash, message: *const [n]u8, signature: *const Signature, tree_index: u64, leaf_index: u32, pk_root: *const [n]u8) bool {
            assert(treeIndexValid(tree_index));
            assert(leaf_index < Xmss.leaf_count);
            var address: Address = .{};
            var node = message.*;
            var layer_tree = tree_index;
            var layer_leaf = leaf_index;
            for (signature, 0..) |*layer_signature, layer| {
                address.setLayerAddress(@intCast(layer));
                address.setTreeAddress(layer_tree);
                var layer_root: [n]u8 = undefined;
                Xmss.publicKeyFromSignature(context, layer_leaf, layer_signature, &node, &address, &layer_root);
                node = layer_root;
                layer_leaf = @intCast(layer_tree & leaf_mask);
                layer_tree >>= @intCast(p.hp);
            }
            assert(layer_tree == 0);
            return std.crypto.timing_safe.eql([n]u8, node, pk_root.*);
        }
    };
}
