//! FORS few-time signatures (FIPS 205 section 8).

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const encoding = @import("encoding.zig");
const hash = @import("hash.zig");
const merkle = @import("merkle.zig");

pub fn Fors(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const k = p.k;
        pub const a = p.a;
        pub const leaf_count = p.forsLeaves();
        pub const message_bytes = p.forsMessageBytes();
        pub const signature_bytes = p.forsSignatureBytes();
        pub const Tree = merkle.TreeHash(p, a, .fors_node);
        const Hash = hash.Hash(p);

        pub const TreeSignature = extern struct {
            secret: [n]u8,
            auth: Tree.AuthPath,
        };
        pub const Signature = [k]TreeSignature;
        comptime {
            assert(@sizeOf(Signature) == signature_bytes);
            assert(@as(u64, k) * leaf_count <= std.math.maxInt(u32));
        }

        /// Leaf indices of md: base_2^a(md, a, k) (algorithm 16, line 1).
        pub fn indices(md: *const [message_bytes]u8, out: *[k]u32) void {
            encoding.base2b(md, a, out);
            for (out) |index| assert(index < leaf_count);
        }

        /// fors_skGen (algorithm 14) for global leaf index global_index.
        pub fn secret(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, global_index: u32, out: *[n]u8) void {
            assert(global_index < k * leaf_count);
            var secret_address = address.*;
            secret_address.setTypeAndClear(.fors_prf);
            secret_address.setKeyPairAddress(address.getKeyPairAddress());
            secret_address.setTreeIndex(global_index);
            context.prf(&secret_address, sk_seed, out);
            fault.inject(.fors_secret, out);
        }

        /// The leaves of FORS tree tree_number: F of each secret value.
        pub const LeafSource = struct {
            context: *const Hash,
            sk_seed: *const [n]u8,
            address: Address,
            tree_number: u32,

            pub fn leaves(self: *const LeafSource, first: u32, out: [][n]u8) void {
                assert(first + out.len <= leaf_count);
                var leaf_address = self.address;
                leaf_address.setTreeHeight(0);
                for (out, 0..) |*leaf, offset| {
                    const global_index = self.tree_number * leaf_count + first + @as(u32, @intCast(offset));
                    var value: [n]u8 = undefined;
                    secret(self.context, self.sk_seed, &self.address, global_index, &value);
                    leaf_address.setTreeIndex(global_index);
                    self.context.f(&leaf_address, &value, leaf);
                    fault.inject(.fors_node, leaf);
                }
            }
        };

        /// fors_sign (algorithm 16); also returns the FORS public key from the
        /// roots it computed. address has type FORS_TREE and the key pair set.
        pub fn sign(context: *const Hash, md: *const [message_bytes]u8, sk_seed: *const [n]u8, address: *const Address, signature: *Signature, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            var leaf_indices: [k]u32 = undefined;
            indices(md, &leaf_indices);
            var roots: [k][n]u8 = undefined;
            for (signature, leaf_indices, &roots, 0..) |*tree_signature, leaf_index, *root, tree_index| {
                const tree_number: u32 = @intCast(tree_index);
                secret(context, sk_seed, address, tree_number * leaf_count + leaf_index, &tree_signature.secret);
                const source: LeafSource = .{ .context = context, .sk_seed = sk_seed, .address = address.*, .tree_number = tree_number };
                var node_address = address.*;
                Tree.compute(context, &source, tree_number, leaf_index, &node_address, &tree_signature.auth, root);
            }
            compressRoots(context, &roots, address, public_key);
        }

        /// fors_pkFromSig (algorithm 17).
        pub fn publicKeyFromSignature(context: *const Hash, signature: *const Signature, md: *const [message_bytes]u8, address: *const Address, public_key: *[n]u8) void {
            assert(address.type == .fors_tree);
            var leaf_indices: [k]u32 = undefined;
            indices(md, &leaf_indices);
            var roots: [k][n]u8 = undefined;
            for (signature, leaf_indices, &roots, 0..) |*tree_signature, leaf_index, *root, tree_index| {
                const tree_number: u32 = @intCast(tree_index);
                var node_address = address.*;
                node_address.setTreeHeight(0);
                node_address.setTreeIndex(tree_number * leaf_count + leaf_index);
                var leaf: [n]u8 = undefined;
                context.f(&node_address, &tree_signature.secret, &leaf);
                Tree.rootFromAuth(context, &leaf, tree_number, leaf_index, &tree_signature.auth, &node_address, root);
            }
            compressRoots(context, &roots, address, public_key);
        }

        fn compressRoots(context: *const Hash, roots: *const [k][n]u8, address: *const Address, public_key: *[n]u8) void {
            var roots_address = address.*;
            roots_address.setTypeAndClear(.fors_roots);
            roots_address.setKeyPairAddress(address.getKeyPairAddress());
            context.t(&roots_address, std.mem.asBytes(roots), public_key);
            fault.inject(.fors_root, public_key);
        }
    };
}

const testing = std.testing;
const params = @import("params.zig");

test "FORS leaves use the global index i * 2^a + idx and sign/verify round trips" {
    const p = params.sha2_128f;
    const F = Fors(p);
    const pk_seed: [p.n]u8 = @splat(1);
    const sk_seed: [p.n]u8 = @splat(2);
    const context = hash.Hash(p).init(&pk_seed);
    var address: Address = .{};
    address.setTreeAddress(0x55);
    address.setTypeAndClear(.fors_tree);
    address.setKeyPairAddress(3);
    var md: [F.message_bytes]u8 = undefined;
    for (&md, 0..) |*byte, index| byte.* = @truncate(index *% 37 +% 11);
    var signature: F.Signature = undefined;
    var public_key: [p.n]u8 = undefined;
    F.sign(&context, &md, &sk_seed, &address, &signature, &public_key);
    var leaf_indices: [F.k]u32 = undefined;
    F.indices(&md, &leaf_indices);
    for (leaf_indices, 0..) |leaf_index, tree_index| {
        var expected: [p.n]u8 = undefined;
        var secret_address = address;
        secret_address.setTypeAndClear(.fors_prf);
        secret_address.setKeyPairAddress(3);
        secret_address.setTreeIndex(@intCast(tree_index * F.leaf_count + leaf_index));
        context.prf(&secret_address, &sk_seed, &expected);
        try testing.expectEqualSlices(u8, &expected, &signature[tree_index].secret);
    }
    var recovered: [p.n]u8 = undefined;
    F.publicKeyFromSignature(&context, &signature, &md, &address, &recovered);
    try testing.expectEqualSlices(u8, &public_key, &recovered);
    md[0] ^= 0x80;
    F.publicKeyFromSignature(&context, &signature, &md, &address, &recovered);
    try testing.expect(!std.mem.eql(u8, &public_key, &recovered));
}
