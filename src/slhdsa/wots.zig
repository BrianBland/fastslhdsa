//! WOTS+ one-time signatures (FIPS 205 section 5).

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../fault.zig");
const Params = @import("params.zig").Params;
const Address = @import("address.zig").Address;
const encoding = @import("encoding.zig");
const hash = @import("hash.zig");
const kernels = @import("kernels/root.zig");

pub fn Wots(comptime p: Params) type {
    return struct {
        pub const n = p.n;
        pub const w = p.w();
        pub const len = p.len();
        pub const len1 = p.len1();
        pub const len2 = p.len2();
        pub const Signature = [len][n]u8;
        const Hash = hash.Hash(p);
        /// SHA2 sets run the chains of one key pair across the lanes of the selected backend.
        pub const uses_kernels = kernels.enabled(p);
        const Kernel = if (uses_kernels) kernels.WotsOf(p) else void;
        const checksum_bits = len2 * p.lg_w;
        const checksum_shift = (encoding.bits_per_byte - checksum_bits % encoding.bits_per_byte) % encoding.bits_per_byte;
        const checksum_bytes = (checksum_bits + encoding.bits_per_byte - 1) / encoding.bits_per_byte;

        /// chain (algorithm 5): steps applications of F starting at index start.
        pub fn chain(context: *const Hash, value: *[n]u8, start: u32, steps: u32, address: *Address) void {
            assert(start <= w - 1);
            assert(steps <= w - 1 - start);
            for (start..start + steps) |index| {
                address.setHashAddress(@intCast(index));
                context.f(address, value, value);
                fault.inject(.wots_chain, value);
            }
        }

        /// The len chain lengths for message: base_w digits then the shifted checksum.
        pub fn chainLengths(message: *const [n]u8, lengths: *[len]u32) void {
            encoding.base2b(message, p.lg_w, lengths[0..len1]);
            var checksum: u64 = 0;
            for (lengths[0..len1]) |digit| {
                assert(digit < w);
                checksum += w - 1 - digit;
            }
            assert(checksum <= len1 * (w - 1));
            checksum <<= checksum_shift;
            var checksum_encoded: [checksum_bytes]u8 = undefined;
            encoding.toByte(checksum, &checksum_encoded);
            encoding.base2b(&checksum_encoded, p.lg_w, lengths[len1..]);
        }

        fn secretAddress(address: *const Address) Address {
            var secret_address = address.*;
            secret_address.setTypeAndClear(.wots_prf);
            secret_address.setKeyPairAddress(address.getKeyPairAddress());
            return secret_address;
        }

        fn compressEnds(context: *const Hash, ends: *const Signature, address: *const Address, out: *[n]u8) void {
            var public_address = address.*;
            public_address.setTypeAndClear(.wots_pk);
            public_address.setKeyPairAddress(address.getKeyPairAddress());
            context.t(&public_address, std.mem.asBytes(ends), out);
            fault.inject(.wots_public_key, out);
        }

        /// wots_pkGen (algorithm 6); address has type WOTS_HASH and its key pair set.
        pub fn publicKey(context: *const Hash, sk_seed: *const [n]u8, address: *const Address, out: *[n]u8) void {
            assert(address.type == .wots_hash);
            var secret_address = secretAddress(address);
            var chain_address = address.*;
            var ends: Signature = undefined;
            for (&ends, 0..) |*end, index| {
                secret_address.setChainAddress(@intCast(index));
                context.prf(&secret_address, sk_seed, end);
                chain_address.setChainAddress(@intCast(index));
                chain(context, end, 0, w - 1, &chain_address);
            }
            compressEnds(context, &ends, address, out);
        }

        /// wots_sign (algorithm 7).
        pub fn sign(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, address: *const Address, signature: *Signature) void {
            assert(address.type == .wots_hash);
            if (!uses_kernels) return signReference(context, message, sk_seed, address, signature);
            var lengths: [len]u32 = undefined;
            chainLengths(message, &lengths);
            Kernel.sign(context, &lengths, sk_seed, address, signature);
        }

        /// wots_sign on the scalar path, one chain at a time.
        pub fn signReference(context: *const Hash, message: *const [n]u8, sk_seed: *const [n]u8, address: *const Address, signature: *Signature) void {
            assert(address.type == .wots_hash);
            var lengths: [len]u32 = undefined;
            chainLengths(message, &lengths);
            var secret_address = secretAddress(address);
            var chain_address = address.*;
            for (signature, lengths, 0..) |*value, length, index| {
                secret_address.setChainAddress(@intCast(index));
                context.prf(&secret_address, sk_seed, value);
                chain_address.setChainAddress(@intCast(index));
                chain(context, value, 0, length, &chain_address);
            }
        }

        /// wots_pkFromSig (algorithm 8).
        pub fn publicKeyFromSignature(context: *const Hash, signature: *const Signature, message: *const [n]u8, address: *const Address, out: *[n]u8) void {
            assert(address.type == .wots_hash);
            if (!uses_kernels) return publicKeyFromSignatureReference(context, signature, message, address, out);
            var lengths: [len]u32 = undefined;
            chainLengths(message, &lengths);
            var ends: Signature = signature.*;
            Kernel.ends(context, &lengths, address, &ends);
            compressEnds(context, &ends, address, out);
        }

        /// wots_pkFromSig on the scalar path, one chain at a time.
        pub fn publicKeyFromSignatureReference(context: *const Hash, signature: *const Signature, message: *const [n]u8, address: *const Address, out: *[n]u8) void {
            assert(address.type == .wots_hash);
            var lengths: [len]u32 = undefined;
            chainLengths(message, &lengths);
            var chain_address = address.*;
            var ends: Signature = signature.*;
            for (&ends, lengths, 0..) |*end, length, index| {
                chain_address.setChainAddress(@intCast(index));
                chain(context, end, length, w - 1 - length, &chain_address);
            }
            compressEnds(context, &ends, address, out);
        }
    };
}

const testing = std.testing;
const params = @import("params.zig");

test "checksum is shifted left by (8 - len2*lg_w mod 8) mod 8 bits" {
    const W = Wots(params.sha2_128s);
    try testing.expectEqual(4, W.checksum_shift);
    try testing.expectEqual(2, W.checksum_bytes);
    var lengths: [W.len]u32 = undefined;
    const zeros: [W.n]u8 = @splat(0);
    W.chainLengths(&zeros, &lengths);
    // checksum = 32 * 15 = 480 = 0x1e0; shifted by 4 = 0x1e00; digits 1, 14, 0.
    try testing.expectEqualSlices(u32, &.{ 1, 14, 0 }, lengths[W.len1..]);
    const ones: [W.n]u8 = @splat(0xff);
    W.chainLengths(&ones, &lengths);
    try testing.expectEqualSlices(u32, &.{ 0, 0, 0 }, lengths[W.len1..]);
    var mixed: [W.n]u8 = @splat(0);
    mixed[0] = 0x12;
    W.chainLengths(&mixed, &lengths);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 0 }, lengths[0..3]);
    // checksum = 480 - 3 = 477 = 0x1dd; shifted 0x1dd0.
    try testing.expectEqualSlices(u32, &.{ 1, 13, 13 }, lengths[W.len1..]);
}

test "WOTS+ signature chains to the public key" {
    const p = params.sha2_128s;
    const W = Wots(p);
    const pk_seed: [p.n]u8 = @splat(4);
    const sk_seed: [p.n]u8 = @splat(5);
    const context = hash.Hash(p).init(&pk_seed);
    var address: Address = .{};
    address.setLayerAddress(2);
    address.setTreeAddress(9);
    address.setTypeAndClear(.wots_hash);
    address.setKeyPairAddress(11);
    var public_key: [p.n]u8 = undefined;
    W.publicKey(&context, &sk_seed, &address, &public_key);
    const message: [p.n]u8 = @splat(0x5a);
    var signature: W.Signature = undefined;
    W.sign(&context, &message, &sk_seed, &address, &signature);
    var recovered: [p.n]u8 = undefined;
    W.publicKeyFromSignature(&context, &signature, &message, &address, &recovered);
    try testing.expectEqualSlices(u8, &public_key, &recovered);
    var other = message;
    other[0] ^= 1;
    W.publicKeyFromSignature(&context, &signature, &other, &address, &recovered);
    try testing.expect(!std.mem.eql(u8, &public_key, &recovered));
}
