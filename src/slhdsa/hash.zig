//! Tweakable hash functions and message hashing of FIPS 205 sections 11.1 and 11.2.
//!
//! SHA2 sets absorb PK.seed padded to one SHA-256 block (and, for categories
//! 3 and 5, one SHA-512 block) once per key; F, H and PRF then cost a single
//! SHA-256 compression from that midstate. SHAKE sets hash with the Keccak
//! sponge of keccak.zig; F, H and PRF fit one block, so one permutation each.

const std = @import("std");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");
const sha512 = @import("../sha512.zig");
const Params = @import("params.zig").Params;
const address_mod = @import("address.zig");
const Address = address_mod.Address;

const keccak = @import("../keccak.zig");
const Shake256 = keccak.Shake256;

const sha2_length_field_bytes = 8;
const sha2_padding_byte = 0x80;
const hmac_inner_pad = 0x36;
const hmac_outer_pad = 0x5c;
const mgf1_counter_bytes = 4;

/// Bytes of a single-block SHA-256 input after the PK.seed block: payload,
/// the 0x80 pad byte and the 8-byte length field must fit in one block.
const single_block_payload_bytes_max = sha256.block_bytes - 1 - sha2_length_field_bytes;
/// The same for one SHA-512 block, whose length field is 16 bytes.
const sha512_single_block_payload_bytes_max = sha512.block_bytes - 1 - sha512.length_field_bytes;

/// M' as up to message_parts_max slices, so domain prefixes, contexts and
/// OIDs are hashed in place without copying the message.
pub const message_parts_max = 4;

pub const Message = struct {
    parts: [message_parts_max][]const u8,
    count: u8,

    pub fn init(parts: []const []const u8) Message {
        assert(parts.len >= 1);
        assert(parts.len <= message_parts_max);
        var message: Message = .{ .parts = @splat(&.{}), .count = @intCast(parts.len) };
        @memcpy(message.parts[0..parts.len], parts);
        return message;
    }

    pub fn slices(self: *const Message) []const []const u8 {
        assert(self.count >= 1);
        assert(self.count <= message_parts_max);
        return self.parts[0..self.count];
    }
};

pub fn Hash(comptime p: Params) type {
    return struct {
        const Self = @This();
        const n = p.n;
        const uses_sha512 = p.family == .sha2 and p.category > 1;

        pk_seed: [n]u8,
        midstate_sha256: if (p.family == .sha2) sha256.State else void,
        midstate_sha512: if (uses_sha512) sha512.State else void,

        pub fn init(pk_seed: *const [n]u8) Self {
            var self: Self = undefined;
            self.pk_seed = pk_seed.*;
            if (p.family == .sha2) {
                var block: [sha256.block_bytes]u8 = @splat(0);
                block[0..n].* = pk_seed.*;
                self.midstate_sha256 = sha256.iv;
                sha256.compress(&self.midstate_sha256, &block);
            }
            if (uses_sha512) {
                var block: [sha512.block_bytes]u8 = @splat(0);
                block[0..n].* = pk_seed.*;
                self.midstate_sha512 = sha512.iv;
                sha512.compress(&self.midstate_sha512, &block);
            }
            return self;
        }

        /// F(PK.seed, ADRS, M1).
        pub fn f(self: *const Self, address: *const Address, input: *const [n]u8, out: *[n]u8) void {
            switch (p.family) {
                .sha2 => self.sha256SingleBlock(address, &.{input}, out),
                .shake => self.shake(address, &.{input}, out),
            }
        }

        /// H(PK.seed, ADRS, left || right).
        pub fn h(self: *const Self, address: *const Address, left: *const [n]u8, right: *const [n]u8, out: *[n]u8) void {
            switch (p.family) {
                .sha2 => if (uses_sha512) {
                    self.sha512Tweak(address, &.{ left, right }, out);
                } else {
                    self.sha256SingleBlock(address, &.{ left, right }, out);
                },
                .shake => self.shake(address, &.{ left, right }, out),
            }
        }

        /// T_l(PK.seed, ADRS, M_l) for input of l * n bytes.
        pub fn t(self: *const Self, address: *const Address, input: []const u8, out: *[n]u8) void {
            assert(input.len > 0);
            assert(input.len % n == 0);
            switch (p.family) {
                .sha2 => if (uses_sha512) {
                    var streaming = sha512.Streaming.initMidstate(self.midstate_sha512, sha512.block_bytes);
                    var compressed: [address_mod.bytes_compressed]u8 = undefined;
                    address.toCompressed(&compressed);
                    streaming.update(&compressed);
                    streaming.update(input);
                    streaming.finalPrefix(out);
                } else {
                    var streaming = sha256.Streaming.initMidstate(self.midstate_sha256, sha256.block_bytes);
                    var compressed: [address_mod.bytes_compressed]u8 = undefined;
                    address.toCompressed(&compressed);
                    streaming.update(&compressed);
                    streaming.update(input);
                    var digest: [sha256.digest_bytes]u8 = undefined;
                    streaming.final(&digest);
                    out.* = digest[0..n].*;
                },
                .shake => {
                    var hasher = Shake256.init();
                    var full: [address_mod.bytes_full]u8 = undefined;
                    address.toBytes(&full);
                    hasher.update(&self.pk_seed);
                    hasher.update(&full);
                    hasher.update(input);
                    hasher.final(out);
                },
            }
        }

        /// PRF(PK.seed, SK.seed, ADRS).
        pub fn prf(self: *const Self, address: *const Address, sk_seed: *const [n]u8, out: *[n]u8) void {
            switch (p.family) {
                .sha2 => self.sha256SingleBlock(address, &.{sk_seed}, out),
                .shake => self.shake(address, &.{sk_seed}, out),
            }
        }

        fn sha256SingleBlock(self: *const Self, address: *const Address, inputs: []const *const [n]u8, out: *[n]u8) void {
            assert(address_mod.bytes_compressed + inputs.len * n <= single_block_payload_bytes_max);
            var block: [sha256.block_bytes]u8 = @splat(0);
            address.toCompressed(block[0..address_mod.bytes_compressed]);
            var used: usize = address_mod.bytes_compressed;
            for (inputs) |input| {
                block[used..][0..n].* = input.*;
                used += n;
            }
            block[used] = sha2_padding_byte;
            const length_bits: u64 = (sha256.block_bytes + used) * 8;
            std.mem.writeInt(u64, block[sha256.block_bytes - sha2_length_field_bytes ..], length_bits, .big);
            var state = self.midstate_sha256;
            sha256.compress(&state, &block);
            var digest: [sha256.digest_bytes]u8 = undefined;
            sha256.stateToDigest(&state, &digest);
            out.* = digest[0..n].*;
        }

        /// H in one SHA-512 block after the PK.seed midstate.
        fn sha512Tweak(self: *const Self, address: *const Address, inputs: []const *const [n]u8, out: *[n]u8) void {
            assert(address_mod.bytes_compressed + inputs.len * n <= sha512_single_block_payload_bytes_max);
            var block: [sha512.block_bytes]u8 = @splat(0);
            address.toCompressed(block[0..address_mod.bytes_compressed]);
            var used: usize = address_mod.bytes_compressed;
            for (inputs) |input| {
                block[used..][0..n].* = input.*;
                used += n;
            }
            block[used] = sha2_padding_byte;
            const length_bits: u64 = (sha512.block_bytes + used) * 8;
            std.mem.writeInt(u64, block[sha512.block_bytes - sha2_length_field_bytes ..], length_bits, .big);
            var state = self.midstate_sha512;
            sha512.compress(&state, &block);
            sha512.stateToDigestPrefix(&state, out);
        }

        /// F, H or PRF: PK.seed || ADRS || inputs and both pad bytes fit one rate block of whole
        /// lanes, so the padded block is the state and one permutation gives the output.
        fn shake(self: *const Self, address: *const Address, inputs: []const *const [n]u8, out: *[n]u8) void {
            comptime assert(n % keccak.lane_bytes == 0);
            const used = n + address_mod.bytes_full + inputs.len * n;
            assert(used < keccak.shake256_rate_bytes);
            var block: [keccak.shake256_rate_bytes]u8 = @splat(0);
            block[0..n].* = self.pk_seed;
            address.toBytes(block[n..][0..address_mod.bytes_full]);
            for (inputs, 0..) |input, index| block[n + address_mod.bytes_full + index * n ..][0..n].* = input.*;
            block[used] = keccak.shake_domain_byte;
            block[keccak.shake256_rate_bytes - 1] |= keccak.pad_last_byte;
            var state: keccak.State = @splat(0);
            for (state[0..keccak.shake256_rate_lanes], 0..) |*lane, index| {
                lane.* = std.mem.readInt(u64, block[index * keccak.lane_bytes ..][0..keccak.lane_bytes], .little);
            }
            keccak.permuteRow0(n / keccak.lane_bytes, &state);
            for (0..n / keccak.lane_bytes) |index| {
                std.mem.writeInt(u64, out[index * keccak.lane_bytes ..][0..keccak.lane_bytes], state[index], .little);
            }
        }

        /// PRF_msg(SK.prf, opt_rand, M).
        pub fn prfMessage(sk_prf: *const [n]u8, opt_rand: *const [n]u8, message: *const Message, out: *[n]u8) void {
            switch (p.family) {
                .sha2 => if (uses_sha512) {
                    var digest: [sha512.digest_bytes]u8 = undefined;
                    hmacSha512(sk_prf, opt_rand, message, &digest);
                    out.* = digest[0..n].*;
                } else {
                    var digest: [sha256.digest_bytes]u8 = undefined;
                    hmacSha256(sk_prf, opt_rand, message, &digest);
                    out.* = digest[0..n].*;
                },
                .shake => {
                    var hasher = Shake256.init();
                    hasher.update(sk_prf);
                    hasher.update(opt_rand);
                    for (message.slices()) |part| hasher.update(part);
                    hasher.final(out);
                },
            }
        }

        /// H_msg(R, PK.seed, PK.root, M).
        pub fn hashMessage(randomizer: *const [n]u8, pk_seed: *const [n]u8, pk_root: *const [n]u8, message: *const Message, out: *[p.m]u8) void {
            switch (p.family) {
                .sha2 => if (uses_sha512) {
                    var streaming = sha512.Streaming.init();
                    streaming.update(randomizer);
                    streaming.update(pk_seed);
                    streaming.update(pk_root);
                    for (message.slices()) |part| streaming.update(part);
                    var inner: [sha512.digest_bytes]u8 = undefined;
                    streaming.final(&inner);
                    mgf1Sha512(randomizer, pk_seed, &inner, out);
                } else {
                    var streaming = sha256.Streaming.init();
                    streaming.update(randomizer);
                    streaming.update(pk_seed);
                    streaming.update(pk_root);
                    for (message.slices()) |part| streaming.update(part);
                    var inner: [sha256.digest_bytes]u8 = undefined;
                    streaming.final(&inner);
                    mgf1Sha256(randomizer, pk_seed, &inner, out);
                },
                .shake => {
                    var hasher = Shake256.init();
                    hasher.update(randomizer);
                    hasher.update(pk_seed);
                    hasher.update(pk_root);
                    for (message.slices()) |part| hasher.update(part);
                    hasher.final(out);
                },
            }
        }

        /// MGF1-SHA-256(R || PK.seed || inner, m).
        fn mgf1Sha256(randomizer: *const [n]u8, pk_seed: *const [n]u8, inner: *const [sha256.digest_bytes]u8, out: *[p.m]u8) void {
            const blocks = (p.m + sha256.digest_bytes - 1) / sha256.digest_bytes;
            for (0..blocks) |counter| {
                var streaming = sha256.Streaming.init();
                streaming.update(randomizer);
                streaming.update(pk_seed);
                streaming.update(inner);
                var counter_bytes: [mgf1_counter_bytes]u8 = undefined;
                std.mem.writeInt(u32, &counter_bytes, @intCast(counter), .big);
                streaming.update(&counter_bytes);
                var digest: [sha256.digest_bytes]u8 = undefined;
                streaming.final(&digest);
                const offset = counter * sha256.digest_bytes;
                const take = @min(sha256.digest_bytes, p.m - offset);
                @memcpy(out[offset..][0..take], digest[0..take]);
            }
        }

        /// MGF1-SHA-512(R || PK.seed || inner, m).
        fn mgf1Sha512(randomizer: *const [n]u8, pk_seed: *const [n]u8, inner: *const [sha512.digest_bytes]u8, out: *[p.m]u8) void {
            const blocks = (p.m + sha512.digest_bytes - 1) / sha512.digest_bytes;
            for (0..blocks) |counter| {
                var streaming = sha512.Streaming.init();
                streaming.update(randomizer);
                streaming.update(pk_seed);
                streaming.update(inner);
                var counter_bytes: [mgf1_counter_bytes]u8 = undefined;
                std.mem.writeInt(u32, &counter_bytes, @intCast(counter), .big);
                streaming.update(&counter_bytes);
                var digest: [sha512.digest_bytes]u8 = undefined;
                streaming.final(&digest);
                const offset = counter * sha512.digest_bytes;
                const take = @min(sha512.digest_bytes, p.m - offset);
                @memcpy(out[offset..][0..take], digest[0..take]);
            }
        }
    };
}

/// HMAC-SHA-256(key, opt_rand || M) with a key shorter than one block.
fn hmacSha256(key: []const u8, opt_rand: []const u8, message: *const Message, out: *[sha256.digest_bytes]u8) void {
    assert(key.len <= sha256.block_bytes);
    var pad: [sha256.block_bytes]u8 = @splat(hmac_inner_pad);
    for (key, 0..) |byte, index| pad[index] ^= byte;
    var inner = sha256.Streaming.init();
    inner.update(&pad);
    inner.update(opt_rand);
    for (message.slices()) |part| inner.update(part);
    var inner_digest: [sha256.digest_bytes]u8 = undefined;
    inner.final(&inner_digest);
    pad = @splat(hmac_outer_pad);
    for (key, 0..) |byte, index| pad[index] ^= byte;
    var outer = sha256.Streaming.init();
    outer.update(&pad);
    outer.update(&inner_digest);
    outer.final(out);
}

/// HMAC-SHA-512(key, opt_rand || M) with a key shorter than one block.
fn hmacSha512(key: []const u8, opt_rand: []const u8, message: *const Message, out: *[sha512.digest_bytes]u8) void {
    assert(key.len <= sha512.block_bytes);
    var pad: [sha512.block_bytes]u8 = @splat(hmac_inner_pad);
    for (key, 0..) |byte, index| pad[index] ^= byte;
    var inner = sha512.Streaming.init();
    inner.update(&pad);
    inner.update(opt_rand);
    for (message.slices()) |part| inner.update(part);
    var inner_digest: [sha512.digest_bytes]u8 = undefined;
    inner.final(&inner_digest);
    pad = @splat(hmac_outer_pad);
    for (key, 0..) |byte, index| pad[index] ^= byte;
    var outer = sha512.Streaming.init();
    outer.update(&pad);
    outer.update(&inner_digest);
    outer.final(out);
}

const testing = std.testing;
const params = @import("params.zig");

fn testAddress() Address {
    var address: Address = .{};
    address.setLayerAddress(3);
    address.setTreeAddress(0x0123_4567_89ab_cdef);
    address.setTypeAndClear(.tree);
    address.setKeyPairAddress(5);
    address.setTreeHeight(2);
    address.setTreeIndex(77);
    return address;
}

test "midstate F, H, T and PRF equal plain SHA-256 over PK.seed || 0^(64-n) || ADRSc || M" {
    const p = params.sha2_128s;
    const n = p.n;
    const pk_seed: [n]u8 = @splat(0xa5);
    const context = Hash(p).init(&pk_seed);
    const address = testAddress();
    var compressed: [address_mod.bytes_compressed]u8 = undefined;
    address.toCompressed(&compressed);
    var input: [3 * n]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index * 7 + 1);
    const cases = [_]usize{ 1, 2, 3 };
    for (cases) |blocks| {
        var expected_full: [sha256.digest_bytes]u8 = undefined;
        var std_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        std_hasher.update(&pk_seed);
        std_hasher.update(&@as([sha256.block_bytes - n]u8, @splat(0)));
        std_hasher.update(&compressed);
        std_hasher.update(input[0 .. blocks * n]);
        std_hasher.final(&expected_full);
        var actual: [n]u8 = undefined;
        switch (blocks) {
            1 => context.f(&address, input[0..n], &actual),
            2 => context.h(&address, input[0..n], input[n .. 2 * n], &actual),
            else => context.t(&address, input[0 .. blocks * n], &actual),
        }
        try testing.expectEqualSlices(u8, expected_full[0..n], &actual);
        var tee: [n]u8 = undefined;
        context.t(&address, input[0 .. blocks * n], &tee);
        try testing.expectEqualSlices(u8, expected_full[0..n], &tee);
    }
    var prf_out: [n]u8 = undefined;
    context.prf(&address, input[0..n], &prf_out);
    var f_out: [n]u8 = undefined;
    context.f(&address, input[0..n], &f_out);
    try testing.expectEqualSlices(u8, &f_out, &prf_out);
}

test "H_msg is MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)" {
    const p = params.sha2_128s;
    const n = p.n;
    const randomizer: [n]u8 = @splat(1);
    const pk_seed: [n]u8 = @splat(2);
    const pk_root: [n]u8 = @splat(3);
    const message_bytes = "split message";
    const message = Message.init(&.{ message_bytes[0..5], message_bytes[5..] });
    var actual: [p.m]u8 = undefined;
    Hash(p).hashMessage(&randomizer, &pk_seed, &pk_root, &message, &actual);
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var inner: [32]u8 = undefined;
    Sha256.hash(&(randomizer ++ pk_seed ++ pk_root ++ message_bytes.*), &inner, .{});
    var expected: [32]u8 = undefined;
    Sha256.hash(&(randomizer ++ pk_seed ++ inner ++ [_]u8{ 0, 0, 0, 0 }), &expected, .{});
    try testing.expectEqualSlices(u8, expected[0..p.m], &actual);
}

test "PRF_msg is HMAC-SHA-256 for category 1" {
    const p = params.sha2_128s;
    const n = p.n;
    const sk_prf: [n]u8 = @splat(9);
    const opt_rand: [n]u8 = @splat(8);
    const message = Message.init(&.{ "ab", "", "cd" });
    var actual: [n]u8 = undefined;
    Hash(p).prfMessage(&sk_prf, &opt_rand, &message, &actual);
    const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
    var expected: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&expected, &(opt_rand ++ "abcd".*), &sk_prf);
    try testing.expectEqualSlices(u8, expected[0..n], &actual);
}

test "PK.seed midstate is the zero-padded seed block and is reused unchanged" {
    const p = params.sha2_128s;
    const pk_seed: [p.n]u8 = @splat(0x3c);
    const context = Hash(p).init(&pk_seed);
    var block: [sha256.block_bytes]u8 = @splat(0);
    block[0..p.n].* = pk_seed;
    var expected = sha256.iv;
    sha256.compress(&expected, &block);
    try testing.expectEqualSlices(u32, &expected, &context.midstate_sha256);
    const address = testAddress();
    var first: [p.n]u8 = undefined;
    var second: [p.n]u8 = undefined;
    context.f(&address, &pk_seed, &first);
    context.f(&address, &pk_seed, &second);
    try testing.expectEqualSlices(u8, &first, &second);
    try testing.expectEqualSlices(u32, &expected, &context.midstate_sha256);
}

test "SHAKE F, H, T and PRF equal std's SHAKE256 over PK.seed || ADRS || M for every n" {
    const StdShake256 = std.crypto.hash.sha3.Shake256;
    inline for (.{ params.shake_128s, params.shake_192s, params.shake_256s }) |p| {
        const n = p.n;
        var pk_seed: [n]u8 = undefined;
        for (&pk_seed, 0..) |*byte, index| byte.* = @truncate(index * 13 + 5);
        const context = Hash(p).init(&pk_seed);
        const address = testAddress();
        var full: [address_mod.bytes_full]u8 = undefined;
        address.toBytes(&full);
        var input: [40 * n]u8 = undefined;
        for (&input, 0..) |*byte, index| byte.* = @truncate(index * 7 + 1);
        for ([_]usize{ 1, 2, 3, 35, 40 }) |blocks| {
            var expected: [n]u8 = undefined;
            var std_hasher = StdShake256.init(.{});
            std_hasher.update(&pk_seed);
            std_hasher.update(&full);
            std_hasher.update(input[0 .. blocks * n]);
            std_hasher.final(&expected);
            var actual: [n]u8 = undefined;
            switch (blocks) {
                1 => context.f(&address, input[0..n], &actual),
                2 => context.h(&address, input[0..n], input[n .. 2 * n], &actual),
                else => context.t(&address, input[0 .. blocks * n], &actual),
            }
            try testing.expectEqualSlices(u8, &expected, &actual);
            context.t(&address, input[0 .. blocks * n], &actual);
            try testing.expectEqualSlices(u8, &expected, &actual);
        }
        var prf_out: [n]u8 = undefined;
        context.prf(&address, input[0..n], &prf_out);
        var f_out: [n]u8 = undefined;
        context.f(&address, input[0..n], &f_out);
        try testing.expectEqualSlices(u8, &f_out, &prf_out);
    }
}

test "categories 3 and 5: H, T_l, PRF_msg and H_msg equal std SHA-512 over the FIPS 205 inputs" {
    inline for (.{ params.sha2_192s, params.sha2_256f }) |p| {
        const n = p.n;
        const Sha512 = std.crypto.hash.sha2.Sha512;
        const pk_seed: [n]u8 = @splat(0x5c);
        const context = Hash(p).init(&pk_seed);
        const address = testAddress();
        var compressed: [address_mod.bytes_compressed]u8 = undefined;
        address.toCompressed(&compressed);
        var input: [5 * n]u8 = undefined;
        for (&input, 0..) |*byte, index| byte.* = @truncate(index * 13 + 5);
        for ([_]usize{ 2, 3, 5 }) |blocks| {
            var hasher = Sha512.init(.{});
            hasher.update(&pk_seed);
            hasher.update(&@as([sha512.block_bytes - n]u8, @splat(0)));
            hasher.update(&compressed);
            hasher.update(input[0 .. blocks * n]);
            var expected: [sha512.digest_bytes]u8 = undefined;
            hasher.final(&expected);
            var actual: [n]u8 = undefined;
            context.t(&address, input[0 .. blocks * n], &actual);
            try testing.expectEqualSlices(u8, expected[0..n], &actual);
            if (blocks == 2) {
                context.h(&address, input[0..n], input[n .. 2 * n], &actual);
                try testing.expectEqualSlices(u8, expected[0..n], &actual);
            }
        }
        const message = Message.init(&.{ "split ", "message" });
        var prf_out: [n]u8 = undefined;
        Hash(p).prfMessage(input[0..n], input[n .. 2 * n], &message, &prf_out);
        var mac: [Sha512.digest_length]u8 = undefined;
        std.crypto.auth.hmac.Hmac(Sha512).create(&mac, input[n .. 2 * n] ++ "split message", input[0..n]);
        try testing.expectEqualSlices(u8, mac[0..n], &prf_out);
        var digest: [p.m]u8 = undefined;
        Hash(p).hashMessage(input[0..n], &pk_seed, input[2 * n .. 3 * n], &message, &digest);
        var inner: [Sha512.digest_length]u8 = undefined;
        Sha512.hash(input[0..n] ++ pk_seed ++ input[2 * n .. 3 * n] ++ "split message", &inner, .{});
        var expected_digest: [Sha512.digest_length]u8 = undefined;
        Sha512.hash(input[0..n] ++ pk_seed ++ inner ++ [_]u8{ 0, 0, 0, 0 }, &expected_digest, .{});
        try testing.expectEqualSlices(u8, expected_digest[0..p.m], &digest);
    }
}
