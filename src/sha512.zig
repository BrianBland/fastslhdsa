//! SHA-512 (FIPS 180-4 section 6.4): single-block compression, streaming hashing and the
//! transposed multi-buffer of sha512/multi.zig. SLH-DSA categories 3 and 5 use it for H,
//! T_l, H_msg and PRF_msg.

const std = @import("std");
const assert = std.debug.assert;

pub const multi = @import("sha512/multi.zig");
pub const aarch64 = @import("sha512/aarch64.zig");
pub const scheduled = @import("sha512/scheduled.zig");

pub const block_bytes = 128;
pub const digest_bytes = 64;
pub const word_bytes = 8;
pub const block_words = block_bytes / word_bytes;
pub const state_words = 8;
/// The 128-bit message length field; lengths here stay below 2^64 bits, so its high
/// word is zero.
pub const length_field_bytes = 16;
pub const length_bytes_max: u64 = std.math.maxInt(u64) / 8;
pub const padding_byte: u8 = 0x80;
pub const rounds_count = 80;

pub const State = [state_words]u64;

pub const iv: State = .{
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
};

pub const round_constants = [rounds_count]u64{
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

/// Compresses one block with the aarch64 SHA-512 instructions when the target enables
/// them at comptime, else the portable code.
pub fn compress(state: *State, block: *const [block_bytes]u8) void {
    if (aarch64.enabled_comptime) return aarch64.compress(state, block);
    compressPortable(state, block);
}

/// Compresses whole blocks in order: on x86_64 with AVX-512 or AVX2 with the schedules of
/// several blocks computed together (sha512/scheduled.zig), else block by block.
pub fn compressBlocks(state: *State, blocks: []const [block_bytes]u8) void {
    if (!aarch64.enabled_comptime and scheduled.enabled_comptime) return scheduled.compressBlocks(state, blocks);
    for (blocks) |*block| compress(state, block);
}

inline fn rotr(x: u64, comptime bits: u6) u64 {
    return std.math.rotr(u64, x, bits);
}

pub fn compressPortable(state: *State, block: *const [block_bytes]u8) void {
    var window: [block_words]u64 = undefined;
    for (&window, 0..) |*word, index| word.* = std.mem.readInt(u64, block[index * word_bytes ..][0..word_bytes], .big);
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    var f = state[5];
    var g = state[6];
    var h = state[7];
    inline for (0..rounds_count) |round| {
        const slot = round % block_words;
        if (round >= block_words) {
            const minus_2 = window[(slot + block_words - 2) % block_words];
            const minus_7 = window[(slot + block_words - 7) % block_words];
            const minus_15 = window[(slot + block_words - 15) % block_words];
            const sigma0 = rotr(minus_15, 1) ^ rotr(minus_15, 8) ^ (minus_15 >> 7);
            const sigma1 = rotr(minus_2, 19) ^ rotr(minus_2, 61) ^ (minus_2 >> 6);
            window[slot] +%= sigma0 +% minus_7 +% sigma1;
        }
        const sum1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const choose = g ^ (e & (f ^ g));
        const temp1 = h +% sum1 +% choose +% round_constants[round] +% window[slot];
        const sum0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const majority = (a & b) | (c & (a | b));
        h = g;
        g = f;
        f = e;
        e = d +% temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 +% sum0 +% majority;
    }
    state[0] +%= a;
    state[1] +%= b;
    state[2] +%= c;
    state[3] +%= d;
    state[4] +%= e;
    state[5] +%= f;
    state[6] +%= g;
    state[7] +%= h;
}

/// The first out.len bytes of the digest of state, out.len a multiple of the word size.
pub fn stateToDigestPrefix(state: *const State, out: []u8) void {
    assert(out.len % word_bytes == 0);
    assert(out.len <= digest_bytes);
    for (0..out.len / word_bytes) |index| {
        std.mem.writeInt(u64, out[index * word_bytes ..][0..word_bytes], state[index], .big);
    }
}

pub fn stateToDigest(state: *const State, digest: *[digest_bytes]u8) void {
    stateToDigestPrefix(state, digest);
}

pub const Streaming = struct {
    state: State,
    buffer: [block_bytes]u8,
    buffered_bytes: u8,
    length_bytes: u64,

    pub fn init() Streaming {
        return .{ .state = iv, .buffer = undefined, .buffered_bytes = 0, .length_bytes = 0 };
    }

    /// Continues from state after length_bytes (whole blocks) of absorbed input.
    pub fn initMidstate(state: State, length_bytes: u64) Streaming {
        assert(length_bytes % block_bytes == 0);
        return .{ .state = state, .buffer = undefined, .buffered_bytes = 0, .length_bytes = length_bytes };
    }

    pub fn update(self: *Streaming, data: []const u8) void {
        assert(self.buffered_bytes < block_bytes);
        assert(data.len <= length_bytes_max - self.length_bytes);
        self.length_bytes += data.len;
        var rest = data;
        if (self.buffered_bytes > 0) {
            const take = @min(rest.len, block_bytes - self.buffered_bytes);
            @memcpy(self.buffer[self.buffered_bytes..][0..take], rest[0..take]);
            self.buffered_bytes += @intCast(take);
            rest = rest[take..];
            if (self.buffered_bytes < block_bytes) return;
            compress(&self.state, &self.buffer);
            self.buffered_bytes = 0;
        }
        const full_bytes = rest.len - rest.len % block_bytes;
        if (full_bytes > 0) {
            compressBlocks(&self.state, @ptrCast(rest[0..full_bytes]));
            rest = rest[full_bytes..];
        }
        @memcpy(self.buffer[0..rest.len], rest);
        self.buffered_bytes = @intCast(rest.len);
        assert(self.buffered_bytes < block_bytes);
    }

    /// Pads, compresses the last block(s) and writes the first out.len digest bytes.
    pub fn finalPrefix(self: *Streaming, out: []u8) void {
        assert(self.buffered_bytes < block_bytes);
        const length_bits = self.length_bytes * 8;
        var used: usize = self.buffered_bytes;
        self.buffer[used] = padding_byte;
        used += 1;
        if (used > block_bytes - length_field_bytes) {
            @memset(self.buffer[used..], 0);
            compress(&self.state, &self.buffer);
            used = 0;
        }
        @memset(self.buffer[used .. block_bytes - word_bytes], 0);
        std.mem.writeInt(u64, self.buffer[block_bytes - word_bytes ..][0..word_bytes], length_bits, .big);
        compress(&self.state, &self.buffer);
        stateToDigestPrefix(&self.state, out);
        self.* = undefined;
    }

    pub fn final(self: *Streaming, digest: *[digest_bytes]u8) void {
        self.finalPrefix(digest);
    }
};

pub fn hash(data: []const u8, digest: *[digest_bytes]u8) void {
    var streaming = Streaming.init();
    streaming.update(data);
    streaming.final(digest);
}

const testing = std.testing;

fn expectHex(comptime hex: []const u8, digest: *const [digest_bytes]u8) !void {
    var expected: [digest_bytes]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, hex);
    try testing.expectEqualSlices(u8, &expected, digest);
}

test "sha512 FIPS 180-4 example vectors" {
    var digest: [digest_bytes]u8 = undefined;
    hash("abc", &digest);
    try expectHex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", &digest);
    hash("", &digest);
    try expectHex("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", &digest);
    hash("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &digest);
    try expectHex("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909", &digest);
    var streaming = Streaming.init();
    const chunk: [1000]u8 = @splat('a');
    for (0..1000) |_| streaming.update(&chunk);
    streaming.final(&digest);
    try expectHex("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b", &digest);
}

test "sha512 matches std across lengths and split points" {
    var data: [600]u8 = undefined;
    for (&data, 0..) |*byte, index| byte.* = @truncate(index *% 131 +% 7);
    for (0..data.len + 1) |length| {
        var expected: [digest_bytes]u8 = undefined;
        std.crypto.hash.sha2.Sha512.hash(data[0..length], &expected, .{});
        var actual: [digest_bytes]u8 = undefined;
        hash(data[0..length], &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
        const split = length / 3;
        var streaming = Streaming.init();
        streaming.update(data[0..split]);
        streaming.update(data[split..length]);
        streaming.final(&actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "portable and selected compression agree" {
    var prng = std.Random.DefaultPrng.init(0x5a512_0001);
    const random = prng.random();
    for (0..64) |_| {
        var block: [block_bytes]u8 = undefined;
        random.bytes(&block);
        var expected: State = undefined;
        for (&expected) |*word| word.* = random.int(u64);
        var actual = expected;
        compressPortable(&expected, &block);
        compress(&actual, &block);
        try testing.expectEqual(expected, actual);
    }
}

test {
    _ = multi;
    _ = aarch64;
    _ = scheduled;
}
