const std = @import("std");
const assert = std.debug.assert;

pub const backend = @import("sha256/backend.zig");
pub const x86 = @import("sha256/x86.zig");
pub const aarch64 = @import("sha256/aarch64.zig");
pub const multi = @import("sha256/multi.zig");
pub const scheduled = @import("sha256/scheduled.zig");

pub const block_bytes = 64;
pub const digest_bytes = 32;
pub const length_bytes_max: u64 = std.math.maxInt(u64) / 8;

pub const State = [8]u32;

pub const iv: State = .{
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

pub const rounds_count = 64;
pub const schedule_words_window = 16;
pub const length_field_bytes = 8;
pub const padding_byte: u8 = 0x80;

pub const round_constants = [rounds_count]u32{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

/// Compresses one block with the fastest single-stream backend the target enables at comptime.
pub fn compress(state: *State, block: *const [block_bytes]u8) void {
    backend.compressWith(backend.native, state, block);
}

/// Compresses consecutive whole blocks with the fastest single-stream backend.
pub fn compressBlocks(state: *State, blocks: []const [block_bytes]u8) void {
    backend.compressBlocksWith(backend.native, state, blocks);
}

pub fn compressPortable(state: *State, block: *const [block_bytes]u8) void {
    var schedule: [rounds_count]u32 = undefined;
    for (0..schedule_words_window) |index| {
        schedule[index] = std.mem.readInt(u32, block[index * 4 ..][0..4], .big);
    }
    for (schedule_words_window..rounds_count) |index| {
        const s0 = std.math.rotr(u32, schedule[index - 15], 7) ^
            std.math.rotr(u32, schedule[index - 15], 18) ^ (schedule[index - 15] >> 3);
        const s1 = std.math.rotr(u32, schedule[index - 2], 17) ^
            std.math.rotr(u32, schedule[index - 2], 19) ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16] +% s0 +% schedule[index - 7] +% s1;
    }
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    var f = state[5];
    var g = state[6];
    var h = state[7];
    for (0..rounds_count) |index| {
        const sum1 = std.math.rotr(u32, e, 6) ^ std.math.rotr(u32, e, 11) ^ std.math.rotr(u32, e, 25);
        const choose = (e & f) ^ (~e & g);
        const temp1 = h +% sum1 +% choose +% round_constants[index] +% schedule[index];
        const sum0 = std.math.rotr(u32, a, 2) ^ std.math.rotr(u32, a, 13) ^ std.math.rotr(u32, a, 22);
        const majority = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = sum0 +% majority;
        h = g;
        g = f;
        f = e;
        e = d +% temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 +% temp2;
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

pub fn stateToDigest(state: *const State, digest: *[digest_bytes]u8) void {
    for (state, 0..) |word, index| {
        std.mem.writeInt(u32, digest[index * 4 ..][0..4], word, .big);
    }
}

pub const Streaming = struct {
    state: State,
    buffer: [block_bytes]u8,
    buffered_bytes: u8,
    length_bytes: u64,

    pub fn init() Streaming {
        return .{ .state = iv, .buffer = undefined, .buffered_bytes = 0, .length_bytes = 0 };
    }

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
        const whole_blocks = rest.len / block_bytes;
        if (whole_blocks > 0) {
            const blocks: [*]const [block_bytes]u8 = @ptrCast(rest.ptr);
            compressBlocks(&self.state, blocks[0..whole_blocks]);
            rest = rest[whole_blocks * block_bytes ..];
        }
        @memcpy(self.buffer[0..rest.len], rest);
        self.buffered_bytes = @intCast(rest.len);
        assert(self.buffered_bytes < block_bytes);
    }

    pub fn final(self: *Streaming, digest: *[digest_bytes]u8) void {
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
        @memset(self.buffer[used .. block_bytes - length_field_bytes], 0);
        std.mem.writeInt(u64, self.buffer[block_bytes - length_field_bytes ..][0..8], length_bits, .big);
        compress(&self.state, &self.buffer);
        stateToDigest(&self.state, digest);
        self.* = undefined;
    }
};

pub fn hash(data: []const u8, digest: *[digest_bytes]u8) void {
    var streaming = Streaming.init();
    streaming.update(data);
    streaming.final(digest);
}

test "sha256 matches std across lengths and split points" {
    var data: [300]u8 = undefined;
    for (&data, 0..) |*byte, index| byte.* = @truncate(index *% 131 +% 7);
    for (0..data.len + 1) |length| {
        var expected: [digest_bytes]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data[0..length], &expected, .{});
        var actual: [digest_bytes]u8 = undefined;
        hash(data[0..length], &actual);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
        const split = length / 3;
        var streaming = Streaming.init();
        streaming.update(data[0..split]);
        streaming.update(data[split..length]);
        streaming.final(&actual);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test {
    _ = backend;
    _ = x86;
    _ = aarch64;
    _ = multi;
    _ = scheduled;
}
