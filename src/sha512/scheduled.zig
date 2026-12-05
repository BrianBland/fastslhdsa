//! SHA-512 of long messages on x86_64 with AVX-512 or AVX2: the message schedules (W[t] +
//! K[t]) of up to schedule_lanes consecutive blocks are computed together, one block per
//! vector lane, then each block's rounds run as scalar code that reads its words from memory
//! and orders its additions so that the a and e recurrences are each four operations deep.
//! T_l of SLH-DSA categories 3 and 5 (10 to 17 blocks per WOTS+ key) and T_k use it.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha512 = @import("../sha512.zig");

const has_avx512 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx512f);
const has_avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);
pub const enabled_comptime = has_avx512 or has_avx2;
/// Blocks scheduled at once: one 512-bit or 256-bit vector of 64-bit words.
pub const schedule_lanes: usize = if (has_avx512) 8 else 4;

const Lane = @Vector(schedule_lanes, u64);
const block_words = sha512.block_words;
const rounds_count = sha512.rounds_count;
/// Comptime unrolling budget: 80 rounds of inlined helpers.
const unroll_branch_quota = 20_000;

/// W[t] + K[t] of round t for block b at words[t][b].
const Schedule = [rounds_count][schedule_lanes]u64;

inline fn rotrLane(x: Lane, comptime bits: u6) Lane {
    return std.math.rotr(Lane, x, bits);
}

inline fn sigma0(x: Lane) Lane {
    return rotrLane(x, 1) ^ rotrLane(x, 8) ^ (x >> @splat(7));
}

inline fn sigma1(x: Lane) Lane {
    return rotrLane(x, 19) ^ rotrLane(x, 61) ^ (x >> @splat(6));
}

/// The schedules of blocks (at most schedule_lanes; lanes past them repeat the last block).
fn schedule(blocks: []const [sha512.block_bytes]u8, out: *Schedule) void {
    @setEvalBranchQuota(unroll_branch_quota);
    assert(blocks.len >= 1);
    assert(blocks.len <= schedule_lanes);
    var columns: [block_words][schedule_lanes]u64 = undefined;
    for (0..schedule_lanes) |lane| {
        const block = &blocks[@min(lane, blocks.len - 1)];
        inline for (0..block_words) |index| {
            columns[index][lane] = std.mem.readInt(u64, block[index * sha512.word_bytes ..][0..sha512.word_bytes], .big);
        }
    }
    var window: [block_words]Lane = undefined;
    inline for (0..block_words) |index| window[index] = columns[index];
    inline for (0..rounds_count) |round| {
        const slot = round % block_words;
        if (round >= block_words) {
            const minus_2 = window[(slot + block_words - 2) % block_words];
            const minus_7 = window[(slot + block_words - 7) % block_words];
            const minus_15 = window[(slot + block_words - 15) % block_words];
            window[slot] = (window[slot] +% sigma0(minus_15)) +% (minus_7 +% sigma1(minus_2));
        }
        out[round] = window[slot] +% @as(Lane, @splat(sha512.round_constants[round]));
    }
}

inline fn rotr(x: u64, comptime bits: u6) u64 {
    return std.math.rotr(u64, x, bits);
}

inline fn bigSigma0(x: u64) u64 {
    return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39);
}

inline fn bigSigma1(x: u64) u64 {
    return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41);
}

/// The value unchanged, as an opaque register so the compiler keeps the order of the
/// additions around it.
inline fn pinned(x: u64) u64 {
    return asm (""
        : [out] "=r" (-> u64),
        : [in] "0" (x),
    );
}

/// x + the scheduled word of round for the block whose column starts at words, read as the
/// memory operand of the addition.
inline fn addScheduled(x: u64, words: [*]const u64, comptime round: usize) u64 {
    comptime assert(round < rounds_count);
    return asm (std.fmt.comptimePrint("addq {d}(%[words]), %[out]", .{round * schedule_lanes * sha512.word_bytes})
        : [out] "=r" (-> u64),
        : [in] "0" (x),
          [words] "r" (words),
        : .{ .cc = true, .memory = true });
}

/// The rounds of one block whose scheduled words are words[t * schedule_lanes].
fn rounds(state: *sha512.State, words: [*]const u64) void {
    @setEvalBranchQuota(unroll_branch_quota);
    var a = state[0];
    var b = state[1];
    var c = state[2];
    var d = state[3];
    var e = state[4];
    var f = state[5];
    var g = state[6];
    var h = state[7];
    inline for (0..rounds_count) |round| {
        // e' = ((h + W + K + d) + Ch) + Sigma1 and a' = ((e' - d) + Maj) + Sigma0, with
        // Maj = (a & (b | c)) | (b & c) two operations after a.
        const early = pinned(addScheduled(h, words, round) +% d);
        const choose = g ^ (e & (f ^ g));
        const e_next = pinned(pinned(early +% choose) +% bigSigma1(e));
        const majority = (a & (b | c)) | (b & c);
        const a_next = pinned(pinned(e_next -% d) +% majority) +% bigSigma0(a);
        h = g;
        g = f;
        f = e;
        e = e_next;
        d = c;
        c = b;
        b = a;
        a = a_next;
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

/// Compresses blocks in order into state.
pub fn compressBlocks(state: *sha512.State, blocks: []const [sha512.block_bytes]u8) void {
    comptime assert(enabled_comptime);
    var words: Schedule align(64) = undefined;
    var first: usize = 0;
    while (first < blocks.len) : (first += schedule_lanes) {
        const chunk = blocks[first..@min(blocks.len, first + schedule_lanes)];
        schedule(chunk, &words);
        for (0..chunk.len) |lane| {
            const column: [*]const u64 = @ptrCast(&words[0][lane]);
            rounds(state, column);
        }
    }
}

test "multi-block compression matches portable for every block count" {
    if (!enabled_comptime) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x5a512_5c4e);
    const random = prng.random();
    const blocks_max = 3 * schedule_lanes + 1;
    var blocks: [blocks_max][sha512.block_bytes]u8 = undefined;
    random.bytes(std.mem.asBytes(&blocks));
    for (1..blocks_max + 1) |count| {
        var expected: sha512.State = undefined;
        for (&expected) |*word| word.* = random.int(u64);
        var actual = expected;
        for (blocks[0..count]) |*block| sha512.compressPortable(&expected, block);
        compressBlocks(&actual, blocks[0..count]);
        try std.testing.expectEqual(expected, actual);
    }
}
