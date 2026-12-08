//! AArch64 SHA2 crypto extension (sha256h, sha256h2, sha256su0, sha256su1): single-stream
//! compression and interleaved independent streams. Every asm block enables the extension
//! itself, so a generic build can use it after detect confirms the running CPU has it.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");

pub const compiles = builtin.cpu.arch == .aarch64 and builtin.zig_backend == .stage2_llvm;
pub const enabled_comptime = compiles and builtin.cpu.has(.aarch64, .sha2);

pub const Vector = @Vector(4, u32);
pub const vector_words = 4;
pub const block_vectors = sha256.block_bytes / (vector_words * 4);
const quads_count = sha256.rounds_count / vector_words;
pub const streams_max = 8;
/// Comptime unrolling budget: 16 quads times streams_max streams of inlined helpers.
const unroll_branch_quota = 20_000;

/// Working state: abcd holds lanes {a, b, c, d}, efgh holds lanes {e, f, g, h}.
pub const Packed = struct {
    abcd: Vector,
    efgh: Vector,
};

/// Block words in schedule order: vector i holds W[4i .. 4i+4] with lane j = W[4i+j].
pub const BlockWords = [block_vectors]Vector;

pub fn pack(state: *const sha256.State) Packed {
    return .{ .abcd = state[0..4].*, .efgh = state[4..8].* };
}

pub fn unpack(packed_state: Packed) sha256.State {
    var state: sha256.State = undefined;
    state[0..4].* = packed_state.abcd;
    state[4..8].* = packed_state.efgh;
    return state;
}

pub inline fn loadBlock(block: *const [sha256.block_bytes]u8) BlockWords {
    var words: BlockWords = undefined;
    inline for (0..block_vectors) |index| {
        const raw: Vector = @bitCast(block[index * 16 ..][0..16].*);
        words[index] = @byteSwap(raw);
    }
    return words;
}

pub fn compress(state: *sha256.State, block: *const [sha256.block_bytes]u8) void {
    var states = [1]sha256.State{state.*};
    compressBlocks(1, &states, @ptrCast(block));
    state.* = states[0];
}

/// Compresses consecutive blocks into one state, keeping it packed in registers across blocks.
pub fn compressMany(state: *sha256.State, blocks: []const [sha256.block_bytes]u8) void {
    @setEvalBranchQuota(unroll_branch_quota);
    if (blocks.len == 0) return;
    const initial = pack(state);
    var state_abcd = initial.abcd;
    var state_efgh = initial.efgh;
    for (blocks) |*block| {
        var abcd = state_abcd;
        var efgh = state_efgh;
        var window = loadBlock(block);
        inline for (0..quads_count) |quad| {
            const slot = quad % block_vectors;
            const constants: Vector = sha256.round_constants[quad * vector_words ..][0..vector_words].*;
            const scheduled = window[slot] +% constants;
            const abcd_before = abcd;
            abcd = hashLow(abcd_before, efgh, scheduled);
            efgh = hashHigh(efgh, abcd_before, scheduled);
            if (quad + block_vectors < quads_count) {
                window[slot] = scheduleNext(&window, slot);
            }
        }
        state_abcd +%= abcd;
        state_efgh +%= efgh;
    }
    state.* = unpack(.{ .abcd = state_abcd, .efgh = state_efgh });
}

/// Compresses one block into each of stream_count independent states.
pub fn compressBlocks(
    comptime stream_count: usize,
    states: *[stream_count]sha256.State,
    blocks: *const [stream_count][sha256.block_bytes]u8,
) void {
    var packed_states: [stream_count]Packed = undefined;
    var words: [stream_count]BlockWords = undefined;
    inline for (0..stream_count) |stream| {
        packed_states[stream] = pack(&states[stream]);
        words[stream] = loadBlock(&blocks[stream]);
    }
    compressStreams(stream_count, &packed_states, &words);
    inline for (0..stream_count) |stream| states[stream] = unpack(packed_states[stream]);
}

/// Compresses stream_count independent packed states, interleaving their rounds.
pub fn compressStreams(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    words: *const [stream_count]BlockWords,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    @setEvalBranchQuota(unroll_branch_quota);
    var abcd: [stream_count]Vector = undefined;
    var efgh: [stream_count]Vector = undefined;
    var window: [stream_count]BlockWords = words.*;
    inline for (0..stream_count) |stream| {
        abcd[stream] = states[stream].abcd;
        efgh[stream] = states[stream].efgh;
    }
    inline for (0..quads_count) |quad| {
        const slot = quad % block_vectors;
        const constants: Vector = sha256.round_constants[quad * vector_words ..][0..vector_words].*;
        inline for (0..stream_count) |stream| {
            const scheduled = window[stream][slot] +% constants;
            const abcd_before = abcd[stream];
            abcd[stream] = hashLow(abcd_before, efgh[stream], scheduled);
            efgh[stream] = hashHigh(efgh[stream], abcd_before, scheduled);
        }
        if (quad + block_vectors < quads_count) {
            inline for (0..stream_count) |stream| {
                window[stream][slot] = scheduleNext(&window[stream], slot);
            }
        }
    }
    inline for (0..stream_count) |stream| {
        states[stream].abcd +%= abcd[stream];
        states[stream].efgh +%= efgh[stream];
    }
}

/// W[t .. t+4] from the window slots holding W[t-16 .. t].
inline fn scheduleNext(window: *const BlockWords, comptime slot: usize) Vector {
    const words_0 = window[slot];
    const words_4 = window[(slot + 1) % block_vectors];
    const words_8 = window[(slot + 2) % block_vectors];
    const words_12 = window[(slot + 3) % block_vectors];
    const partial = asm (extension ++ "sha256su0.4s %[words_0], %[words_4]"
        : [words_0] "=w" (-> Vector),
        : [_] "0" (words_0),
          [words_4] "w" (words_4),
    );
    return asm (extension ++ "sha256su1.4s %[partial], %[words_8], %[words_12]"
        : [partial] "=w" (-> Vector),
        : [_] "0" (partial),
          [words_8] "w" (words_8),
          [words_12] "w" (words_12),
    );
}

const extension = ".arch_extension sha2\n";

inline fn hashLow(abcd: Vector, efgh: Vector, scheduled: Vector) Vector {
    return asm (extension ++ "sha256h.4s %[abcd], %[efgh], %[scheduled]"
        : [abcd] "=w" (-> Vector),
        : [_] "0" (abcd),
          [efgh] "w" (efgh),
          [scheduled] "w" (scheduled),
    );
}

inline fn hashHigh(efgh: Vector, abcd_before: Vector, scheduled: Vector) Vector {
    return asm (extension ++ "sha256h2.4s %[efgh], %[abcd], %[scheduled]"
        : [efgh] "=w" (-> Vector),
        : [_] "0" (efgh),
          [abcd] "w" (abcd_before),
          [scheduled] "w" (scheduled),
    );
}

/// Whether the running CPU has the SHA2 extension (Linux auxiliary vector).
pub fn detect() bool {
    if (!compiles) return false;
    if (builtin.os.tag != .linux) return enabled_comptime;
    const hwcap = std.os.linux.getauxval(std.elf.AT.HWCAP);
    return hwcap & std.os.linux.HWCAP.SHA2 != 0;
}

const test_seed: u64 = 0x5a256_0003;
const test_rounds_count = 256;
const test_stream_counts = [_]usize{ 1, 2, 3, 4, streams_max };

fn skipUnlessSupported() !void {
    if (!compiles) return error.SkipZigTest;
    if (enabled_comptime) {
        try std.testing.expect(detect());
        return;
    }
    if (!detect()) return error.SkipZigTest;
}

test "detect matches the comptime features" {
    if (!compiles) return error.SkipZigTest;
    if (enabled_comptime) try std.testing.expect(detect());
}

test "pack and unpack are inverse" {
    const state: sha256.State = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectEqual(state, unpack(pack(&state)));
}

fn expectStreamsMatchPortable(comptime stream_count: usize, random: std.Random) !void {
    var states: [stream_count]sha256.State = undefined;
    var blocks: [stream_count][sha256.block_bytes]u8 = undefined;
    var expected: [stream_count]sha256.State = undefined;
    for (0..stream_count) |stream| {
        for (&states[stream]) |*word| word.* = random.int(u32);
        random.bytes(&blocks[stream]);
        expected[stream] = states[stream];
        sha256.compressPortable(&expected[stream], &blocks[stream]);
    }
    compressBlocks(stream_count, &states, &blocks);
    for (0..stream_count) |stream| {
        try std.testing.expectEqualSlices(u32, &expected[stream], &states[stream]);
    }
}

test "sha2 extension single and interleaved streams match portable" {
    if (!compiles) return error.SkipZigTest;
    try skipUnlessSupported();
    var prng = std.Random.DefaultPrng.init(test_seed);
    const random = prng.random();
    for (0..test_rounds_count) |_| {
        var state: sha256.State = undefined;
        for (&state) |*word| word.* = random.int(u32);
        var block: [sha256.block_bytes]u8 = undefined;
        random.bytes(&block);
        var expected = state;
        sha256.compressPortable(&expected, &block);
        compress(&state, &block);
        try std.testing.expectEqualSlices(u32, &expected, &state);
        inline for (test_stream_counts) |stream_count| {
            try expectStreamsMatchPortable(stream_count, random);
        }
    }
    var many_blocks: [17][sha256.block_bytes]u8 = undefined;
    random.bytes(std.mem.asBytes(&many_blocks));
    for (0..many_blocks.len + 1) |count| {
        var expected: sha256.State = undefined;
        for (&expected) |*word| word.* = random.int(u32);
        var actual = expected;
        for (many_blocks[0..count]) |*block| sha256.compressPortable(&expected, block);
        compressMany(&actual, many_blocks[0..count]);
        try std.testing.expectEqualSlices(u32, &expected, &actual);
    }
}
