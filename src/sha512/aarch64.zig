//! AArch64 SHA-512 extension (FEAT_SHA512: sha512h, sha512h2, sha512su0, sha512su1):
//! single-stream compression and interleaved independent streams, two rounds per step.
//! Every asm block enables the extension itself, so a generic build can use it after
//! detect confirms the running CPU has it.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha512 = @import("../sha512.zig");

pub const compiles = builtin.cpu.arch == .aarch64 and builtin.zig_backend == .stage2_llvm;
/// LLVM's sha3 feature carries the SHA-512 instructions.
pub const enabled_comptime = compiles and builtin.cpu.has(.aarch64, .sha3);

pub const Vector = @Vector(2, u64);
pub const vector_words = 2;
pub const block_vectors = sha512.block_words / vector_words;
const steps_count = sha512.rounds_count / vector_words;
/// Steps whose message vector is rescheduled for a later step.
const schedule_steps_count = steps_count - block_vectors;
pub const streams_max = 8;
/// Interleaving more than 2 streams exceeds the 32 NEON registers (12 vectors per stream).
const max_interleaved = 2;
/// Comptime unrolling budget: 40 steps times streams_max streams of inlined helpers.
const unroll_branch_quota = 40_000;
const round_constants_vectors: [steps_count]Vector align(16) = blk: {
    var out: [steps_count]Vector = undefined;
    for (0..steps_count) |step| {
        out[step] = sha512.round_constants[step * vector_words ..][0..vector_words].*;
    }
    break :blk out;
};

/// Working state as {a, b}, {c, d}, {e, f}, {g, h}.
pub const Packed = [4]Vector;

/// Block words in schedule order: vector i holds W[2i] in lane 0 and W[2i + 1] in lane 1.
pub const BlockWords = [block_vectors]Vector;

pub fn pack(state: *const sha512.State) Packed {
    return .{ state[0..2].*, state[2..4].*, state[4..6].*, state[6..8].* };
}

pub fn unpack(packed_state: Packed) sha512.State {
    var state: sha512.State = undefined;
    inline for (0..4) |index| state[index * vector_words ..][0..vector_words].* = packed_state[index];
    return state;
}

pub fn loadBlock(block: *const [sha512.block_bytes]u8) BlockWords {
    var words: BlockWords = undefined;
    inline for (0..block_vectors) |index| {
        const raw: Vector = @bitCast(block[index * 16 ..][0..16].*);
        words[index] = @byteSwap(raw);
    }
    return words;
}

pub fn compress(state: *sha512.State, block: *const [sha512.block_bytes]u8) void {
    var states = [1]sha512.State{state.*};
    compressBlocks(1, &states, @ptrCast(block));
    state.* = states[0];
}

/// Compresses one block into each of stream_count independent states.
pub fn compressBlocks(
    comptime stream_count: usize,
    states: *[stream_count]sha512.State,
    blocks: *const [stream_count][sha512.block_bytes]u8,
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

/// Compresses stream_count independent packed states, interleaving up to max_interleaved at once.
pub fn compressStreams(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    words: *const [stream_count]BlockWords,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        comptime var offset: usize = 0;
        inline while (offset < stream_count) : (offset += max_interleaved) {
            const chunk = @min(max_interleaved, stream_count - offset);
            compressStreamsChunk(chunk, states[offset..][0..chunk], words[offset..][0..chunk]);
        }
        return;
    }
    compressStreamsChunk(stream_count, states, words);
}

/// Compresses the first `valid` packed states, skipping trailing inactive lanes.
pub fn compressStreamsValid(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    words: *const [stream_count]BlockWords,
    valid: usize,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    assert(valid >= 1 and valid <= stream_count);
    var offset: usize = 0;
    while (offset + max_interleaved <= valid) : (offset += max_interleaved) {
        compressStreamsChunk(max_interleaved, states[offset..][0..max_interleaved], words[offset..][0..max_interleaved]);
    }
    if (offset < valid) {
        assert(valid - offset == 1);
        compressStreamsChunk(1, states[offset..][0..1], words[offset..][0..1]);
    }
}

/// Advances one packed state through step 0 (rounds 0..1) using words0 = {W[0], W[1]}.
pub inline fn step0(state: Packed, words0: Vector) Packed {
    return twoRounds(state, words0 +% round_constants_vectors[0]);
}

/// Compresses stream_count packed states sharing one initial midstate whose step 0 was precomputed in after_step0.
pub fn compressStreamsAfterStep0Uniform(
    comptime stream_count: usize,
    midstate: Packed,
    after_step0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        comptime var offset: usize = 0;
        inline while (offset < stream_count) : (offset += max_interleaved) {
            const chunk = @min(max_interleaved, stream_count - offset);
            compressStreamsAfterStep0UniformChunk(chunk, midstate, after_step0, words[offset..][0..chunk], out[offset..][0..chunk]);
        }
        return;
    }
    compressStreamsAfterStep0UniformChunk(stream_count, midstate, after_step0, words, out);
}

/// Compresses the first `valid` packed states sharing one initial midstate and step-0 state.
pub fn compressStreamsAfterStep0UniformValid(
    comptime stream_count: usize,
    midstate: Packed,
    after_step0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
    valid: usize,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    assert(valid >= 1 and valid <= stream_count);
    var offset: usize = 0;
    while (offset + max_interleaved <= valid) : (offset += max_interleaved) {
        compressStreamsAfterStep0UniformChunk(max_interleaved, midstate, after_step0, words[offset..][0..max_interleaved], out[offset..][0..max_interleaved]);
    }
    if (offset < valid) {
        assert(valid - offset == 1);
        compressStreamsAfterStep0UniformChunk(1, midstate, after_step0, words[offset..][0..1], out[offset..][0..1]);
    }
}

fn compressStreamsAfterStep0UniformChunk(
    comptime stream_count: usize,
    midstate: Packed,
    after_step0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= max_interleaved);
    @setEvalBranchQuota(unroll_branch_quota);
    var working: [stream_count]Packed = @splat(after_step0);
    var window: [stream_count]BlockWords = words.*;
    const k: *const [steps_count]Vector = &round_constants_vectors;
    inline for (0..stream_count) |stream| {
        window[stream][0] = scheduleNext(&window[stream], 0);
    }
    inline for (1..steps_count) |step| {
        const slot = step % block_vectors;
        const constants = k[step];
        inline for (0..stream_count) |stream| {
            const scheduled = window[stream][slot] +% constants;
            working[stream] = twoRounds(working[stream], scheduled);
            if (step < schedule_steps_count) window[stream][slot] = scheduleNext(&window[stream], slot);
        }
    }
    inline for (0..stream_count) |stream| {
        inline for (0..4) |index| out[stream][index] = midstate[index] +% working[stream][index];
    }
}

fn compressStreamsChunk(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    words: *const [stream_count]BlockWords,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= max_interleaved);
    @setEvalBranchQuota(unroll_branch_quota);
    var working: [stream_count]Packed = states.*;
    var window: [stream_count]BlockWords = words.*;
    const k: *const [steps_count]Vector = &round_constants_vectors;
    inline for (0..steps_count) |step| {
        const slot = step % block_vectors;
        const constants = k[step];
        inline for (0..stream_count) |stream| {
            const scheduled = window[stream][slot] +% constants;
            working[stream] = twoRounds(working[stream], scheduled);
            if (step < schedule_steps_count) window[stream][slot] = scheduleNext(&window[stream], slot);
        }
    }
    inline for (0..stream_count) |stream| {
        inline for (0..4) |index| states[stream][index] +%= working[stream][index];
    }
}

/// {x[1], y[0]}: the ext #8 of x and y.
inline fn straddle(x: Vector, y: Vector) Vector {
    return @shuffle(u64, x, y, [2]i32{ 1, ~@as(i32, 0) });
}

/// Rounds 2i and 2i + 1 with scheduled = {W[2i] + K[2i], W[2i + 1] + K[2i + 1]}.
inline fn twoRounds(state: Packed, scheduled: Vector) Packed {
    const ab = state[0];
    const cd = state[1];
    const ef = state[2];
    const gh = state[3];
    const gh_scheduled = gh +% straddle(scheduled, scheduled);
    const partial = asm (extension ++ "sha512h %[partial:q], %[fg:q], %[de].2d"
        : [partial] "=w" (-> Vector),
        : [_] "0" (gh_scheduled),
          [fg] "w" (straddle(ef, gh)),
          [de] "w" (straddle(cd, ef)),
    );
    const next_ab = asm (extension ++ "sha512h2 %[next:q], %[cd:q], %[ab].2d"
        : [next] "=w" (-> Vector),
        : [_] "0" (partial),
          [cd] "w" (cd),
          [ab] "w" (ab),
    );
    return .{ next_ab, ab, cd +% partial, ef };
}

/// W[t .. t+2] from the window slots holding W[t-16 .. t].
inline fn scheduleNext(window: *const BlockWords, comptime slot: usize) Vector {
    const words_0 = window[slot];
    const words_2 = window[(slot + 1) % block_vectors];
    const words_14 = window[(slot + 7) % block_vectors];
    const words_9 = straddle(window[(slot + 4) % block_vectors], window[(slot + 5) % block_vectors]);
    const partial = asm (extension ++ "sha512su0 %[words_0].2d, %[words_2].2d"
        : [words_0] "=w" (-> Vector),
        : [_] "0" (words_0),
          [words_2] "w" (words_2),
    );
    return asm (extension ++ "sha512su1 %[partial].2d, %[words_14].2d, %[words_9].2d"
        : [partial] "=w" (-> Vector),
        : [_] "0" (partial),
          [words_14] "w" (words_14),
          [words_9] "w" (words_9),
    );
}

const extension = ".arch_extension sha3\n";

/// Whether the running CPU has the SHA-512 extension (Linux auxiliary vector).
pub fn detect() bool {
    if (!compiles) return false;
    if (builtin.os.tag != .linux) return enabled_comptime;
    const hwcap = std.os.linux.getauxval(std.elf.AT.HWCAP);
    return hwcap & std.os.linux.HWCAP.SHA512 != 0;
}

const test_seed: u64 = 0x5a512_0003;
const test_rounds_count = 128;
const test_stream_counts = [_]usize{ 1, 2, 4, streams_max };

fn skipUnlessSupported() !void {
    if (!compiles) return error.SkipZigTest;
    if (enabled_comptime) {
        try std.testing.expect(detect());
        return;
    }
    if (!detect()) return error.SkipZigTest;
}

test "sha512 extension detect matches the comptime features" {
    if (!compiles) return error.SkipZigTest;
    if (enabled_comptime) try std.testing.expect(detect());
}

test "sha512 pack and unpack are inverse" {
    const state: sha512.State = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try std.testing.expectEqual(state, unpack(pack(&state)));
}

fn expectStreamsMatchPortable(comptime stream_count: usize, random: std.Random) !void {
    var states: [stream_count]sha512.State = undefined;
    var blocks: [stream_count][sha512.block_bytes]u8 = undefined;
    var expected: [stream_count]sha512.State = undefined;
    for (0..stream_count) |stream| {
        for (&states[stream]) |*word| word.* = random.int(u64);
        random.bytes(&blocks[stream]);
        expected[stream] = states[stream];
        sha512.compressPortable(&expected[stream], &blocks[stream]);
    }
    compressBlocks(stream_count, &states, &blocks);
    for (0..stream_count) |stream| {
        try std.testing.expectEqualSlices(u64, &expected[stream], &states[stream]);
    }
}

test "sha512 extension single and interleaved streams match portable" {
    try skipUnlessSupported();
    var prng = std.Random.DefaultPrng.init(test_seed);
    const random = prng.random();
    for (0..test_rounds_count) |_| {
        inline for (test_stream_counts) |stream_count| try expectStreamsMatchPortable(stream_count, random);
    }
}
