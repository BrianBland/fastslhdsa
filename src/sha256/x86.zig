//! x86-64 SHA extensions (SHA-NI): single-stream compression and 2..N interleaved
//! independent streams, which hide the sha256rnds2 latency behind each other.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");

pub const compiles = builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm;
pub const enabled_comptime = compiles and
    builtin.cpu.has(.x86, .sha) and
    builtin.cpu.has(.x86, .ssse3);
const ssse3_comptime = builtin.cpu.has(.x86, .ssse3);

pub const Vector = @Vector(4, u32);
pub const vector_words = 4;
pub const block_vectors = sha256.block_bytes / (vector_words * 4);
const quads_count = sha256.rounds_count / vector_words;
pub const streams_max = 8;
/// Interleaving more than 2 streams on 16-XMM x86-64 (or 4 on 32-XMM AVX-512) spills XMM registers.
const max_interleaved = if (builtin.cpu.has(.x86, .avx512f) and builtin.cpu.has(.x86, .avx512vl)) 4 else 2;
const round_constants_vectors align(16) = init: {
    var out: [quads_count]Vector = undefined;
    for (0..quads_count) |quad| out[quad] = sha256.round_constants[quad * vector_words ..][0..vector_words].*;
    break :init out;
};
/// Comptime unrolling budget: 16 quads times streams_max streams of inlined helpers.
const unroll_branch_quota = 20_000;

/// SHA-NI working state: abef holds lanes {f, e, b, a}, cdgh holds lanes {h, g, d, c}.
pub const Packed = struct {
    abef: Vector,
    cdgh: Vector,
};

/// Block words in schedule order: vector i holds W[4i .. 4i+4] with lane j = W[4i+j].
pub const BlockWords = [block_vectors]Vector;

pub fn pack(state: *const sha256.State) Packed {
    return .{
        .abef = .{ state[5], state[4], state[1], state[0] },
        .cdgh = .{ state[7], state[6], state[3], state[2] },
    };
}

pub fn unpack(packed_state: Packed) sha256.State {
    const abef = packed_state.abef;
    const cdgh = packed_state.cdgh;
    return .{ abef[3], abef[2], cdgh[3], cdgh[2], abef[1], abef[0], cdgh[1], cdgh[0] };
}

pub inline fn loadBlock(block: *const [sha256.block_bytes]u8) BlockWords {
    var words: BlockWords = undefined;
    inline for (0..block_vectors) |index| {
        const raw: Vector = @bitCast(block[index * 16 ..][0..16].*);
        words[index] = byteSwapWords(raw);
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
    var state_abef = initial.abef;
    var state_cdgh = initial.cdgh;
    for (blocks) |*block| {
        var abef = state_abef;
        var cdgh = state_cdgh;
        var window = loadBlock(block);
        inline for (0..quads_count) |quad| {
            const slot = quad % block_vectors;
            const constants = round_constants_vectors[quad];
            const scheduled = window[slot] +% constants;
            cdgh = rounds2(cdgh, abef, scheduled);
            abef = rounds2(abef, cdgh, highHalf(scheduled));
            if (quad + block_vectors < quads_count) {
                window[slot] = scheduleNext(&window, slot);
            }
        }
        state_abef +%= abef;
        state_cdgh +%= cdgh;
    }
    state.* = unpack(.{ .abef = state_abef, .cdgh = state_cdgh });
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

/// Advances one packed state through quad 0 (rounds 0..3) using words0 = W[0..4].
pub inline fn quad0(state: Packed, words0: Vector) Packed {
    const scheduled = words0 +% round_constants_vectors[0];
    const cdgh = rounds2(state.cdgh, state.abef, scheduled);
    const abef = rounds2(state.abef, cdgh, highHalf(scheduled));
    return .{ .abef = abef, .cdgh = cdgh };
}

/// Compresses stream_count packed states whose quad 0 (rounds 0..3) was already computed in after_quad0.
/// states holds the initial H0 values (used for the final feed-forward addition) and receives H0 + working.
pub fn compressStreamsAfterQuad0(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        comptime var offset: usize = 0;
        inline while (offset < stream_count) : (offset += max_interleaved) {
            const chunk = @min(max_interleaved, stream_count - offset);
            compressStreamsAfterQuad0Chunk(chunk, states[offset..][0..chunk], after_quad0[offset..][0..chunk], words[offset..][0..chunk]);
        }
        return;
    }
    compressStreamsAfterQuad0Chunk(stream_count, states, after_quad0, words);
}

fn compressStreamsAfterQuad0Chunk(
    comptime stream_count: usize,
    states: *[stream_count]Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= max_interleaved);
    @setEvalBranchQuota(unroll_branch_quota);
    var abef: [stream_count]Vector = undefined;
    var cdgh: [stream_count]Vector = undefined;
    var window: [stream_count]BlockWords = words.*;
    const k: *const [quads_count]Vector = &round_constants_vectors;
    inline for (0..stream_count) |stream| {
        abef[stream] = after_quad0[stream].abef;
        cdgh[stream] = after_quad0[stream].cdgh;
        window[stream][0] = scheduleNext(&window[stream], 0);
    }
    inline for (1..quads_count) |quad| {
        const slot = quad % block_vectors;
        const constants = k[quad];
        var scheduled: [stream_count]Vector = undefined;
        inline for (0..stream_count) |stream| scheduled[stream] = window[stream][slot] +% constants;
        inline for (0..stream_count) |stream| {
            cdgh[stream] = rounds2(cdgh[stream], abef[stream], scheduled[stream]);
        }
        inline for (0..stream_count) |stream| {
            abef[stream] = rounds2(abef[stream], cdgh[stream], highHalf(scheduled[stream]));
        }
        if (quad + block_vectors < quads_count) {
            inline for (0..stream_count) |stream| {
                window[stream][slot] = scheduleNext(&window[stream], slot);
            }
        }
    }
    inline for (0..stream_count) |stream| {
        states[stream].abef +%= abef[stream];
        states[stream].cdgh +%= cdgh[stream];
    }
}

/// Compresses stream_count packed states sharing one initial midstate whose quad 0 was precomputed in after_quad0.
pub fn compressStreamsAfterQuad0Uniform(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        comptime var offset: usize = 0;
        inline while (offset < stream_count) : (offset += max_interleaved) {
            const chunk = @min(max_interleaved, stream_count - offset);
            compressStreamsAfterQuad0UniformChunk(chunk, midstate, after_quad0[offset..][0..chunk], words[offset..][0..chunk], out[offset..][0..chunk]);
        }
        return;
    }
    compressStreamsAfterQuad0UniformChunk(stream_count, midstate, after_quad0, words, out);
}

/// Inline variant for hot chain loops when stream_count fits in registers.
pub inline fn compressStreamsAfterQuad0UniformInline(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        compressStreamsAfterQuad0Uniform(stream_count, midstate, after_quad0, words, out);
        return;
    }
    compressStreamsAfterQuad0UniformCore(stream_count, midstate, after_quad0, words, out);
}

fn compressStreamsAfterQuad0UniformChunk(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    compressStreamsAfterQuad0UniformCore(stream_count, midstate, after_quad0, words, out);
}

inline fn compressStreamsAfterQuad0UniformCore(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: *const [stream_count]Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= max_interleaved);
    @setEvalBranchQuota(unroll_branch_quota);
    var abef: [stream_count]Vector = undefined;
    var cdgh: [stream_count]Vector = undefined;
    var window: [stream_count]BlockWords = words.*;
    const k: *const [quads_count]Vector = &round_constants_vectors;
    inline for (0..stream_count) |stream| {
        abef[stream] = after_quad0[stream].abef;
        cdgh[stream] = after_quad0[stream].cdgh;
        window[stream][0] = scheduleNext(&window[stream], 0);
    }
    inline for (1..quads_count) |quad| {
        const slot = quad % block_vectors;
        const constants = k[quad];
        var scheduled: [stream_count]Vector = undefined;
        inline for (0..stream_count) |stream| scheduled[stream] = window[stream][slot] +% constants;
        inline for (0..stream_count) |stream| {
            cdgh[stream] = rounds2(cdgh[stream], abef[stream], scheduled[stream]);
        }
        inline for (0..stream_count) |stream| {
            abef[stream] = rounds2(abef[stream], cdgh[stream], highHalf(scheduled[stream]));
        }
        if (quad + block_vectors < quads_count) {
            inline for (0..stream_count) |stream| {
                window[stream][slot] = scheduleNext(&window[stream], slot);
            }
        }
    }
    inline for (0..stream_count) |stream| {
        out[stream] = .{
            .abef = midstate.abef +% abef[stream],
            .cdgh = midstate.cdgh +% cdgh[stream],
        };
    }
}

/// Compresses stream_count packed states sharing both one midstate and one quad-0 state.
pub fn compressStreamsAfterQuad0UniformAll(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        comptime var offset: usize = 0;
        inline while (offset < stream_count) : (offset += max_interleaved) {
            const chunk = @min(max_interleaved, stream_count - offset);
            compressStreamsAfterQuad0UniformAllChunk(chunk, midstate, after_quad0, words[offset..][0..chunk], out[offset..][0..chunk]);
        }
        return;
    }
    compressStreamsAfterQuad0UniformAllChunk(stream_count, midstate, after_quad0, words, out);
}

/// Inline variant for fused FORS leaf loops when stream_count fits in registers.
pub inline fn compressStreamsAfterQuad0UniformAllInline(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    if (stream_count > max_interleaved) {
        compressStreamsAfterQuad0UniformAll(stream_count, midstate, after_quad0, words, out);
        return;
    }
    compressStreamsAfterQuad0UniformAllCore(stream_count, midstate, after_quad0, words, out);
}

/// Compresses the first `valid` packed states sharing one midstate and quad-0 state,
/// avoiding wasted compressions on trailing inactive lanes.
pub inline fn compressStreamsAfterQuad0UniformAllValid(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
    valid: usize,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= streams_max);
    assert(valid >= 1 and valid <= stream_count);
    if (valid == stream_count) {
        compressStreamsAfterQuad0UniformAllInline(stream_count, midstate, after_quad0, words, out);
        return;
    }
    var offset: usize = 0;
    while (offset + max_interleaved <= valid) : (offset += max_interleaved) {
        compressStreamsAfterQuad0UniformAllChunk(max_interleaved, midstate, after_quad0, words[offset..][0..max_interleaved], out[offset..][0..max_interleaved]);
    }
    const rem = valid - offset;
    switch (rem) {
        0 => {},
        1 => compressStreamsAfterQuad0UniformAllChunk(1, midstate, after_quad0, words[offset..][0..1], out[offset..][0..1]),
        2 => if (max_interleaved > 2) compressStreamsAfterQuad0UniformAllChunk(2, midstate, after_quad0, words[offset..][0..2], out[offset..][0..2]) else unreachable,
        3 => if (max_interleaved > 3) compressStreamsAfterQuad0UniformAllChunk(3, midstate, after_quad0, words[offset..][0..3], out[offset..][0..3]) else unreachable,
        else => unreachable,
    }
}

fn compressStreamsAfterQuad0UniformAllChunk(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    compressStreamsAfterQuad0UniformAllCore(stream_count, midstate, after_quad0, words, out);
}

inline fn compressStreamsAfterQuad0UniformAllCore(
    comptime stream_count: usize,
    midstate: Packed,
    after_quad0: Packed,
    words: *const [stream_count]BlockWords,
    out: *[stream_count]Packed,
) void {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= max_interleaved);
    @setEvalBranchQuota(unroll_branch_quota);
    var abef: [stream_count]Vector = @splat(after_quad0.abef);
    var cdgh: [stream_count]Vector = @splat(after_quad0.cdgh);
    var window: [stream_count]BlockWords = words.*;
    const k: *const [quads_count]Vector = &round_constants_vectors;
    inline for (0..stream_count) |stream| {
        window[stream][0] = scheduleNext(&window[stream], 0);
    }
    inline for (1..quads_count) |quad| {
        const slot = quad % block_vectors;
        const constants = k[quad];
        var scheduled: [stream_count]Vector = undefined;
        inline for (0..stream_count) |stream| scheduled[stream] = window[stream][slot] +% constants;
        inline for (0..stream_count) |stream| {
            cdgh[stream] = rounds2(cdgh[stream], abef[stream], scheduled[stream]);
        }
        inline for (0..stream_count) |stream| {
            abef[stream] = rounds2(abef[stream], cdgh[stream], highHalf(scheduled[stream]));
        }
        if (quad + block_vectors < quads_count) {
            inline for (0..stream_count) |stream| {
                window[stream][slot] = scheduleNext(&window[stream], slot);
            }
        }
    }
    inline for (0..stream_count) |stream| {
        out[stream] = .{
            .abef = midstate.abef +% abef[stream],
            .cdgh = midstate.cdgh +% cdgh[stream],
        };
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
    var abef: [stream_count]Vector = undefined;
    var cdgh: [stream_count]Vector = undefined;
    var window: [stream_count]BlockWords = words.*;
    const k: *const [quads_count]Vector = &round_constants_vectors;
    inline for (0..stream_count) |stream| {
        abef[stream] = states[stream].abef;
        cdgh[stream] = states[stream].cdgh;
    }
    inline for (0..quads_count) |quad| {
        const slot = quad % block_vectors;
        const constants = k[quad];
        var scheduled: [stream_count]Vector = undefined;
        inline for (0..stream_count) |stream| scheduled[stream] = window[stream][slot] +% constants;
        inline for (0..stream_count) |stream| {
            cdgh[stream] = rounds2(cdgh[stream], abef[stream], scheduled[stream]);
        }
        inline for (0..stream_count) |stream| {
            abef[stream] = rounds2(abef[stream], cdgh[stream], highHalf(scheduled[stream]));
        }
        if (quad + block_vectors < quads_count) {
            inline for (0..stream_count) |stream| {
                window[stream][slot] = scheduleNext(&window[stream], slot);
            }
        }
    }
    inline for (0..stream_count) |stream| {
        states[stream].abef +%= abef[stream];
        states[stream].cdgh +%= cdgh[stream];
    }
}

/// W[t .. t+4] from the window slots holding W[t-16 .. t].
inline fn scheduleNext(window: *const BlockWords, comptime slot: usize) Vector {
    const words_0 = window[slot];
    const words_4 = window[(slot + 1) % block_vectors];
    const words_8 = window[(slot + 2) % block_vectors];
    const words_12 = window[(slot + 3) % block_vectors];
    const partial = message1(words_0, words_4) +% alignRight1(words_12, words_8);
    return message2(partial, words_12);
}

inline fn rounds2(cdgh: Vector, abef: Vector, scheduled: Vector) Vector {
    return asm ("sha256rnds2 %[abef], %[cdgh]"
        : [cdgh] "=x" (-> Vector),
        : [_] "0" (cdgh),
          [abef] "x" (abef),
          [_] "{xmm0}" (scheduled),
    );
}

inline fn message1(words_0: Vector, words_4: Vector) Vector {
    return asm ("sha256msg1 %[words_4], %[words_0]"
        : [words_0] "=x" (-> Vector),
        : [_] "0" (words_0),
          [words_4] "x" (words_4),
    );
}

inline fn message2(partial: Vector, words_12: Vector) Vector {
    return asm ("sha256msg2 %[words_12], %[partial]"
        : [partial] "=x" (-> Vector),
        : [_] "0" (partial),
          [words_12] "x" (words_12),
    );
}

inline fn highHalf(vector: Vector) Vector {
    return @shuffle(u32, vector, undefined, [vector_words]i32{ 2, 3, 2, 3 });
}

/// Lanes {low[1], low[2], low[3], high[0]}.
inline fn alignRight1(high: Vector, low: Vector) Vector {
    if (ssse3_comptime) return @shuffle(u32, low, high, [vector_words]i32{ 1, 2, 3, ~@as(i32, 0) });
    return asm ("palignr $4, %[low], %[high]"
        : [high] "=x" (-> Vector),
        : [_] "0" (high),
          [low] "x" (low),
    );
}

inline fn byteSwapWords(vector: Vector) Vector {
    if (ssse3_comptime) return @byteSwap(vector);
    const mask: @Vector(16, u8) = .{ 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12 };
    return asm ("pshufb %[mask], %[vector]"
        : [vector] "=x" (-> Vector),
        : [_] "0" (vector),
          [mask] "x" (mask),
    );
}

const cpuid_leaf_features = 1;
const cpuid_leaf_extended_features = 7;
const ssse3_ecx_bit = 9;
const sha_ebx_bit = 29;

/// Whether the running CPU has SHA-NI and SSSE3.
pub fn detect() bool {
    if (!compiles) return false;
    const leaf_max = cpuid(0, 0).eax;
    if (leaf_max < cpuid_leaf_extended_features) return false;
    const has_ssse3 = (cpuid(cpuid_leaf_features, 0).ecx >> ssse3_ecx_bit) & 1 == 1;
    const has_sha = (cpuid(cpuid_leaf_extended_features, 0).ebx >> sha_ebx_bit) & 1 == 1;
    return has_ssse3 and has_sha;
}

const CpuidLeaf = struct { eax: u32, ebx: u32, ecx: u32, edx: u32 };

fn cpuid(leaf: u32, subleaf: u32) CpuidLeaf {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (leaf),
          [_] "{ecx}" (subleaf),
    );
    return .{ .eax = eax, .ebx = ebx, .ecx = ecx, .edx = edx };
}

const test_seed: u64 = 0x5a256_0002;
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
    var packed_q0: [stream_count]Packed = undefined;
    var after_q0: [stream_count]Packed = undefined;
    var words_q0: [stream_count]BlockWords = undefined;
    for (0..stream_count) |stream| {
        packed_q0[stream] = pack(&states[stream]);
        words_q0[stream] = loadBlock(&blocks[stream]);
        after_q0[stream] = quad0(packed_q0[stream], words_q0[stream][0]);
    }
    compressStreamsAfterQuad0(stream_count, &packed_q0, &after_q0, &words_q0);
    compressBlocks(stream_count, &states, &blocks);
    for (0..stream_count) |stream| {
        try std.testing.expectEqualSlices(u32, &expected[stream], &states[stream]);
        const unpacked_q0 = unpack(packed_q0[stream]);
        try std.testing.expectEqualSlices(u32, &expected[stream], &unpacked_q0);
    }
}

test "sha-ni single and interleaved streams match portable" {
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
