//! Multi-buffer SHA-512: lane_count independent messages compressed in lockstep, one per
//! vector lane. Layout is transposed: States[i] holds state word i of every lane and
//! BlockWords[t] holds big-endian-decoded message word t of every lane. With AVX-512 a
//! word of 8 lanes is one register and the rotations are single instructions; 16 or 32
//! lanes run two or four independent registers per word, AVX2 four lanes per register.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha512 = @import("../sha512.zig");

/// One ternary-logic instruction computes majority when AVX-512VL is enabled.
const ternary_logic_comptime = builtin.cpu.has(.x86, .avx512vl);
const native_vector_bits: usize = if (builtin.cpu.arch != .x86_64)
    0
else if (builtin.cpu.has(.x86, .avx512f))
    512
else if (builtin.cpu.has(.x86, .avx2))
    256
else
    128;

pub const state_words = sha512.state_words;
pub const block_words = sha512.block_words;
pub const lanes_max = 64;
const word_bytes = sha512.word_bytes;
const word_bits = 64;
const byte_bits = 8;
/// Comptime unrolling budget: 80 rounds times the inlined helpers per round.
const unroll_branch_quota = 40_000;

/// The final block(s) of a fixed-length message whose first prefix_bytes (whole blocks)
/// are already absorbed: data_bytes message bytes (less than a block), the 0x80 byte and
/// the 16-byte length, which spill into a second block when the data leaves no room.
pub const FinalBlock = struct {
    prefix_bytes: u64,
    data_bytes: usize,

    pub fn init(comptime prefix_bytes: u64, comptime data_bytes: usize) FinalBlock {
        comptime assert(prefix_bytes % sha512.block_bytes == 0);
        comptime assert(prefix_bytes <= sha512.length_bytes_max - data_bytes);
        comptime assert(data_bytes < sha512.block_bytes);
        return .{ .prefix_bytes = prefix_bytes, .data_bytes = data_bytes };
    }

    pub fn dataWordsCount(comptime self: FinalBlock) usize {
        return std.math.divCeil(usize, self.data_bytes, word_bytes) catch unreachable;
    }

    pub fn messageBits(comptime self: FinalBlock) u64 {
        return (self.prefix_bytes + self.data_bytes) * byte_bits;
    }

    /// One block when the data, the 0x80 byte and the length fit, else two.
    pub fn blocksCount(comptime self: FinalBlock) usize {
        return if (self.data_bytes + 1 + sha512.length_field_bytes <= sha512.block_bytes) 1 else 2;
    }
};

/// The state after the first rounds_done rounds of a block whose midstate and first
/// rounds_done message words are the same in every lane, computed once as scalar code.
pub const RoundsPrefix = struct {
    midstate: sha512.State,
    working: sha512.State,
    words: [block_words]u64,
    rounds_done: usize,

    pub fn init(midstate: *const sha512.State, uniform_words: []const u64) RoundsPrefix {
        assert(uniform_words.len <= block_words);
        var prefix: RoundsPrefix = .{
            .midstate = midstate.*,
            .working = midstate.*,
            .words = @splat(0),
            .rounds_done = uniform_words.len,
        };
        @memcpy(prefix.words[0..uniform_words.len], uniform_words);
        for (uniform_words, 0..) |word, round| scalarRound(&prefix.working, word, round);
        assert(prefix.rounds_done == uniform_words.len);
        return prefix;
    }
};

fn scalarRound(working: *sha512.State, word: u64, round: usize) void {
    assert(round < block_words);
    const rotr = std.math.rotr;
    const a = working[0];
    const e = working[4];
    const sum1 = rotr(u64, e, 14) ^ rotr(u64, e, 18) ^ rotr(u64, e, 41);
    const choose = working[6] ^ (e & (working[5] ^ working[6]));
    const temp1 = working[7] +% sum1 +% choose +% sha512.round_constants[round] +% word;
    const sum0 = rotr(u64, a, 28) ^ rotr(u64, a, 34) ^ rotr(u64, a, 39);
    const majority = (a & working[1]) | (working[2] & (a | working[1]));
    const next: sha512.State = .{
        temp1 +% sum0 +% majority, a,          working[1], working[2],
        working[3] +% temp1,       working[4], working[5], working[6],
    };
    working.* = next;
}

pub fn Lanes(comptime lane_count: usize) type {
    comptime assert(lane_count >= 1);
    comptime assert(lane_count <= lanes_max);
    comptime assert(std.math.isPowerOfTwo(lane_count));
    return struct {
        pub const lanes = lane_count;
        pub const Word = @Vector(lane_count, u64);
        pub const States = [state_words]Word;
        pub const BlockWords = [block_words]Word;

        pub fn splat(state: *const sha512.State) States {
            var states: States = undefined;
            inline for (0..state_words) |index| states[index] = @splat(state[index]);
            return states;
        }

        pub fn laneState(states: *const States, lane: usize) sha512.State {
            assert(lane < lane_count);
            var state: sha512.State = undefined;
            inline for (0..state_words) |index| {
                const word_lanes: [lane_count]u64 = states[index];
                state[index] = word_lanes[lane];
            }
            return state;
        }

        pub fn setLaneState(states: *States, lane: usize, state: *const sha512.State) void {
            assert(lane < lane_count);
            inline for (0..state_words) |index| {
                var word_lanes: [lane_count]u64 = states[index];
                word_lanes[lane] = state[index];
                states[index] = word_lanes;
            }
        }

        pub fn compress(states: *States, words: *const BlockWords) void {
            @setEvalBranchQuota(unroll_branch_quota);
            states.* = compressRounds(0, states.*, states.*, words.*);
        }

        /// Compresses the final block(s) of each lane's fixed-length message; data_words carry
        /// the message bytes big-endian with the bytes past final_block.data_bytes zero.
        pub fn compressFinal(
            comptime final_block: FinalBlock,
            states: *States,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
            const blocks = finalWords(final_block, data_words);
            inline for (&blocks) |*words| states.* = compressRounds(0, states.*, states.*, words.*);
        }

        /// compressFinal of a single final block from the broadcast midstate, skipping the
        /// rounds_done rounds prefix already ran; data_words[0..rounds_done] must equal
        /// prefix.words in every lane.
        pub fn compressFinalAfterPrefix(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) States {
            @setEvalBranchQuota(unroll_branch_quota);
            comptime assert(final_block.blocksCount() == 1);
            comptime assert(rounds_done <= final_block.dataWordsCount());
            assert(prefix.rounds_done == rounds_done);
            inline for (0..rounds_done) |index| {
                assert(@reduce(.And, data_words[index] == @as(Word, @splat(prefix.words[index]))));
            }
            const blocks = finalWords(final_block, data_words);
            return compressRounds(rounds_done, splat(&prefix.working), splat(&prefix.midstate), blocks[0]);
        }

        pub inline fn finalWords(
            comptime final_block: FinalBlock,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) [final_block.blocksCount()]BlockWords {
            const data_words_count = comptime final_block.dataWordsCount();
            const partial_bytes = final_block.data_bytes % word_bytes;
            if (partial_bytes != 0) {
                const unused_mask: Word = @splat(~@as(u64, 0) >> (partial_bytes * byte_bits));
                assert(@reduce(.Or, data_words[data_words_count - 1] & unused_mask) == 0);
            }
            var blocks: [final_block.blocksCount()]BlockWords = @splat(@splat(@splat(0)));
            inline for (0..data_words_count) |index| blocks[0][index] = data_words[index];
            const padding_shift = word_bits - byte_bits - partial_bytes * byte_bits;
            blocks[0][final_block.data_bytes / word_bytes] |= @splat(@as(u64, sha512.padding_byte) << padding_shift);
            blocks[blocks.len - 1][block_words - 1] = @splat(comptime final_block.messageBits());
            return blocks;
        }

        pub fn loadBlocks(blocks: *const [lane_count][sha512.block_bytes]u8) BlockWords {
            var word_lanes: [block_words][lane_count]u64 = undefined;
            for (0..block_words) |index| {
                for (0..lane_count) |lane| {
                    word_lanes[index][lane] = std.mem.readInt(u64, blocks[lane][index * word_bytes ..][0..word_bytes], .big);
                }
            }
            var words: BlockWords = undefined;
            inline for (0..block_words) |index| words[index] = word_lanes[index];
            return words;
        }

        pub fn storeDigests(states: *const States, digests: *[lane_count][sha512.digest_bytes]u8) void {
            for (0..lane_count) |lane| sha512.stateToDigest(&laneState(states, lane), &digests[lane]);
        }

        /// Rounds first_round..80 from the working variables, then adds feedforward.
        inline fn compressRounds(
            comptime first_round: usize,
            working: States,
            feedforward: States,
            words_initial: BlockWords,
        ) States {
            comptime assert(first_round <= block_words);
            var window = words_initial;
            var a = working[0];
            var b = working[1];
            var c = working[2];
            var d = working[3];
            var e = working[4];
            var f = working[5];
            var g = working[6];
            var h = working[7];
            inline for (first_round..sha512.rounds_count) |round| {
                const slot = round % block_words;
                if (round >= block_words) window[slot] = scheduleNext(&window, slot);
                const scheduled = window[slot] +% @as(Word, @splat(sha512.round_constants[round]));
                const temp1 = scheduled +% h +% bigSigma1(e) +% choose(e, f, g);
                const temp2 = bigSigma0(a) +% majority(a, b, c);
                h = g;
                g = f;
                f = e;
                e = d +% temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 +% temp2;
            }
            return .{
                feedforward[0] +% a, feedforward[1] +% b, feedforward[2] +% c, feedforward[3] +% d,
                feedforward[4] +% e, feedforward[5] +% f, feedforward[6] +% g, feedforward[7] +% h,
            };
        }

        inline fn scheduleNext(window: *const BlockWords, comptime slot: usize) Word {
            const minus_2 = window[(slot + block_words - 2) % block_words];
            const minus_7 = window[(slot + block_words - 7) % block_words];
            const minus_15 = window[(slot + block_words - 15) % block_words];
            const minus_16 = window[slot];
            return sigma1(minus_2) +% minus_7 +% sigma0(minus_15) +% minus_16;
        }

        inline fn rotr(x: Word, comptime bits: u6) Word {
            return std.math.rotr(Word, x, bits);
        }

        inline fn shr(x: Word, comptime bits: u6) Word {
            return x >> @splat(bits);
        }

        inline fn sigma0(x: Word) Word {
            return rotr(x, 1) ^ rotr(x, 8) ^ shr(x, 7);
        }

        inline fn sigma1(x: Word) Word {
            return rotr(x, 19) ^ rotr(x, 61) ^ shr(x, 6);
        }

        inline fn bigSigma0(x: Word) Word {
            return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39);
        }

        inline fn bigSigma1(x: Word) Word {
            return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41);
        }

        inline fn choose(e: Word, f: Word, g: Word) Word {
            return g ^ (e & (f ^ g));
        }

        inline fn majority(a: Word, b: Word, c: Word) Word {
            if (ternary_logic_comptime and lane_count >= ternary_lanes_min) return majorityTernary(lane_count, a, b, c);
            return (a & b) | (c & (a | b));
        }
    };
}

/// The truth table of majority as one ternary-logic instruction: without it the compiler
/// splits (a & b) | (c & (a | b)) into two vpternlogq instructions per register and round.
const majority_truth_table = 0xe8;
/// Fewest 64-bit lanes given to the ternary-logic instruction: one 128-bit register.
const ternary_lanes_min = 2;
const majority_assembly = std.fmt.comptimePrint("vpternlogq ${d}, %[c], %[b], %[a]", .{majority_truth_table});

/// Majority of words of count lanes, one vpternlogq per native register.
inline fn majorityTernary(comptime count: usize, a: @Vector(count, u64), b: @Vector(count, u64), c: @Vector(count, u64)) @Vector(count, u64) {
    comptime assert(ternary_logic_comptime);
    comptime assert(count >= ternary_lanes_min);
    if (count * word_bits <= native_vector_bits) {
        return asm (majority_assembly
            : [out] "=v" (-> @Vector(count, u64)),
            : [a] "0" (a),
              [b] "v" (b),
              [c] "v" (c),
        );
    }
    const half = count / 2;
    const low_lanes = comptime halfMask(half, 0);
    const high_lanes = comptime halfMask(half, half);
    const low = majorityTernary(half, @shuffle(u64, a, undefined, low_lanes), @shuffle(u64, b, undefined, low_lanes), @shuffle(u64, c, undefined, low_lanes));
    const high = majorityTernary(half, @shuffle(u64, a, undefined, high_lanes), @shuffle(u64, b, undefined, high_lanes), @shuffle(u64, c, undefined, high_lanes));
    return @shuffle(u64, low, high, concatMask(half));
}

fn halfMask(comptime half: usize, comptime first: usize) [half]i32 {
    var mask: [half]i32 = undefined;
    for (&mask, 0..) |*lane, index| lane.* = @intCast(first + index);
    return mask;
}

fn concatMask(comptime half: usize) [2 * half]i32 {
    var mask: [2 * half]i32 = undefined;
    for (&mask, 0..) |*lane, index| lane.* = if (index < half) @intCast(index) else ~@as(i32, @intCast(index - half));
    return mask;
}

const testing = std.testing;
const test_seed: u64 = 0x5a512_0002;
const test_rounds_count = 32;
/// Each instantiation is a fully unrolled compression, so the lists stay short for compile time.
const test_lane_counts = [_]usize{ 1, 4, 8, 16, 32 };
/// Every residue of the padding byte within a word, one- and two-block tails, with and
/// without a prefix, and the SLH-DSA H shapes for n = 24 and 32.
const test_final_shapes = [_]FinalBlock{
    FinalBlock.init(0, 0),
    FinalBlock.init(sha512.block_bytes, 1),
    FinalBlock.init(0, 7),
    FinalBlock.init(2 * sha512.block_bytes, 9),
    FinalBlock.init(sha512.block_bytes, 70),
    FinalBlock.init(sha512.block_bytes, 86),
    FinalBlock.init(0, 111),
    FinalBlock.init(sha512.block_bytes, 112),
    FinalBlock.init(3 * sha512.block_bytes, 118),
    FinalBlock.init(0, 127),
};
const test_final_lane_count = 4;

fn randomWords(comptime Word: type, random: std.Random, out: []Word) void {
    const lanes = @typeInfo(Word).vector.len;
    for (out) |*word| {
        var lane_words: [lanes]u64 = undefined;
        for (&lane_words) |*lane_word| lane_word.* = random.int(u64);
        word.* = lane_words;
    }
}

fn expectLanesMatchPortable(comptime lane_count: usize, random: std.Random) !void {
    const L = Lanes(lane_count);
    var blocks: [lane_count][sha512.block_bytes]u8 = undefined;
    var states: L.States = undefined;
    var expected: [lane_count]sha512.State = undefined;
    for (0..lane_count) |lane| {
        random.bytes(&blocks[lane]);
        for (&expected[lane]) |*word| word.* = random.int(u64);
        L.setLaneState(&states, lane, &expected[lane]);
        try testing.expectEqual(expected[lane], L.laneState(&states, lane));
        sha512.compressPortable(&expected[lane], &blocks[lane]);
    }
    const words = L.loadBlocks(&blocks);
    L.compress(&states, &words);
    for (0..lane_count) |lane| try testing.expectEqual(expected[lane], L.laneState(&states, lane));
}

test "multi-buffer sha512 compress matches portable for every lane count" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    for (0..test_rounds_count) |_| {
        inline for (test_lane_counts) |lane_count| try expectLanesMatchPortable(lane_count, prng.random());
    }
}

fn expectFinalMatchesStd(comptime lane_count: usize, comptime final_block: FinalBlock, random: std.Random) !void {
    const L = Lanes(lane_count);
    const prefix_bytes = final_block.prefix_bytes;
    const data_bytes = final_block.data_bytes;
    const words_count = comptime final_block.dataWordsCount();
    var prefix: [prefix_bytes]u8 = undefined;
    random.bytes(&prefix);
    var midstate = sha512.iv;
    for (0..prefix_bytes / sha512.block_bytes) |index| {
        sha512.compressPortable(&midstate, prefix[index * sha512.block_bytes ..][0..sha512.block_bytes]);
    }
    var messages: [lane_count][words_count * word_bytes]u8 = @splat(@splat(0));
    var data_word_lanes: [words_count][lane_count]u64 = undefined;
    for (0..lane_count) |lane| {
        random.bytes(messages[lane][0..data_bytes]);
        for (0..words_count) |index| {
            data_word_lanes[index][lane] = std.mem.readInt(u64, messages[lane][index * word_bytes ..][0..word_bytes], .big);
        }
    }
    var data_words: [words_count]L.Word = undefined;
    inline for (0..words_count) |index| data_words[index] = data_word_lanes[index];
    var states = L.splat(&midstate);
    L.compressFinal(final_block, &states, &data_words);
    var digests: [lane_count][sha512.digest_bytes]u8 = undefined;
    L.storeDigests(&states, &digests);
    for (0..lane_count) |lane| {
        var hasher = std.crypto.hash.sha2.Sha512.init(.{});
        hasher.update(&prefix);
        hasher.update(messages[lane][0..data_bytes]);
        var expected: [sha512.digest_bytes]u8 = undefined;
        hasher.final(&expected);
        try testing.expectEqualSlices(u8, &expected, &digests[lane]);
    }
}

test "multi-buffer sha512 final blocks match std for every padding offset and spill" {
    @setEvalBranchQuota(unroll_branch_quota);
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    for (0..test_rounds_count / 8) |_| {
        inline for (test_final_shapes) |final_block| {
            try expectFinalMatchesStd(test_final_lane_count, final_block, prng.random());
        }
        try expectFinalMatchesStd(16, FinalBlock.init(sha512.block_bytes, 86), prng.random());
    }
}

fn expectPrefixMatchesFinal(comptime lane_count: usize, comptime final_block: FinalBlock, comptime rounds_done: usize, random: std.Random) !void {
    const L = Lanes(lane_count);
    const words_count = comptime final_block.dataWordsCount();
    var midstate: sha512.State = undefined;
    for (&midstate) |*word| word.* = random.int(u64);
    var uniform: [rounds_done]u64 = undefined;
    for (&uniform) |*word| word.* = random.int(u64);
    var data_words: [words_count]L.Word = undefined;
    randomWords(L.Word, random, &data_words);
    inline for (0..rounds_done) |index| data_words[index] = @splat(uniform[index]);
    const partial_bytes = final_block.data_bytes % word_bytes;
    if (partial_bytes != 0) data_words[words_count - 1] &= @splat(~(~@as(u64, 0) >> (partial_bytes * byte_bits)));
    var expected = L.splat(&midstate);
    L.compressFinal(final_block, &expected, &data_words);
    const prefix = RoundsPrefix.init(&midstate, &uniform);
    const actual = L.compressFinalAfterPrefix(final_block, rounds_done, &prefix, &data_words);
    for (0..lane_count) |lane| try testing.expectEqual(L.laneState(&expected, lane), L.laneState(&actual, lane));
}

test "sha512 final block after a uniform rounds prefix matches the full compression" {
    @setEvalBranchQuota(unroll_branch_quota);
    var prng = std.Random.DefaultPrng.init(test_seed + 2);
    for (0..test_rounds_count / 8) |_| {
        try expectPrefixMatchesFinal(8, FinalBlock.init(sha512.block_bytes, 70), 2, prng.random());
        try expectPrefixMatchesFinal(16, FinalBlock.init(sha512.block_bytes, 86), 3, prng.random());
        try expectPrefixMatchesFinal(4, FinalBlock.init(sha512.block_bytes, 54), 0, prng.random());
    }
}
