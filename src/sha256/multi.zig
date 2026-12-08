//! Multi-buffer SHA-256: lane_count independent messages compressed in lockstep, one per
//! vector lane. Layout is transposed: States[i] holds state word i of every lane and
//! BlockWords[t] holds big-endian-decoded message word t of every lane.
const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");

pub const state_words = 8;
pub const block_words = sha256.block_bytes / 4;
pub const digest_words = sha256.digest_bytes / 4;
pub const lanes_max = 64;
const word_bits = 32;
/// Comptime unrolling budget: 64 rounds times the inlined helpers per round.
const unroll_branch_quota = 20_000;

/// One ternary-logic instruction computes choose and majority when AVX-512VL is enabled.
const ternary_logic_comptime = builtin.cpu.has(.x86, .avx512vl);
const native_vector_bits: usize = if (builtin.cpu.arch != .x86_64)
    0
else if (builtin.cpu.has(.x86, .avx512f))
    512
else if (builtin.cpu.has(.x86, .avx2))
    256
else
    128;

/// The final block of a fixed-length message whose first prefix_bytes (whole blocks) are
/// already absorbed into the midstate: data_bytes message bytes, then padding and length,
/// all comptime so constant schedule words fold away.
pub const FinalBlock = struct {
    prefix_bytes: u64,
    data_bytes: usize,

    pub fn init(comptime prefix_bytes: u64, comptime data_bytes: usize) FinalBlock {
        comptime assert(prefix_bytes % sha256.block_bytes == 0);
        comptime assert(prefix_bytes <= sha256.length_bytes_max - data_bytes);
        comptime assert(data_bytes + 1 + sha256.length_field_bytes <= sha256.block_bytes);
        return .{ .prefix_bytes = prefix_bytes, .data_bytes = data_bytes };
    }

    pub fn dataWordsCount(comptime self: FinalBlock) usize {
        return std.math.divCeil(usize, self.data_bytes, 4) catch unreachable;
    }

    pub fn messageBits(comptime self: FinalBlock) u64 {
        return (self.prefix_bytes + self.data_bytes) * 8;
    }
};

/// Final-block shapes of SLH-DSA SHA2 at security category 1 (n = 16): the midstate is
/// PK.seed zero-padded to one block, followed by the 22-byte compressed ADRS and the inputs.
pub const slh_dsa_sha2_n16 = struct {
    pub const n_bytes = 16;
    pub const compressed_address_bytes = 22;
    pub const midstate_bytes = sha256.block_bytes;
    /// F and PRF: ADRS || one n-byte value.
    pub const f = FinalBlock.init(midstate_bytes, compressed_address_bytes + n_bytes);
    /// H: ADRS || two n-byte values.
    pub const h = FinalBlock.init(midstate_bytes, compressed_address_bytes + 2 * n_bytes);
};

/// The state after the first rounds_done rounds of a block whose midstate and first
/// rounds_done message words are the same in every lane (for SLH-DSA: the leading words of
/// ADRS within one tree), computed once as scalar code and broadcast by compressFinalAfterPrefix.
pub const RoundsPrefix = struct {
    midstate: sha256.State,
    working: sha256.State,
    words: [block_words]u32,
    rounds_done: usize,

    pub fn init(midstate: *const sha256.State, uniform_words: []const u32) RoundsPrefix {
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

fn scalarRound(working: *sha256.State, word: u32, round: usize) void {
    assert(round < block_words);
    const rotr = std.math.rotr;
    const a = working[0];
    const e = working[4];
    const sum1 = rotr(u32, e, 6) ^ rotr(u32, e, 11) ^ rotr(u32, e, 25);
    const choose = working[6] ^ (e & (working[5] ^ working[6]));
    const temp1 = working[7] +% sum1 +% choose +% sha256.round_constants[round] +% word;
    const sum0 = rotr(u32, a, 2) ^ rotr(u32, a, 13) ^ rotr(u32, a, 22);
    const majority = (a & working[1]) | (working[2] & (a | working[1]));
    const next: sha256.State = .{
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
        pub const Word = @Vector(lane_count, u32);
        pub const States = [state_words]Word;
        pub const BlockWords = [block_words]Word;

        pub fn splat(state: *const sha256.State) States {
            var states: States = undefined;
            inline for (0..state_words) |index| states[index] = @splat(state[index]);
            return states;
        }

        pub fn laneState(states: *const States, lane: usize) sha256.State {
            assert(lane < lane_count);
            var state: sha256.State = undefined;
            inline for (0..state_words) |index| {
                const word_lanes: [lane_count]u32 = states[index];
                state[index] = word_lanes[lane];
            }
            return state;
        }

        pub fn setLaneState(states: *States, lane: usize, state: *const sha256.State) void {
            assert(lane < lane_count);
            inline for (0..state_words) |index| {
                var word_lanes: [lane_count]u32 = states[index];
                word_lanes[lane] = state[index];
                states[index] = word_lanes;
            }
        }

        pub fn compress(states: *States, words: *const BlockWords) void {
            @setEvalBranchQuota(unroll_branch_quota);
            const next = compressRounds(0, states.*, states.*, words.*);
            states.* = next;
        }

        /// Compresses the final block of each lane's fixed-length message; data_words carry
        /// the message bytes big-endian with the bytes past final_block.data_bytes zero.
        pub fn compressFinal(
            comptime final_block: FinalBlock,
            states: *States,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
            const words = finalWords(final_block, data_words);
            const next = compressRounds(0, states.*, states.*, words);
            states.* = next;
        }

        /// compressFinal from the broadcast midstate, skipping the rounds_done rounds that
        /// prefix already ran; data_words[0..rounds_done] must equal prefix.words in every lane.
        pub fn compressFinalAfterPrefix(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
            states: *States,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
            comptime assert(rounds_done <= final_block.dataWordsCount());
            assert(prefix.rounds_done == rounds_done);
            inline for (0..rounds_done) |index| {
                assert(@reduce(.And, data_words[index] == @as(Word, @splat(prefix.words[index]))));
            }
            const words = finalWords(final_block, data_words);
            states.* = compressRounds(rounds_done, splat(&prefix.working), splat(&prefix.midstate), words);
        }

        /// Advances one round from a uniform scalar working state with per-lane message word:
        /// all rotations, Ch and Maj fold to scalar constants, leaving two vector additions.
        pub inline fn advanceScalarPrefix(working: *const sha256.State, word: Word, comptime round: usize) States {
            comptime assert(round < block_words);
            const rotr_u32 = std.math.rotr;
            const a = working[0];
            const b = working[1];
            const c = working[2];
            const d = working[3];
            const e = working[4];
            const f = working[5];
            const g = working[6];
            const h = working[7];
            const sum1 = rotr_u32(u32, e, 6) ^ rotr_u32(u32, e, 11) ^ rotr_u32(u32, e, 25);
            const ch = g ^ (e & (f ^ g));
            const t1_base = h +% sum1 +% ch +% sha256.round_constants[round];
            const sum0 = rotr_u32(u32, a, 2) ^ rotr_u32(u32, a, 13) ^ rotr_u32(u32, a, 22);
            const maj = (a & b) | (c & (a | b));
            return .{
                @as(Word, @splat(t1_base +% sum0 +% maj)) +% word,
                @splat(a),
                @splat(b),
                @splat(c),
                @as(Word, @splat(d +% t1_base)) +% word,
                @splat(e),
                @splat(f),
                @splat(g),
            };
        }

        /// Advances one SIMD round from a per-lane working state and per-lane message word.
        pub inline fn advanceRound(working: *const States, word: Word, comptime round: usize) States {
            comptime assert(round < block_words);
            const a = working[0];
            const b = working[1];
            const c = working[2];
            const d = working[3];
            const e = working[4];
            const f = working[5];
            const g = working[6];
            const h = working[7];
            const scheduled = word +% @as(Word, @splat(sha256.round_constants[round]));
            const temp1 = scheduled +% h +% bigSigma1(e) +% choose(e, f, g);
            const majority_value = majority(a, b, c, a ^ b, b ^ c);
            return .{
                temp1 +% (bigSigma0(a) +% majority_value),
                a,
                b,
                c,
                d +% temp1,
                e,
                f,
                g,
            };
        }

        /// compressFinal from a uniform scalar prefix of rounds_done rounds, advancing one
        /// additional round with per-lane data_words[rounds_done] in-register.
        pub fn compressFinalAfterScalarStep(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
            states: *States,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
            comptime assert(rounds_done + 1 <= final_block.dataWordsCount());
            assert(prefix.rounds_done == rounds_done);
            inline for (0..rounds_done) |index| {
                assert(@reduce(.And, data_words[index] == @as(Word, @splat(prefix.words[index]))));
            }
            const words = finalWords(final_block, data_words);
            const working = advanceScalarPrefix(&prefix.working, words[rounds_done], rounds_done);
            states.* = compressRounds(rounds_done + 1, working, splat(&prefix.midstate), words);
        }

        /// compressFinal starting from a precomputed per-lane working state after rounds_done
        /// rounds, adding midstate as the feedforward.
        pub fn compressFinalAfterState(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            working: *const States,
            midstate: *const sha256.State,
            data_words: *const [final_block.dataWordsCount()]Word,
            states: *States,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
            comptime assert(rounds_done <= final_block.dataWordsCount());
            const words = finalWords(final_block, data_words);
            states.* = compressRounds(rounds_done, working.*, splat(midstate), words);
        }

        pub inline fn finalWords(
            comptime final_block: FinalBlock,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) BlockWords {
            const data_words_count = comptime final_block.dataWordsCount();
            const partial_bytes = final_block.data_bytes % 4;
            if (partial_bytes != 0) {
                const unused_mask: Word = @splat(~@as(u32, 0) >> (partial_bytes * 8));
                assert(@reduce(.Or, data_words[data_words_count - 1] & unused_mask) == 0);
            }
            var words: BlockWords = @splat(@splat(0));
            inline for (0..data_words_count) |index| words[index] = data_words[index];
            const padding_shift = word_bits - 8 - partial_bytes * 8;
            words[final_block.data_bytes / 4] |= @splat(@as(u32, sha256.padding_byte) << padding_shift);
            const length_bits = comptime final_block.messageBits();
            words[block_words - 2] = @splat(@truncate(length_bits >> word_bits));
            words[block_words - 1] = @splat(@truncate(length_bits));
            return words;
        }

        pub fn loadBlocks(blocks: *const [lane_count][sha256.block_bytes]u8) BlockWords {
            var word_lanes: [block_words][lane_count]u32 = undefined;
            for (0..block_words) |index| {
                for (0..lane_count) |lane| {
                    word_lanes[index][lane] = std.mem.readInt(u32, blocks[lane][index * 4 ..][0..4], .big);
                }
            }
            var words: BlockWords = undefined;
            inline for (0..block_words) |index| words[index] = word_lanes[index];
            return words;
        }

        /// Writes the first digest_prefix_bytes of each lane's digest (n for SLH-DSA).
        pub fn storeDigestPrefixes(
            comptime digest_prefix_bytes: usize,
            states: *const States,
            digests: *[lane_count][digest_prefix_bytes]u8,
        ) void {
            comptime assert(digest_prefix_bytes % 4 == 0);
            comptime assert(digest_prefix_bytes <= sha256.digest_bytes);
            inline for (0..digest_prefix_bytes / 4) |index| {
                const word_lanes: [lane_count]u32 = states[index];
                for (0..lane_count) |lane| {
                    std.mem.writeInt(u32, digests[lane][index * 4 ..][0..4], word_lanes[lane], .big);
                }
            }
        }

        pub fn storeDigests(states: *const States, digests: *[lane_count][sha256.digest_bytes]u8) void {
            storeDigestPrefixes(sha256.digest_bytes, states, digests);
        }

        /// Rounds first_round..64 from the working variables, then adds feedforward.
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
            var b_xor_c = b ^ c;
            inline for (first_round..sha256.rounds_count) |round| {
                const slot = round % block_words;
                if (round >= block_words) window[slot] = scheduleNext(&window, slot);
                const scheduled = window[slot] +% @as(Word, @splat(sha256.round_constants[round]));
                const a_xor_b = a ^ b;
                const majority_value = majority(a, b, c, a_xor_b, b_xor_c);
                b_xor_c = a_xor_b;
                var e_next: Word = undefined;
                var a_next: Word = undefined;
                if (latency_bound) {
                    // e' = (h + K + W + d + Ch) + Sigma1 and a' = ((e' - d) + Maj) + Sigma0: the
                    // only additions after the Sigma functions are the last ones of each chain.
                    const early = pinned((scheduled +% h) +% d);
                    e_next = pinned(pinned(early +% choose(e, f, g)) +% bigSigma1(e));
                    a_next = pinned(pinned(e_next -% d) +% majority_value) +% bigSigma0(a);
                } else {
                    const temp1 = scheduled +% h +% bigSigma1(e) +% choose(e, f, g);
                    e_next = d +% temp1;
                    a_next = temp1 +% (bigSigma0(a) +% majority_value);
                }
                h = g;
                g = f;
                f = e;
                e = e_next;
                d = c;
                c = b;
                b = a;
                a = a_next;
            }
            return .{
                feedforward[0] +% a, feedforward[1] +% b, feedforward[2] +% c, feedforward[3] +% d,
                feedforward[4] +% e, feedforward[5] +% f, feedforward[6] +% g, feedforward[7] +% h,
            };
        }

        /// One vector register per word: a single chain of rounds whose latency, not the
        /// vector units, bounds the compression, so the additions are ordered to shorten it.
        const latency_bound = builtin.cpu.arch == .x86_64 and lane_count >= 4 and
            lane_count * word_bits <= native_vector_bits;

        /// The value unchanged, as an opaque register so the compiler keeps the order of the
        /// additions around it.
        inline fn pinned(x: Word) Word {
            comptime assert(latency_bound);
            return asm (""
                : [out] "=v" (-> Word),
                : [in] "0" (x),
            );
        }

        inline fn scheduleNext(window: *const BlockWords, comptime slot: usize) Word {
            const minus_2 = window[(slot + block_words - 2) % block_words];
            const minus_7 = window[(slot + block_words - 7) % block_words];
            const minus_15 = window[(slot + block_words - 15) % block_words];
            const minus_16 = window[slot];
            return sigma1(minus_2) +% minus_7 +% sigma0(minus_15) +% minus_16;
        }

        inline fn rotr(x: Word, comptime bits: u5) Word {
            return std.math.rotr(Word, x, bits);
        }

        inline fn shr(x: Word, comptime bits: u5) Word {
            return x >> @splat(bits);
        }

        inline fn sigma0(x: Word) Word {
            return rotr(x, 7) ^ rotr(x, 18) ^ shr(x, 3);
        }

        inline fn sigma1(x: Word) Word {
            return rotr(x, 17) ^ rotr(x, 19) ^ shr(x, 10);
        }

        inline fn bigSigma0(x: Word) Word {
            return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
        }

        inline fn bigSigma1(x: Word) Word {
            return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
        }

        inline fn choose(e: Word, f: Word, g: Word) Word {
            return g ^ (e & (f ^ g));
        }

        /// Without ternary logic, reuses b ^ c, which is the previous round's a ^ b.
        inline fn majority(a: Word, b: Word, c: Word, a_xor_b: Word, b_xor_c: Word) Word {
            if (ternary_logic_comptime and lane_count >= ternary_lanes_min) return majorityTernary(lane_count, a, b, c);
            if (ternary_logic_comptime) return (a & b) | (c & (a | b));
            return b ^ (a_xor_b & b_xor_c);
        }
    };
}

/// The truth table of majority as one ternary-logic instruction: the compiler splits
/// (a & b) | (c & (a | b)) into two, which lengthens the round on one register per word and
/// costs an instruction (and a register copy) per register and round on wider words.
const majority_truth_table = 0xe8;
/// Fewest lanes given to the ternary-logic instruction: one 128-bit register.
const ternary_lanes_min = 4;
const majority_assembly = std.fmt.comptimePrint("vpternlogd ${d}, %[c], %[b], %[a]", .{majority_truth_table});

/// Majority of words of count lanes, one vpternlogd per native register.
inline fn majorityTernary(comptime count: usize, a: @Vector(count, u32), b: @Vector(count, u32), c: @Vector(count, u32)) @Vector(count, u32) {
    comptime assert(ternary_logic_comptime);
    comptime assert(count >= ternary_lanes_min);
    if (count * word_bits <= native_vector_bits) {
        return asm (majority_assembly
            : [out] "=v" (-> @Vector(count, u32)),
            : [a] "0" (a),
              [b] "v" (b),
              [c] "v" (c),
        );
    }
    const half = count / 2;
    const low_lanes = comptime halfMask(half, 0);
    const high_lanes = comptime halfMask(half, half);
    const low = majorityTernary(half, @shuffle(u32, a, undefined, low_lanes), @shuffle(u32, b, undefined, low_lanes), @shuffle(u32, c, undefined, low_lanes));
    const high = majorityTernary(half, @shuffle(u32, a, undefined, high_lanes), @shuffle(u32, b, undefined, high_lanes), @shuffle(u32, c, undefined, high_lanes));
    return @shuffle(u32, low, high, concatMask(half));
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

const test_seed: u64 = 0x5a256_0004;
const test_rounds_count = 64;
/// Each instantiation is a fully unrolled compression, so the lists stay short for compile time.
const test_lane_counts = [_]usize{ 1, 8, 16, 32 };
const test_final_lane_counts = [_]usize{ 1, 16 };
/// Every residue of the padding byte within a word, with and without a prefix, and the longest tail.
const test_final_shapes = [_]FinalBlock{
    FinalBlock.init(0, 0),
    FinalBlock.init(sha256.block_bytes, 1),
    FinalBlock.init(0, 2),
    FinalBlock.init(2 * sha256.block_bytes, 3),
    FinalBlock.init(sha256.block_bytes, 55),
};
const test_final_shapes_lane_count = 4;

fn expectLanesMatchPortable(comptime lane_count: usize, random: std.Random) !void {
    const L = Lanes(lane_count);
    var blocks: [lane_count][sha256.block_bytes]u8 = undefined;
    var states: L.States = undefined;
    var expected: [lane_count]sha256.State = undefined;
    for (0..lane_count) |lane| {
        random.bytes(&blocks[lane]);
        for (&expected[lane]) |*word| word.* = random.int(u32);
        L.setLaneState(&states, lane, &expected[lane]);
        try std.testing.expectEqual(expected[lane], L.laneState(&states, lane));
        sha256.compressPortable(&expected[lane], &blocks[lane]);
    }
    const words = L.loadBlocks(&blocks);
    L.compress(&states, &words);
    for (0..lane_count) |lane| {
        try std.testing.expectEqual(expected[lane], L.laneState(&states, lane));
    }
}

test "multi-buffer compress matches portable for every lane count" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    const random = prng.random();
    for (0..test_rounds_count) |_| {
        inline for (test_lane_counts) |lane_count| try expectLanesMatchPortable(lane_count, random);
    }
}

fn expectFinalMatchesStd(comptime lane_count: usize, comptime final_block: FinalBlock, random: std.Random) !void {
    const L = Lanes(lane_count);
    const prefix_bytes = final_block.prefix_bytes;
    const data_bytes = final_block.data_bytes;
    const words_count = comptime final_block.dataWordsCount();
    var prefix: [prefix_bytes]u8 = undefined;
    random.bytes(&prefix);
    var midstate = sha256.iv;
    for (0..prefix_bytes / sha256.block_bytes) |index| {
        sha256.compressPortable(&midstate, prefix[index * sha256.block_bytes ..][0..sha256.block_bytes]);
    }
    var messages: [lane_count][words_count * 4]u8 = @splat(@splat(0));
    var data_word_lanes: [words_count][lane_count]u32 = undefined;
    for (0..lane_count) |lane| {
        random.bytes(messages[lane][0..data_bytes]);
        for (0..words_count) |index| {
            data_word_lanes[index][lane] = std.mem.readInt(u32, messages[lane][index * 4 ..][0..4], .big);
        }
    }
    var data_words: [words_count]L.Word = undefined;
    inline for (0..words_count) |index| data_words[index] = data_word_lanes[index];
    var states = L.splat(&midstate);
    L.compressFinal(final_block, &states, &data_words);
    var digests: [lane_count][sha256.digest_bytes]u8 = undefined;
    L.storeDigests(&states, &digests);
    var prefixes: [lane_count][slh_dsa_sha2_n16.n_bytes]u8 = undefined;
    L.storeDigestPrefixes(slh_dsa_sha2_n16.n_bytes, &states, &prefixes);
    for (0..lane_count) |lane| {
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        hasher.update(&prefix);
        hasher.update(messages[lane][0..data_bytes]);
        var expected: [sha256.digest_bytes]u8 = undefined;
        hasher.final(&expected);
        try std.testing.expectEqualSlices(u8, &expected, &digests[lane]);
        try std.testing.expectEqualSlices(u8, expected[0..slh_dsa_sha2_n16.n_bytes], &prefixes[lane]);
    }
}

test "multi-buffer final block matches std for slh-dsa shapes and every padding offset" {
    @setEvalBranchQuota(unroll_branch_quota);
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    const random = prng.random();
    for (0..test_rounds_count / 8) |_| {
        inline for (test_final_lane_counts) |lane_count| {
            try expectFinalMatchesStd(lane_count, slh_dsa_sha2_n16.f, random);
            try expectFinalMatchesStd(lane_count, slh_dsa_sha2_n16.h, random);
        }
        inline for (test_final_shapes) |final_block| {
            try expectFinalMatchesStd(test_final_shapes_lane_count, final_block, random);
        }
    }
}

fn expectPrefixMatchesFinal(comptime lane_count: usize, comptime final_block: FinalBlock, comptime rounds_done: usize, random: std.Random) !void {
    const L = Lanes(lane_count);
    const words_count = comptime final_block.dataWordsCount();
    var midstate: sha256.State = undefined;
    for (&midstate) |*word| word.* = random.int(u32);
    var uniform: [rounds_done]u32 = undefined;
    for (&uniform) |*word| word.* = random.int(u32);
    var data_words: [words_count]L.Word = undefined;
    for (&data_words) |*word| {
        var word_lanes: [lane_count]u32 = undefined;
        for (&word_lanes) |*lane_word| lane_word.* = random.int(u32);
        word.* = word_lanes;
    }
    inline for (0..rounds_done) |index| data_words[index] = @splat(uniform[index]);
    const partial_bytes = final_block.data_bytes % 4;
    if (partial_bytes != 0) data_words[words_count - 1] &= @splat(~(~@as(u32, 0) >> (partial_bytes * 8)));
    var expected = L.splat(&midstate);
    L.compressFinal(final_block, &expected, &data_words);
    const prefix = RoundsPrefix.init(&midstate, &uniform);
    var actual: L.States = undefined;
    L.compressFinalAfterPrefix(final_block, rounds_done, &prefix, &data_words, &actual);
    for (0..lane_count) |lane| try std.testing.expectEqual(L.laneState(&expected, lane), L.laneState(&actual, lane));
}

test "final block after a uniform rounds prefix matches the full compression" {
    @setEvalBranchQuota(unroll_branch_quota);
    var prng = std.Random.DefaultPrng.init(test_seed + 2);
    const random = prng.random();
    for (0..test_rounds_count / 8) |_| {
        try expectPrefixMatchesFinal(16, slh_dsa_sha2_n16.f, 3, random);
        try expectPrefixMatchesFinal(16, slh_dsa_sha2_n16.h, 5, random);
        try expectPrefixMatchesFinal(4, slh_dsa_sha2_n16.f, 0, random);
    }
}
