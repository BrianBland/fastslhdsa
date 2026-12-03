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
            compressWords(states, words.*);
        }

        /// Compresses the final block of each lane's fixed-length message; data_words carry
        /// the message bytes big-endian with the bytes past final_block.data_bytes zero.
        pub fn compressFinal(
            comptime final_block: FinalBlock,
            states: *States,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) void {
            @setEvalBranchQuota(unroll_branch_quota);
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
            compressWords(states, words);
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

        inline fn compressWords(states: *States, words_initial: BlockWords) void {
            var window = words_initial;
            var a = states[0];
            var b = states[1];
            var c = states[2];
            var d = states[3];
            var e = states[4];
            var f = states[5];
            var g = states[6];
            var h = states[7];
            var b_xor_c = b ^ c;
            inline for (0..sha256.rounds_count) |round| {
                const slot = round % block_words;
                if (round >= block_words) window[slot] = scheduleNext(&window, slot);
                const scheduled = window[slot] +% @as(Word, @splat(sha256.round_constants[round]));
                const temp1 = scheduled +% h +% bigSigma1(e) +% choose(e, f, g);
                const a_xor_b = a ^ b;
                const temp2 = bigSigma0(a) +% majority(a, b, c, a_xor_b, b_xor_c);
                b_xor_c = a_xor_b;
                h = g;
                g = f;
                f = e;
                e = d +% temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 +% temp2;
            }
            states[0] +%= a;
            states[1] +%= b;
            states[2] +%= c;
            states[3] +%= d;
            states[4] +%= e;
            states[5] +%= f;
            states[6] +%= g;
            states[7] +%= h;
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
            if (ternary_logic_comptime) return (a & b) | (c & (a | b));
            return b ^ (a_xor_b & b_xor_c);
        }
    };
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
