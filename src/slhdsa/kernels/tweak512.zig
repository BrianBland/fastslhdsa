//! SHA-512 tweakable hashes H and T_l of SLH-DSA categories 3 and 5 (FIPS 205 section
//! 11.2.2) on transposed lanes: every lane hashes PK.seed-midstate || ADRSc || M for its
//! own ADRS and M, with PK.seed padded to one 128-byte block.
//!
//! Values stay in the 32-bit words of the SHA-256 lanes (tweak.zig); the 64-bit message
//! word i is the 32-bit data words 2i and 2i + 1, and the n-byte digest goes back as the
//! high and low halves of the first n / 8 state words.

const std = @import("std");
const assert = std.debug.assert;
const sha512 = @import("../../sha512.zig");
const tweak = @import("tweak.zig");
const engine512 = @import("engine512.zig");

const narrow_bits = 32;
const half_bits = 16;
const narrow_per_wide = 2;
const address_whole_words = 5;
/// 64-bit message words that hold only ADRSc bytes uniform across a tree's lanes: layer,
/// tree, type and key pair; the last of them is uniform only for node addresses.
pub const address_wide_words_max = 2;

pub fn Tweak512(comptime E: type, comptime W: type, comptime n: usize) type {
    comptime assert(E.lanes == W.lanes);
    comptime assert(n % sha512.word_bytes == 0);
    return struct {
        const T = tweak.Tweak(E, n);
        pub const lanes = E.lanes;
        pub const Word = T.Word;
        pub const Wide = W.Word;
        pub const Value = T.Value;
        pub const AddressWords = T.AddressWords;
        pub const Engine = W;
        const digest_words = n / sha512.word_bytes;
        const narrow_per_block = sha512.block_words * narrow_per_wide;

        pub fn dataBytes(comptime input_words: usize) usize {
            return T.dataBytes(input_words);
        }

        pub fn singleBlock(comptime input_words: usize) engine512.FinalBlock {
            return engine512.FinalBlock.init(sha512.block_bytes, dataBytes(input_words));
        }

        /// The first count 64-bit address words, which must be uniform across lanes.
        pub fn uniformWords(comptime count: usize, address: *const AddressWords) [count]u64 {
            comptime assert(count <= address_wide_words_max);
            const narrow = T.uniformWords(count * narrow_per_wide, address);
            var out: [count]u64 = undefined;
            inline for (0..count) |index| {
                out[index] = (@as(u64, narrow[2 * index]) << narrow_bits) | narrow[2 * index + 1];
            }
            return out;
        }

        inline fn wide(high: Word, low: Word) Wide {
            const high_wide: Wide = @intCast(high);
            const low_wide: Wide = @intCast(low);
            return (high_wide << @splat(narrow_bits)) | low_wide;
        }

        /// 32-bit data word index of ADRSc || input, index known at comptime.
        inline fn narrowWord(comptime input_words: usize, comptime index: usize, address: *const AddressWords, input: *const [input_words]Word) Word {
            if (index < address_whole_words) return address[index];
            if (index == address_whole_words) return address[index] | (input[0] >> @splat(half_bits));
            if (index > address_whole_words + input_words) return @splat(0);
            const high = input[index - address_whole_words - 1] << @splat(half_bits);
            if (index - address_whole_words >= input_words) return high;
            return high | (input[index - address_whole_words] >> @splat(half_bits));
        }

        /// 32-bit data word index inside a full block after the first, where both halves come
        /// from the input.
        inline fn narrowWordInner(comptime input_words: usize, index: usize, input: *const [input_words]Word) Word {
            assert(index > address_whole_words);
            assert(index - address_whole_words < input_words);
            const high = input[index - address_whole_words - 1] << @splat(half_bits);
            return high | (input[index - address_whole_words] >> @splat(half_bits));
        }

        inline fn wideWordsAt(comptime input_words: usize, comptime count: usize, comptime first: usize, address: *const AddressWords, input: *const [input_words]Word) [count]Wide {
            var out: [count]Wide = undefined;
            inline for (0..count) |index| {
                const narrow = first + narrow_per_wide * index;
                out[index] = wide(narrowWord(input_words, narrow, address, input), narrowWord(input_words, narrow + 1, address, input));
            }
            return out;
        }

        fn blockInner(comptime input_words: usize, block: usize, input: *const [input_words]Word) [sha512.block_words]Wide {
            var out: [sha512.block_words]Wide = undefined;
            const first = block * narrow_per_block;
            inline for (0..sha512.block_words) |index| {
                const narrow = first + narrow_per_wide * index;
                out[index] = wide(narrowWordInner(input_words, narrow, input), narrowWordInner(input_words, narrow + 1, input));
            }
            return out;
        }

        fn valueOf(states: *const W.States) Value {
            var value: Value = undefined;
            inline for (0..digest_words) |index| {
                value[2 * index] = @truncate(states[index] >> @splat(narrow_bits));
                value[2 * index + 1] = @truncate(states[index]);
            }
            return value;
        }

        /// H of every lane: one block after the PK.seed midstate in prefix, whose rounds_done
        /// leading 64-bit address words are uniform. Lanes from valid on are not computed.
        pub inline fn single(
            comptime input_words: usize,
            comptime rounds_done: usize,
            prefix: *const engine512.RoundsPrefix,
            address: *const AddressWords,
            input: *const [input_words]Word,
            valid: usize,
        ) Value {
            const final_block = comptime singleBlock(input_words);
            const words = wideWordsAt(input_words, final_block.dataWordsCount(), 0, address, input);
            const states = W.compressSingle(final_block, rounds_done, prefix, &words, valid);
            return valueOf(&states);
        }

        /// T_l of every lane over input_words 32-bit words after the PK.seed midstate.
        pub fn multiBlock(
            comptime input_words: usize,
            midstate: *const sha512.State,
            address: *const AddressWords,
            input: *const [input_words]Word,
            valid: usize,
        ) Value {
            const bytes = comptime dataBytes(input_words);
            const full_blocks = comptime bytes / sha512.block_bytes;
            const tail_bytes = comptime bytes % sha512.block_bytes;
            const final_block = comptime engine512.FinalBlock.init(sha512.block_bytes * (1 + full_blocks), tail_bytes);
            var batch = W.Batch.init(midstate);
            if (full_blocks > 0) {
                batch.compress(&wideWordsAt(input_words, sha512.block_words, 0, address, input), valid);
            }
            var block: usize = 1;
            while (block < full_blocks) : (block += 1) {
                batch.compress(&blockInner(input_words, block, input), valid);
            }
            const tail_words = comptime final_block.dataWordsCount();
            const tail = wideWordsAt(input_words, tail_words, full_blocks * narrow_per_block, address, input);
            const states = batch.finishFinal(final_block, &tail, valid);
            return valueOf(&states);
        }
    };
}

const testing = std.testing;
const hash_mod = @import("../hash.zig");
const params = @import("../params.zig");
const address_mod = @import("../address.zig");
const engine = @import("engine.zig");

fn expectTweak512MatchesHash(comptime E: type, comptime W: type, comptime p: params.Params, random: std.Random) !void {
    const T = tweak.Tweak(E, p.n);
    const X = Tweak512(E, W, p.n);
    var pk_seed: [p.n]u8 = undefined;
    random.bytes(&pk_seed);
    const context = hash_mod.Hash(p).init(&pk_seed);
    var address: address_mod.Address = .{};
    address.setLayerAddress(random.uintLessThan(u32, p.d));
    address.setTreeAddress(random.int(u64));
    address.setTypeAndClear(.tree);
    const uniform = T.uniformOf(&address);
    const key_pairs: T.Word = @splat(random.int(u16));
    const heights: T.Word = @splat(random.int(u16));
    const indices = T.iota(random.int(u32));
    const words = T.addressWords(uniform, key_pairs, heights, indices);
    var left: T.Value = undefined;
    var right: T.Value = undefined;
    var left_bytes: [T.lanes][p.n]u8 = undefined;
    var right_bytes: [T.lanes][p.n]u8 = undefined;
    for (0..T.lanes) |lane| {
        random.bytes(&left_bytes[lane]);
        random.bytes(&right_bytes[lane]);
        T.setLaneBytes(&left, lane, &left_bytes[lane]);
        T.setLaneBytes(&right, lane, &right_bytes[lane]);
    }
    const input = left ++ right;
    const prefix = engine512.RoundsPrefix.init(&context.midstate_sha512, &X.uniformWords(2, &words));
    const valid = random.intRangeAtMost(usize, 1, T.lanes);
    const outputs = X.single(2 * T.value_words, 2, &prefix, &words, &input, valid);
    for (0..valid) |lane| {
        var lane_address = address;
        lane_address.setKeyPairAddress(T.laneWord(key_pairs, lane));
        lane_address.setTreeHeight(T.laneWord(heights, lane));
        lane_address.setTreeIndex(T.laneWord(indices, lane));
        var expected: [p.n]u8 = undefined;
        context.h(&lane_address, &left_bytes[lane], &right_bytes[lane], &expected);
        var actual: [p.n]u8 = undefined;
        T.laneBytes(&outputs, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
    const value_counts = comptime [_]usize{ 1, 2, 3, 8, 13, p.len() };
    inline for (0..value_counts.len) |count_index| {
        const long_words = comptime value_counts[count_index] * T.value_words;
        var long_input: [long_words]T.Word = undefined;
        for (&long_input) |*word| {
            var lane_words: [T.lanes]u32 = undefined;
            for (&lane_words) |*lane_word| lane_word.* = random.int(u32);
            word.* = lane_words;
        }
        const long_outputs = X.multiBlock(long_words, &context.midstate_sha512, &words, &long_input, valid);
        for (0..valid) |lane| {
            var lane_address = address;
            lane_address.setKeyPairAddress(T.laneWord(key_pairs, lane));
            lane_address.setTreeHeight(T.laneWord(heights, lane));
            lane_address.setTreeIndex(T.laneWord(indices, lane));
            var bytes: [long_words * tweak.word_bytes]u8 = undefined;
            for (0..long_words) |index| std.mem.writeInt(u32, bytes[index * tweak.word_bytes ..][0..tweak.word_bytes], T.laneWord(long_input[index], lane), .big);
            var expected: [p.n]u8 = undefined;
            context.t(&lane_address, &bytes, &expected);
            var actual: [p.n]u8 = undefined;
            T.laneBytes(&long_outputs, lane, &actual);
            try testing.expectEqualSlices(u8, &expected, &actual);
        }
    }
}

test "SHA-512 H and T_l on lanes equal the scalar tweakable hashes for n = 24 and 32" {
    var prng = std.Random.DefaultPrng.init(0x5a512_e002);
    inline for (.{ params.sha2_192s, params.sha2_256s }) |p| {
        for (0..4) |_| {
            try expectTweak512MatchesHash(engine.Transposed(8), engine512.Grouped(8, 8), p, prng.random());
            try expectTweak512MatchesHash(engine.Transposed(32), engine512.Grouped(32, 16), p, prng.random());
            try expectTweak512MatchesHash(engine.Transposed(32), engine512.Paired(engine.Transposed(32)), p, prng.random());
            if (sha512.aarch64.compiles and sha512.aarch64.detect()) {
                try expectTweak512MatchesHash(engine.Transposed(8), engine512.Streams(sha512.aarch64, 8), p, prng.random());
            }
        }
    }
}
