//! SHA2 tweakable hashes (FIPS 205 section 11.2) on transposed lanes: every lane hashes
//! PK.seed-midstate || ADRSc || M for its own ADRS and M.
//!
//! The 22-byte ADRSc leaves M two bytes into word 5, so data word 5 + q is the funnel shift
//! of value words q - 1 and q by 16 bits; ADRS word 5 carries only the two ADRS bytes 20..22.

const std = @import("std");
const assert = std.debug.assert;
const sha256 = @import("../../sha256.zig");
const address_mod = @import("../address.zig");
const engine = @import("engine.zig");

pub const word_bytes = 4;
const word_bits = 32;
const half_bits = 16;
const low_half_mask: u32 = 0xffff;
const byte_bits = 8;
/// ADRSc words 0..4 whole, word 5 holding ADRSc bytes 20..22 in its high half.
pub const address_words = 6;
const address_whole_words = 5;
comptime {
    assert(address_whole_words * word_bytes + word_bytes / 2 == address_mod.bytes_compressed);
}

pub fn Tweak(comptime E: type, comptime n: usize) type {
    comptime assert(n % word_bytes == 0);
    return struct {
        pub const lanes = E.lanes;
        pub const Word = E.Word;
        pub const value_words = n / word_bytes;
        pub const Value = [value_words]Word;
        pub const AddressWords = [address_words]Word;

        /// The scalar part of ADRSc shared by every lane: layer, tree and type.
        pub const Uniform = struct {
            layer: u32,
            tree: u64,
            type: address_mod.Type,
        };

        pub fn uniformOf(address: *const address_mod.Address) Uniform {
            return .{ .layer = address.layer, .tree = address.tree, .type = address.type };
        }

        fn splatWord(word: u32) Word {
            return @splat(word);
        }

        fn shiftHigh(word: Word) Word {
            return word << @splat(half_bits);
        }

        fn shiftLow(word: Word) Word {
            return word >> @splat(half_bits);
        }

        /// ADRSc words for per-lane key pair, chain or height, and hash or index.
        pub fn addressWords(uniform: Uniform, key_pair: Word, chain_or_height: Word, hash_or_index: Word) AddressWords {
            assert(uniform.layer <= std.math.maxInt(u8));
            const low_half: Word = @splat(low_half_mask);
            const tree_low_byte: u32 = @truncate(uniform.tree);
            const type_byte: u32 = @backingInt(uniform.type);
            return .{
                splatWord((uniform.layer << 24) | @as(u32, @truncate(uniform.tree >> 40))),
                splatWord(@truncate(uniform.tree >> 8)),
                splatWord((tree_low_byte << 24) | (type_byte << 16)) | shiftLow(key_pair),
                shiftHigh(key_pair & low_half) | shiftLow(chain_or_height),
                shiftHigh(chain_or_height & low_half) | shiftLow(hash_or_index),
                shiftHigh(hash_or_index & low_half),
            };
        }

        /// The first count address words, which must be uniform across lanes.
        pub fn uniformWords(comptime count: usize, words: *const AddressWords) [count]u32 {
            comptime assert(count <= address_whole_words);
            var out: [count]u32 = undefined;
            inline for (0..count) |index| {
                out[index] = laneWord(words[index], 0);
                assert(@reduce(.And, words[index] == splatWord(out[index])));
            }
            return out;
        }

        pub fn dataWordsCount(comptime input_words: usize) usize {
            return address_words + input_words;
        }

        pub fn dataBytes(comptime input_words: usize) usize {
            return address_mod.bytes_compressed + input_words * word_bytes;
        }

        /// ADRSc || input as big-endian data words; the bytes after the data are zero.
        pub inline fn dataWords(comptime input_words: usize, address: *const AddressWords, input: *const [input_words]Word) [dataWordsCount(input_words)]Word {
            comptime assert(input_words >= 1);
            var words: [dataWordsCount(input_words)]Word = undefined;
            inline for (0..address_whole_words) |index| words[index] = address[index];
            words[address_whole_words] = address[address_whole_words] | shiftLow(input[0]);
            inline for (1..input_words) |index| {
                words[address_whole_words + index] = shiftHigh(input[index - 1]) | shiftLow(input[index]);
            }
            words[address_whole_words + input_words] = shiftHigh(input[input_words - 1]);
            return words;
        }

        pub fn singleBlock(comptime input_words: usize) engine.FinalBlock {
            return engine.FinalBlock.init(sha256.block_bytes, dataBytes(input_words));
        }

        /// F, H or PRF of every lane: one block after the PK.seed midstate in prefix, whose
        /// rounds_done leading address words are uniform.
        pub inline fn single(
            comptime input_words: usize,
            comptime rounds_done: usize,
            prefix: *const engine.RoundsPrefix,
            address: *const AddressWords,
            input: *const [input_words]Word,
        ) Value {
            const words = dataWords(input_words, address, input);
            const states = E.compressSingle(comptime singleBlock(input_words), rounds_done, prefix, &words);
            return states[0..value_words].*;
        }

        /// F, H or PRF from a uniform scalar prefix of rounds_done rounds plus one per-lane
        /// round computed in-register.
        pub inline fn singleAfterScalarStep(
            comptime input_words: usize,
            comptime rounds_done: usize,
            prefix: *const engine.RoundsPrefix,
            address: *const AddressWords,
            input: *const [input_words]Word,
        ) Value {
            const words = dataWords(input_words, address, input);
            const states = E.compressSingleAfterScalarStep(comptime singleBlock(input_words), rounds_done, prefix, &words);
            return states[0..value_words].*;
        }

        /// F, H or PRF starting from a precomputed per-lane working state after rounds_done rounds.
        pub inline fn singleAfterState(
            comptime input_words: usize,
            comptime rounds_done: usize,
            working: *const E.States,
            midstate: *const sha256.State,
            address: *const AddressWords,
            input: *const [input_words]Word,
        ) Value {
            const words = dataWords(input_words, address, input);
            const states = E.compressSingleAfterState(comptime singleBlock(input_words), rounds_done, working, midstate, &words);
            return states[0..value_words].*;
        }

        /// T_l of every lane over input_words words after the PK.seed midstate.
        pub fn multiBlock(
            comptime input_words: usize,
            midstate: *const sha256.State,
            address: *const AddressWords,
            input: *const [input_words]Word,
        ) Value {
            const bytes = comptime dataBytes(input_words);
            const full_blocks = comptime bytes / sha256.block_bytes;
            const tail_bytes = comptime bytes % sha256.block_bytes;
            const final_block = comptime engine.FinalBlock.init(sha256.block_bytes * (1 + full_blocks), tail_bytes);
            const words = dataWords(input_words, address, input);
            var batch = E.Batch.init(midstate);
            for (0..full_blocks) |block| {
                batch.compress(words[block * engine.block_words ..][0..engine.block_words]);
            }
            const tail_words = comptime final_block.dataWordsCount();
            const tail_first = comptime full_blocks * engine.block_words;
            const states = batch.finishFinal(final_block, words[tail_first..][0..tail_words]);
            return states[0..value_words].*;
        }

        /// Lane lane of value as n bytes.
        pub fn laneBytes(value: *const Value, lane: usize, out: *[n]u8) void {
            assert(lane < lanes);
            inline for (0..value_words) |index| {
                std.mem.writeInt(u32, out[index * word_bytes ..][0..word_bytes], laneWord(value[index], lane), .big);
            }
        }

        pub fn setLaneBytes(value: *Value, lane: usize, bytes: *const [n]u8) void {
            assert(lane < lanes);
            inline for (0..value_words) |index| {
                var lane_words: [lanes]u32 = value[index];
                lane_words[lane] = std.mem.readInt(u32, bytes[index * word_bytes ..][0..word_bytes], .big);
                value[index] = lane_words;
            }
        }

        /// The value whose lane i is rows[i].
        pub fn transposeBytes(rows: *const [lanes]*const [n]u8) Value {
            var columns: [value_words][lanes]u32 = undefined;
            for (rows, 0..) |row, lane| {
                inline for (0..value_words) |index| {
                    columns[index][lane] = std.mem.readInt(u32, row[index * word_bytes ..][0..word_bytes], .big);
                }
            }
            var value: Value = undefined;
            inline for (0..value_words) |index| value[index] = columns[index];
            return value;
        }

        /// The same n bytes in every lane.
        pub fn splatBytes(bytes: *const [n]u8) Value {
            var value: Value = undefined;
            inline for (0..value_words) |index| {
                value[index] = @splat(std.mem.readInt(u32, bytes[index * word_bytes ..][0..word_bytes], .big));
            }
            return value;
        }

        pub fn laneWord(word: Word, lane: usize) u32 {
            assert(lane < lanes);
            const lane_words: [lanes]u32 = word;
            return lane_words[lane];
        }

        pub fn iota(first: u32) Word {
            return splatWord(first) +% std.simd.iota(u32, lanes);
        }
    };
}

const testing = std.testing;
const hash_mod = @import("../hash.zig");
const params = @import("../params.zig");

fn expectTweakMatchesHash(comptime E: type, comptime p: params.Params, random: std.Random) !void {
    const T = Tweak(E, p.n);
    var pk_seed: [p.n]u8 = undefined;
    random.bytes(&pk_seed);
    const context = hash_mod.Hash(p).init(&pk_seed);
    var address: address_mod.Address = .{};
    address.setLayerAddress(random.uintLessThan(u32, p.d));
    address.setTreeAddress(random.int(u64));
    address.setTypeAndClear(.wots_hash);
    const uniform = T.uniformOf(&address);
    const key_pairs = T.iota(random.int(u32));
    const chains = T.iota(random.int(u32));
    const hashes: T.Word = @splat(random.int(u32));
    const words = T.addressWords(uniform, key_pairs, chains, hashes);
    var inputs: [T.lanes][p.n]u8 = undefined;
    var input: T.Value = undefined;
    for (&inputs, 0..) |*bytes, lane| {
        random.bytes(bytes);
        T.setLaneBytes(&input, lane, bytes);
    }
    const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(2, &words));
    const outputs = T.single(T.value_words, 2, &prefix, &words, &input);
    for (0..T.lanes) |lane| {
        var lane_address = address;
        lane_address.setKeyPairAddress(T.laneWord(key_pairs, lane));
        lane_address.setChainAddress(T.laneWord(chains, lane));
        lane_address.setHashAddress(T.laneWord(hashes, lane));
        var expected: [p.n]u8 = undefined;
        context.f(&lane_address, &inputs[lane], &expected);
        var actual: [p.n]u8 = undefined;
        T.laneBytes(&outputs, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
    if (p.category != 1) return;
    const long_words = 140;
    var long_input: [long_words]T.Word = undefined;
    for (&long_input) |*word| {
        var lane_words: [T.lanes]u32 = undefined;
        for (&lane_words) |*lane_word| lane_word.* = random.int(u32);
        word.* = lane_words;
    }
    const long_outputs = T.multiBlock(long_words, &context.midstate_sha256, &words, &long_input);
    for (0..T.lanes) |lane| {
        var lane_address = address;
        lane_address.setKeyPairAddress(T.laneWord(key_pairs, lane));
        lane_address.setChainAddress(T.laneWord(chains, lane));
        lane_address.setHashAddress(T.laneWord(hashes, lane));
        var bytes: [long_words * word_bytes]u8 = undefined;
        for (0..long_words) |index| std.mem.writeInt(u32, bytes[index * word_bytes ..][0..word_bytes], T.laneWord(long_input[index], lane), .big);
        var expected: [p.n]u8 = undefined;
        context.t(&lane_address, &bytes, &expected);
        var actual: [p.n]u8 = undefined;
        T.laneBytes(&long_outputs, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "transposed F and T_l equal the scalar tweakable hashes for every SHA2 n" {
    var prng = std.Random.DefaultPrng.init(0x5a256_e002);
    inline for (.{ params.sha2_128s, params.sha2_192s, params.sha2_256s }) |p| {
        for (0..8) |_| {
            try expectTweakMatchesHash(engine.Transposed(8), p, prng.random());
            try expectTweakMatchesHash(engine.Transposed(32), p, prng.random());
            if (sha256.x86.compiles and sha256.x86.detect()) try expectTweakMatchesHash(engine.Streams(sha256.x86, 8), p, prng.random());
            if (sha256.aarch64.compiles and sha256.aarch64.detect()) try expectTweakMatchesHash(engine.Streams(sha256.aarch64, 8), p, prng.random());
        }
    }
}
