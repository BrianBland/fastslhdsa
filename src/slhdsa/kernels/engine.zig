//! SHA-256 compression engines over transposed words: Word holds one message or state word
//! of every lane, so the tweakable-hash and tree code above is written once and each
//! backend only supplies compress, compressFinal and compressSingle.
//!
//! Transposed(lane_count) is the multi-buffer of sha256/multi.zig (AVX-512 and AVX2 lanes).
//! Streams(arch, stream_count) runs interleaved SHA-NI or Armv8 SHA2 streams and transposes
//! words and states in and out of each lane's packed form around every compression.

const std = @import("std");
const assert = std.debug.assert;
const sha256 = @import("../../sha256.zig");
const multi = sha256.multi;

pub const FinalBlock = multi.FinalBlock;
pub const RoundsPrefix = multi.RoundsPrefix;
pub const block_words = multi.block_words;
pub const state_words = multi.state_words;
const vector_words = 4;
const block_vectors = block_words / vector_words;

pub fn Transposed(comptime lane_count: usize) type {
    const L = multi.Lanes(lane_count);
    return struct {
        pub const lanes = lane_count;
        pub const Word = L.Word;
        pub const States = L.States;
        pub const name = std.fmt.comptimePrint("{d} transposed lanes", .{lane_count});
        pub const supports_vector_prefix = true;
        pub const advanceScalarPrefix = L.advanceScalarPrefix;
        pub const advanceRound = L.advanceRound;

        pub fn splat(state: *const sha256.State) States {
            return L.splat(state);
        }

        pub fn compress(states: *States, words: *const [block_words]Word) void {
            L.compress(states, words);
        }

        pub fn compressFinal(comptime final_block: FinalBlock, states: *States, data_words: *const [final_block.dataWordsCount()]Word) void {
            L.compressFinal(final_block, states, data_words);
        }

        /// The single final block from prefix.midstate, skipping the rounds_done uniform rounds.
        pub fn compressSingle(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) States {
            comptime assert(final_block.prefix_bytes == sha256.block_bytes);
            var states: States = undefined;
            L.compressFinalAfterPrefix(final_block, rounds_done, prefix, data_words, &states);
            return states;
        }

        pub fn compressSingleAfterScalarStep(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) States {
            comptime assert(final_block.prefix_bytes == sha256.block_bytes);
            var states: States = undefined;
            L.compressFinalAfterScalarStep(final_block, rounds_done, prefix, data_words, &states);
            return states;
        }

        pub fn compressSingleAfterState(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            working: *const States,
            midstate: *const sha256.State,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) States {
            comptime assert(final_block.prefix_bytes == sha256.block_bytes);
            var states: States = undefined;
            L.compressFinalAfterState(final_block, rounds_done, working, midstate, data_words, &states);
            return states;
        }

        pub const Batch = struct {
            states: States,

            pub fn init(midstate: *const sha256.State) Batch {
                return .{ .states = splat(midstate) };
            }

            pub fn compress(self: *Batch, words: *const [block_words]Word) void {
                L.compress(&self.states, words);
            }

            pub fn finishFinal(self: *Batch, comptime final_block: FinalBlock, data_words: *const [final_block.dataWordsCount()]Word) States {
                L.compressFinal(final_block, &self.states, data_words);
                return self.states;
            }
        };
    };
}

/// arch is sha256.x86 or sha256.aarch64: pack, unpack, Packed, BlockWords, compressStreams.
pub fn Streams(comptime arch_module: type, comptime stream_count: usize) type {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= arch_module.streams_max);
    const L = multi.Lanes(stream_count);
    return struct {
        pub const lanes = stream_count;
        pub const Word = @Vector(stream_count, u32);
        pub const States = [state_words]Word;
        pub const name = std.fmt.comptimePrint("{d} interleaved sha streams", .{stream_count});
        pub const supports_vector_prefix = false;
        pub const arch = arch_module;
        const Vector = arch.Vector;

        pub fn splat(state: *const sha256.State) States {
            return L.splat(state);
        }

        fn packStates(states: *const States) [stream_count]arch.Packed {
            var packed_states: [stream_count]arch.Packed = undefined;
            inline for (0..stream_count) |stream| {
                var state: sha256.State = undefined;
                inline for (0..state_words) |index| state[index] = states[index][stream];
                packed_states[stream] = arch.pack(&state);
            }
            return packed_states;
        }

        fn unpackStates(packed_states: *const [stream_count]arch.Packed) States {
            var states: States = undefined;
            var unpacked: [stream_count]sha256.State = undefined;
            inline for (0..stream_count) |stream| unpacked[stream] = arch.unpack(packed_states[stream]);
            inline for (0..state_words) |index| {
                var word: [stream_count]u32 = undefined;
                inline for (0..stream_count) |stream| word[stream] = unpacked[stream][index];
                states[index] = word;
            }
            return states;
        }

        fn streamWords(words: *const [block_words]Word) [stream_count]arch.BlockWords {
            var stream_words: [stream_count]arch.BlockWords = undefined;
            inline for (0..block_vectors) |quad| {
                inline for (0..stream_count) |stream| {
                    stream_words[stream][quad] = Vector{
                        words[quad * vector_words][stream],
                        words[quad * vector_words + 1][stream],
                        words[quad * vector_words + 2][stream],
                        words[quad * vector_words + 3][stream],
                    };
                }
            }
            return stream_words;
        }

        pub fn compress(states: *States, words: *const [block_words]Word) void {
            var packed_states = packStates(states);
            const stream_words = streamWords(words);
            arch.compressStreams(stream_count, &packed_states, &stream_words);
            states.* = unpackStates(&packed_states);
        }

        pub fn compressFinal(comptime final_block: FinalBlock, states: *States, data_words: *const [final_block.dataWordsCount()]Word) void {
            const words = L.finalWords(final_block, data_words);
            compress(states, &words);
        }

        /// The single final block from prefix.midstate; skips quad 0 when four or more
        /// leading message words are uniform across every lane.
        pub fn compressSingle(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
        ) States {
            comptime assert(final_block.prefix_bytes == sha256.block_bytes);
            assert(prefix.rounds_done == rounds_done);
            const words = L.finalWords(final_block, data_words);
            const midstate = arch.pack(&prefix.midstate);
            var packed_states: [stream_count]arch.Packed = undefined;
            const stream_words = streamWords(&words);
            if (rounds_done >= vector_words) {
                const q0 = arch.quad0(midstate, .{ prefix.words[0], prefix.words[1], prefix.words[2], prefix.words[3] });
                arch.compressStreamsAfterQuad0UniformAll(stream_count, midstate, q0, &stream_words, &packed_states);
            } else {
                packed_states = @splat(midstate);
                arch.compressStreams(stream_count, &packed_states, &stream_words);
            }
            return unpackStates(&packed_states);
        }

        /// Multi-block stream state that stays packed across blocks until finishFinal.
        pub const Batch = struct {
            states: [stream_count]arch.Packed,

            pub fn init(midstate: *const sha256.State) Batch {
                return .{ .states = @splat(arch.pack(midstate)) };
            }

            pub fn compress(self: *Batch, words: *const [block_words]Word) void {
                const stream_words = streamWords(words);
                arch.compressStreams(stream_count, &self.states, &stream_words);
            }

            pub fn finishFinal(self: *Batch, comptime final_block: FinalBlock, data_words: *const [final_block.dataWordsCount()]Word) States {
                const words = L.finalWords(final_block, data_words);
                const stream_words = streamWords(&words);
                arch.compressStreams(stream_count, &self.states, &stream_words);
                return unpackStates(&self.states);
            }
        };
    };
}

const testing = std.testing;
const test_seed: u64 = 0x5a256_e001;

fn laneWord(comptime Word: type, word: Word, lane: usize) u32 {
    const lane_words: [@typeInfo(Word).vector.len]u32 = word;
    return lane_words[lane];
}

fn randomWords(comptime Word: type, random: std.Random, out: []Word) void {
    const lanes = @typeInfo(Word).vector.len;
    for (out) |*word| {
        var lane_words: [lanes]u32 = undefined;
        for (&lane_words) |*lane_word| lane_word.* = random.int(u32);
        word.* = lane_words;
    }
}

/// Every engine against the portable compression, lane by lane.
pub fn expectEngineMatchesPortable(comptime E: type, random: std.Random) !void {
    var words: [block_words]E.Word = undefined;
    randomWords(E.Word, random, &words);
    var states: E.States = undefined;
    randomWords(E.Word, random, &states);
    var expected: [E.lanes]sha256.State = undefined;
    for (0..E.lanes) |lane| {
        var block: [sha256.block_bytes]u8 = undefined;
        for (0..block_words) |index| std.mem.writeInt(u32, block[index * 4 ..][0..4], laneWord(E.Word, words[index], lane), .big);
        for (0..state_words) |index| expected[lane][index] = laneWord(E.Word, states[index], lane);
        sha256.compressPortable(&expected[lane], &block);
    }
    E.compress(&states, &words);
    for (0..E.lanes) |lane| {
        for (0..state_words) |index| try testing.expectEqual(expected[lane][index], laneWord(E.Word, states[index], lane));
    }
    const shape = multi.slh_dsa_sha2_n16.h;
    var data: [shape.dataWordsCount()]E.Word = undefined;
    randomWords(E.Word, random, &data);
    const uniform = [_]u32{ 1, 2, 3 };
    inline for (0..uniform.len) |index| data[index] = @splat(uniform[index]);
    data[data.len - 1] &= @splat(0xffff_0000);
    var midstate: sha256.State = undefined;
    for (&midstate) |*word| word.* = random.int(u32);
    const prefix = RoundsPrefix.init(&midstate, &uniform);
    const single = E.compressSingle(shape, uniform.len, &prefix, &data);
    var final_states = E.splat(&midstate);
    E.compressFinal(shape, &final_states, &data);
    for (0..state_words) |index| try testing.expectEqual(final_states[index], single[index]);
}

test "transposed engines match portable compression" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    for (0..16) |_| {
        try expectEngineMatchesPortable(Transposed(8), prng.random());
        try expectEngineMatchesPortable(Transposed(32), prng.random());
    }
}

test "stream engines match portable compression" {
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    if (sha256.x86.compiles and sha256.x86.detect()) {
        for (0..16) |_| try expectEngineMatchesPortable(Streams(sha256.x86, 8), prng.random());
        for (0..16) |_| try expectEngineMatchesPortable(Streams(sha256.x86, 4), prng.random());
    }
    if (sha256.aarch64.compiles and sha256.aarch64.detect()) {
        for (0..16) |_| try expectEngineMatchesPortable(Streams(sha256.aarch64, 8), prng.random());
    }
}
