//! SHA-512 compression engines over transposed words for H and T_l of SLH-DSA categories
//! 3 and 5, with the lane count of the SHA-256 engine that runs F and PRF, so tree code
//! hands the same lanes from one to the other.
//!
//! Grouped(lane_count, group_lanes) runs the lanes as independent multi-buffers of
//! group_lanes lanes (sha512/multi.zig) and skips groups past the valid lanes.
//! Streams(arch, stream_count) runs interleaved Armv8 SHA-512 streams, transposing words
//! and states in and out of each lane's packed form around every compression.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const sha256 = @import("../../sha256.zig");
const sha512 = @import("../../sha512.zig");
const multi = sha512.multi;

pub const FinalBlock = multi.FinalBlock;
pub const RoundsPrefix = multi.RoundsPrefix;
pub const block_words = multi.block_words;
pub const state_words = multi.state_words;

const has_avx512 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx512f);
const has_avx2 = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx2);
/// Lanes per multi-buffer group: two 512-bit registers per word hide the round latency
/// with AVX-512 (16 lanes: 42 cycles per lane-compression on Zen 5 against 85 for 8 lanes
/// and 79 for 32, which spill), two 256-bit registers with AVX2, else two 128-bit ones.
/// Comptime budget of the shuffle masks, evaluated inside unrolled callers.
const mask_branch_quota = 100_000;
pub const group_lanes_preferred: usize = if (has_avx512) 16 else if (has_avx2) 8 else 4;

pub fn Grouped(comptime lane_count: usize, comptime group_lanes: usize) type {
    comptime assert(lane_count % group_lanes == 0);
    const G = multi.Lanes(group_lanes);
    const groups_count = lane_count / group_lanes;
    // When a group spans two 512-bit registers (16 lanes), small valid counts (<= 8) run
    // one 8-lane register instead of wasting the upper half.
    const has_half = group_lanes == 16;
    const Half = if (has_half) multi.Lanes(8) else void;
    return struct {
        pub const lanes = lane_count;
        pub const is_streams = false;
        pub const Word = @Vector(lane_count, u64);
        pub const States = [state_words]Word;
        pub const name = std.fmt.comptimePrint("{d} lanes as {d} groups of {d}", .{ lane_count, groups_count, group_lanes });

        pub fn splat(state: *const sha512.State) States {
            var states: States = undefined;
            inline for (0..state_words) |index| states[index] = @splat(state[index]);
            return states;
        }

        fn groupsActive(valid: usize) usize {
            assert(valid >= 1);
            assert(valid <= lane_count);
            return (valid + group_lanes - 1) / group_lanes;
        }

        fn groupMask(comptime group: usize) [group_lanes]i32 {
            @setEvalBranchQuota(mask_branch_quota);
            var mask: [group_lanes]i32 = undefined;
            for (&mask, 0..) |*index, lane| index.* = @intCast(group * group_lanes + lane);
            return mask;
        }

        inline fn groupOf(word: Word, comptime group: usize) G.Word {
            return @shuffle(u64, word, undefined, groupMask(group));
        }

        fn concatMask(comptime half: usize) [2 * half]i32 {
            @setEvalBranchQuota(mask_branch_quota);
            var mask: [2 * half]i32 = undefined;
            for (&mask, 0..) |*index, lane| index.* = if (lane < half) @intCast(lane) else ~@as(i32, @intCast(lane - half));
            return mask;
        }

        /// The lanes of parts in order as one word.
        inline fn join(comptime count: usize, parts: [count]@Vector(lane_count / count, u64)) @Vector(lane_count, u64) {
            if (count == 1) {
                return parts[0];
            } else {
                const half = lane_count / count;
                var pairs: [count / 2]@Vector(2 * half, u64) = undefined;
                inline for (0..count / 2) |index| pairs[index] = @shuffle(u64, parts[2 * index], parts[2 * index + 1], concatMask(half));
                return join(count / 2, pairs);
            }
        }

        inline fn groupWords(comptime count: usize, words: *const [count]Word, comptime group: usize) [count]G.Word {
            var out: [count]G.Word = undefined;
            inline for (0..count) |index| out[index] = groupOf(words[index], group);
            return out;
        }

        inline fn groupStates(states: *const States, comptime group: usize) G.States {
            var out: G.States = undefined;
            inline for (0..state_words) |index| out[index] = groupOf(states[index], group);
            return out;
        }

        inline fn joinStates(parts: *const [groups_count]G.States) States {
            var states: States = undefined;
            inline for (0..state_words) |index| {
                var words: [groups_count]G.Word = undefined;
                inline for (0..groups_count) |group| words[group] = parts[group][index];
                states[index] = join(groups_count, words);
            }
            return states;
        }

        fn halfMask() [8]i32 {
            return .{ 0, 1, 2, 3, 4, 5, 6, 7 };
        }

        fn halfInsertMask() [lane_count]i32 {
            @setEvalBranchQuota(mask_branch_quota);
            var mask: [lane_count]i32 = undefined;
            for (&mask, 0..) |*index, lane| index.* = if (lane < 8) @intCast(lane) else ~@as(i32, @intCast(lane));
            return mask;
        }

        fn halfPadMask() [lane_count]i32 {
            @setEvalBranchQuota(mask_branch_quota);
            var mask: [lane_count]i32 = undefined;
            for (&mask, 0..) |*index, lane| index.* = if (lane < 8) @intCast(lane) else ~@as(i32, 0);
            return mask;
        }

        inline fn halfWords(comptime count: usize, words: *const [count]Word) [count]Half.Word {
            var out: [count]Half.Word = undefined;
            inline for (0..count) |index| out[index] = @shuffle(u64, words[index], undefined, halfMask());
            return out;
        }

        inline fn halfStates(states: *const States) Half.States {
            var out: Half.States = undefined;
            inline for (0..state_words) |index| out[index] = @shuffle(u64, states[index], undefined, halfMask());
            return out;
        }

        inline fn writeHalfStates(dst: *States, src: *const Half.States) void {
            inline for (0..state_words) |index| dst[index] = @shuffle(u64, src[index], dst[index], halfInsertMask());
        }

        /// One block into every state; groups past valid keep their states.
        pub fn compress(states: *States, words: *const [block_words]Word, valid: usize) void {
            if (comptime has_half) {
                if (valid <= 8) {
                    var part = halfStates(states);
                    Half.compress(&part, &halfWords(block_words, words));
                    writeHalfStates(states, &part);
                    return;
                }
            }
            const active = groupsActive(valid);
            var parts: [groups_count]G.States = undefined;
            inline for (0..groups_count) |group| {
                parts[group] = groupStates(states, group);
                if (group < active) G.compress(&parts[group], &groupWords(block_words, words, group));
            }
            states.* = joinStates(&parts);
        }

        pub fn compressFinal(comptime final_block: FinalBlock, states: *States, data_words: *const [final_block.dataWordsCount()]Word, valid: usize) void {
            if (comptime has_half) {
                if (valid <= 8) {
                    var part = halfStates(states);
                    Half.compressFinal(final_block, &part, &halfWords(final_block.dataWordsCount(), data_words));
                    writeHalfStates(states, &part);
                    return;
                }
            }
            const active = groupsActive(valid);
            var parts: [groups_count]G.States = undefined;
            inline for (0..groups_count) |group| {
                parts[group] = groupStates(states, group);
                if (group < active) G.compressFinal(final_block, &parts[group], &groupWords(final_block.dataWordsCount(), data_words, group));
            }
            states.* = joinStates(&parts);
        }

        /// The single final block from prefix.midstate, skipping the rounds_done uniform rounds;
        /// the states of groups past valid are zero.
        pub fn compressSingle(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
            valid: usize,
        ) States {
            comptime assert(final_block.prefix_bytes == sha512.block_bytes);
            if (comptime has_half) {
                if (valid <= 8) {
                    const part = Half.compressFinalAfterPrefix(final_block, rounds_done, prefix, &halfWords(final_block.dataWordsCount(), data_words));
                    const zero_half: Half.Word = @splat(0);
                    var out: States = undefined;
                    inline for (0..state_words) |index| out[index] = @shuffle(u64, part[index], zero_half, halfPadMask());
                    return out;
                }
            }
            const active = groupsActive(valid);
            var parts: [groups_count]G.States = @splat(@splat(@splat(0)));
            inline for (0..groups_count) |group| {
                if (group < active) {
                    parts[group] = G.compressFinalAfterPrefix(final_block, rounds_done, prefix, &groupWords(final_block.dataWordsCount(), data_words, group));
                }
            }
            return joinStates(&parts);
        }

        /// Multi-block state kept split by group across blocks until finishFinal.
        pub const Batch = struct {
            parts: [groups_count]G.States,
            half: if (has_half) Half.States else void,

            pub fn init(midstate: *const sha512.State) Batch {
                return .{
                    .parts = @splat(G.splat(midstate)),
                    .half = if (has_half) Half.splat(midstate) else {},
                };
            }

            pub fn compress(self: *Batch, words: *const [block_words]Word, valid: usize) void {
                if (comptime has_half) {
                    if (valid <= 8) {
                        Half.compress(&self.half, &halfWords(block_words, words));
                        return;
                    }
                }
                const active = groupsActive(valid);
                inline for (0..groups_count) |group| {
                    if (group < active) G.compress(&self.parts[group], &groupWords(block_words, words, group));
                }
            }

            pub fn finishFinal(self: *Batch, comptime final_block: FinalBlock, data_words: *const [final_block.dataWordsCount()]Word, valid: usize) States {
                if (comptime has_half) {
                    if (valid <= 8) {
                        Half.compressFinal(final_block, &self.half, &halfWords(final_block.dataWordsCount(), data_words));
                        const zero_half: Half.Word = @splat(0);
                        var out: States = undefined;
                        inline for (0..state_words) |index| out[index] = @shuffle(u64, self.half[index], zero_half, halfPadMask());
                        return out;
                    }
                }
                const active = groupsActive(valid);
                inline for (0..groups_count) |group| {
                    if (group < active) G.compressFinal(final_block, &self.parts[group], &groupWords(final_block.dataWordsCount(), data_words, group));
                }
                return joinStates(&self.parts);
            }

            pub fn finish(self: *const Batch, valid: usize) States {
                if (comptime has_half) {
                    if (valid <= 8) {
                        const zero_half: Half.Word = @splat(0);
                        var out: States = undefined;
                        inline for (0..state_words) |index| out[index] = @shuffle(u64, self.half[index], zero_half, halfPadMask());
                        return out;
                    }
                }
                return joinStates(&self.parts);
            }
        };
    };
}

/// arch is sha512.aarch64: pack, unpack, Packed, BlockWords, compressStreams.
pub fn Streams(comptime arch_module: type, comptime stream_count: usize) type {
    comptime assert(stream_count >= 1);
    comptime assert(stream_count <= arch_module.streams_max);
    const L = multi.Lanes(stream_count);
    return struct {
        pub const lanes = stream_count;
        pub const is_streams = true;
        pub const arch = arch_module;
        pub const Word = @Vector(stream_count, u64);
        pub const States = [state_words]Word;
        pub const name = std.fmt.comptimePrint("{d} interleaved sha512 streams", .{stream_count});
        const Vector = arch_module.Vector;

        pub fn splat(state: *const sha512.State) States {
            return L.splat(state);
        }

        fn packStates(states: *const States) [stream_count]arch_module.Packed {
            var packed_states: [stream_count]arch_module.Packed = undefined;
            inline for (0..stream_count) |stream| packed_states[stream] = arch_module.pack(&L.laneState(states, stream));
            return packed_states;
        }

        fn unpackStates(packed_states: *const [stream_count]arch_module.Packed) States {
            var states: States = undefined;
            inline for (0..stream_count) |stream| L.setLaneState(&states, stream, &arch_module.unpack(packed_states[stream]));
            return states;
        }

        fn streamWords(words: *const [block_words]Word) [stream_count]arch_module.BlockWords {
            var stream_words: [stream_count]arch_module.BlockWords = undefined;
            inline for (0..arch_module.block_vectors) |pair| {
                inline for (0..stream_count) |stream| {
                    stream_words[stream][pair] = Vector{ words[2 * pair][stream], words[2 * pair + 1][stream] };
                }
            }
            return stream_words;
        }

        /// Compresses only the first `valid` lanes; lanes past `valid` keep their states.
        pub fn compress(states: *States, words: *const [block_words]Word, valid: usize) void {
            assert(valid >= 1);
            assert(valid <= stream_count);
            var packed_states = packStates(states);
            arch_module.compressStreamsValid(stream_count, &packed_states, &streamWords(words), valid);
            states.* = unpackStates(&packed_states);
        }

        pub fn compressFinal(comptime final_block: FinalBlock, states: *States, data_words: *const [final_block.dataWordsCount()]Word, valid: usize) void {
            const blocks = L.finalWords(final_block, data_words);
            inline for (&blocks) |*words| compress(states, words, valid);
        }

        pub fn compressSingle(
            comptime final_block: FinalBlock,
            comptime rounds_done: usize,
            prefix: *const RoundsPrefix,
            data_words: *const [final_block.dataWordsCount()]Word,
            valid: usize,
        ) States {
            comptime assert(final_block.prefix_bytes == sha512.block_bytes);
            comptime assert(final_block.blocksCount() == 1);
            assert(prefix.rounds_done == rounds_done);
            const blocks = L.finalWords(final_block, data_words);
            if (comptime rounds_done >= arch_module.vector_words) {
                const midstate = arch_module.pack(&prefix.midstate);
                const after_step0 = arch_module.step0(midstate, .{ prefix.words[0], prefix.words[1] });
                var packed_states: [stream_count]arch_module.Packed = @splat(@splat(@splat(0)));
                arch_module.compressStreamsAfterStep0UniformValid(stream_count, midstate, after_step0, &streamWords(&blocks[0]), &packed_states, valid);
                return unpackStates(&packed_states);
            }
            var states = splat(&prefix.midstate);
            compress(&states, &blocks[0], valid);
            return states;
        }

        /// Multi-block stream state that stays packed across blocks until finishFinal.
        pub const Batch = struct {
            states: [stream_count]arch_module.Packed,

            pub fn init(midstate: *const sha512.State) Batch {
                return .{ .states = @splat(arch_module.pack(midstate)) };
            }

            pub fn compress(self: *Batch, words: *const [block_words]Word, valid: usize) void {
                assert(valid >= 1);
                assert(valid <= stream_count);
                arch_module.compressStreamsValid(stream_count, &self.states, &streamWords(words), valid);
            }

            pub fn finishFinal(self: *Batch, comptime final_block: FinalBlock, data_words: *const [final_block.dataWordsCount()]Word, valid: usize) States {
                assert(valid >= 1);
                assert(valid <= stream_count);
                const blocks = L.finalWords(final_block, data_words);
                inline for (&blocks) |*words| {
                    arch_module.compressStreamsValid(stream_count, &self.states, &streamWords(words), valid);
                }
                return unpackStates(&self.states);
            }
        };
    };
}

/// The SHA-512 engine paired with the SHA-256 engine E: Armv8 SHA-512 streams when the
/// target enables them at comptime beside Armv8 SHA2 streams, else groups of the
/// preferred width.
pub fn Paired(comptime E: type) type {
    if (@hasDecl(E, "arch") and E.arch == sha256.aarch64 and sha512.aarch64.enabled_comptime) {
        return Streams(sha512.aarch64, E.lanes);
    }
    return Grouped(E.lanes, @min(E.lanes, group_lanes_preferred));
}

const testing = std.testing;
const test_seed: u64 = 0x5a512_e001;

fn laneWord(comptime Word: type, word: Word, lane: usize) u64 {
    const lane_words: [@typeInfo(Word).vector.len]u64 = word;
    return lane_words[lane];
}

fn randomWords(comptime Word: type, random: std.Random, out: []Word) void {
    const lanes = @typeInfo(Word).vector.len;
    for (out) |*word| {
        var lane_words: [lanes]u64 = undefined;
        for (&lane_words) |*lane_word| lane_word.* = random.int(u64);
        word.* = lane_words;
    }
}

/// Every engine against the portable compression lane by lane, and the prefix shortcut
/// against the full final block, for every count of valid lanes' groups.
pub fn expectEngineMatchesPortable(comptime E: type, random: std.Random) !void {
    var words: [block_words]E.Word = undefined;
    randomWords(E.Word, random, &words);
    var states: E.States = undefined;
    randomWords(E.Word, random, &states);
    var expected: [E.lanes]sha512.State = undefined;
    for (0..E.lanes) |lane| {
        var block: [sha512.block_bytes]u8 = undefined;
        for (0..block_words) |index| std.mem.writeInt(u64, block[index * 8 ..][0..8], laneWord(E.Word, words[index], lane), .big);
        for (0..state_words) |index| expected[lane][index] = laneWord(E.Word, states[index], lane);
        sha512.compressPortable(&expected[lane], &block);
    }
    E.compress(&states, &words, E.lanes);
    for (0..E.lanes) |lane| {
        for (0..state_words) |index| try testing.expectEqual(expected[lane][index], laneWord(E.Word, states[index], lane));
    }
    const shape = comptime FinalBlock.init(sha512.block_bytes, 86);
    var data: [shape.dataWordsCount()]E.Word = undefined;
    randomWords(E.Word, random, &data);
    const uniform = [_]u64{ random.int(u64), random.int(u64) };
    inline for (0..uniform.len) |index| data[index] = @splat(uniform[index]);
    data[data.len - 1] &= @splat(0xffff_ffff_ffff_0000);
    var midstate: sha512.State = undefined;
    for (&midstate) |*word| word.* = random.int(u64);
    const prefix = RoundsPrefix.init(&midstate, &uniform);
    const valid = random.intRangeAtMost(usize, 1, E.lanes);
    const single = E.compressSingle(shape, uniform.len, &prefix, &data, valid);
    var final_states = E.splat(&midstate);
    E.compressFinal(shape, &final_states, &data, E.lanes);
    for (0..valid) |lane| {
        for (0..state_words) |index| try testing.expectEqual(laneWord(E.Word, final_states[index], lane), laneWord(E.Word, single[index], lane));
    }
}

test "grouped sha512 engines match portable compression" {
    var prng = std.Random.DefaultPrng.init(test_seed);
    for (0..16) |_| {
        try expectEngineMatchesPortable(Grouped(8, 8), prng.random());
        try expectEngineMatchesPortable(Grouped(32, 16), prng.random());
        try expectEngineMatchesPortable(Grouped(4, 4), prng.random());
    }
}

test "sha512 stream engines match portable compression" {
    if (!(sha512.aarch64.compiles and sha512.aarch64.detect())) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(test_seed + 1);
    for (0..16) |_| try expectEngineMatchesPortable(Streams(sha512.aarch64, 8), prng.random());
}
