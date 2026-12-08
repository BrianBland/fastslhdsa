//! WOTS+ chains (FIPS 205 algorithm 5) of every lane at once on a hash engine.
//!
//! chain runs the same steps in every lane (key generation); chainLanes gives each lane its
//! own start and step count (signing and verification), holding finished lanes. On SHA
//! stream engines with n = 16 the chain stays in each stream's packed form between steps:
//! the next block's words are two byte shuffles of the digest, so only the chain's ends are
//! transposed.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("../../fault.zig");
const sha256 = @import("../../sha256.zig");
const engine = @import("engine.zig");
const tweak = @import("tweak.zig");

/// ADRSc words uniform across chain lanes: layer, tree and type with the key pair's high half.
pub const rounds_uniform = 3;
const half_bits = 16;
const byte_bits = 8;
const word_bytes = 4;
/// Message words of the F block after the PK.seed midstate for n = 16.
const stream_n = 16;

pub fn Chains(comptime E: type, comptime n: usize) type {
    return struct {
        const T = tweak.Tweak(E, n);
        pub const lanes = E.lanes;
        const Word = T.Word;
        const Value = T.Value;
        const packed_streams = @hasDecl(E, "arch") and n == stream_n;

        inline fn injectLanes(value: *Value, active: Word, valid: usize) void {
            if (comptime !fault.enabled) return;
            for (0..valid) |lane| {
                if (T.laneWord(active, lane) == 0) continue;
                var bytes: [n]u8 = undefined;
                T.laneBytes(value, lane, &bytes);
                fault.inject(.wots_chain, &bytes);
                T.setLaneBytes(value, lane, &bytes);
            }
        }

        fn hashAddressWord(hash_index: Word) Word {
            return hash_index << @splat(half_bits);
        }

        /// steps applications of F from hash address start in every lane; address is the
        /// WOTS_HASH address of each lane's chain with hash address 0.
        /// inject marks each step's values as WOTS+ chain values for the fault hook; a PRF run
        /// as one step from hash address 0 passes false.
        pub fn chain(prefix: *const engine.RoundsPrefix, address: *const T.AddressWords, start: u32, steps: u32, value: *Value, valid: usize, comptime inject: bool) void {
            assert(start + steps <= std.math.maxInt(u16));
            assert(valid >= 1);
            assert(valid <= lanes);
            if (packed_streams) return Packed.run(prefix, address, @splat(start), @splat(steps), value, valid, inject);
            if (steps == 0) return;
            var words = address.*;
            const all: Word = @splat(1);
            if (comptime E.supports_vector_prefix) {
                assert(prefix.rounds_done == rounds_uniform);
                if (steps == 1) {
                    words[5] = hashAddressWord(@splat(start));
                    value.* = T.singleAfterScalarStep(T.value_words, rounds_uniform, prefix, &words, value);
                    if (inject) injectLanes(value, all, valid);
                    return;
                }
                if (comptime lanes <= 16 and n <= 24) {
                    const after_3 = E.advanceScalarPrefix(&prefix.working, words[3], 3);
                    const after_4 = E.advanceRound(&after_3, words[4], 4);
                    for (start..start + steps) |hash_index| {
                        words[5] = hashAddressWord(@splat(@intCast(hash_index)));
                        value.* = T.singleAfterState(T.value_words, 5, &after_4, &prefix.midstate, &words, value);
                        if (inject) injectLanes(value, all, valid);
                    }
                    return;
                }
                for (start..start + steps) |hash_index| {
                    words[5] = hashAddressWord(@splat(@intCast(hash_index)));
                    value.* = T.singleAfterScalarStep(T.value_words, rounds_uniform, prefix, &words, value);
                    if (inject) injectLanes(value, all, valid);
                }
                return;
            }
            for (start..start + steps) |hash_index| {
                words[5] = hashAddressWord(@splat(@intCast(hash_index)));
                value.* = T.single(T.value_words, rounds_uniform, prefix, &words, value);
                if (inject) injectLanes(value, all, valid);
            }
        }

        /// Lane i runs steps[i] applications of F from hash address starts[i].
        pub fn chainLanes(prefix: *const engine.RoundsPrefix, address: *const T.AddressWords, starts: Word, steps: Word, value: *Value, valid: usize) void {
            assert(@reduce(.Max, starts +% steps) <= std.math.maxInt(u16));
            assert(valid >= 1);
            assert(valid <= lanes);
            if (packed_streams) return Packed.run(prefix, address, starts, steps, value, valid, true);
            const steps_max = @reduce(.Max, steps);
            if (steps_max == 0) return;
            var words = address.*;
            if (comptime E.supports_vector_prefix and lanes <= 16) {
                assert(prefix.rounds_done == rounds_uniform);
                const after_3 = E.advanceScalarPrefix(&prefix.working, words[3], 3);
                const after_4 = E.advanceRound(&after_3, words[4], 4);
                var step: u32 = 0;
                while (step < steps_max) : (step += 1) {
                    const step_word: Word = @splat(step);
                    words[5] = hashAddressWord(starts +% step_word);
                    const next = T.singleAfterState(T.value_words, 5, &after_4, &prefix.midstate, &words, value);
                    const active = step_word < steps;
                    inline for (0..T.value_words) |index| value[index] = @select(u32, active, next[index], value[index]);
                    injectLanes(value, @select(u32, active, @as(Word, @splat(1)), @as(Word, @splat(0))), valid);
                }
                return;
            }
            var step: u32 = 0;
            while (step < steps_max) : (step += 1) {
                const step_word: Word = @splat(step);
                words[5] = hashAddressWord(starts +% step_word);
                const next = T.single(T.value_words, rounds_uniform, prefix, &words, value);
                const active = step_word < steps;
                inline for (0..T.value_words) |index| value[index] = @select(u32, active, next[index], value[index]);
                injectLanes(value, @select(u32, active, @as(Word, @splat(1)), @as(Word, @splat(0))), valid);
            }
        }

        /// The F chain in each stream's packed form: block vectors 0 and 3 are fixed per
        /// chain, vectors 1 and 2 are byte shuffles of the digest words a, b, c, d.
        const Packed = struct {
            const arch = E.arch;
            const Vector = arch.Vector;
            const Bytes = @Vector(16, u8);
            const final_block = T.singleBlock(T.value_words);
            const zero_bytes: Bytes = @splat(0);
            /// Byte j of digest word i is byte 4i + j of the little-endian vector {a, b, c, d}.
            const none: i32 = -1;
            const vector1_mask = shuffleMask(.{ none, none, none, none, 2, 3, none, none, 6, 7, 0, 1, 10, 11, 4, 5 });
            const vector2_mask = shuffleMask(.{ 14, 15, 8, 9, none, none, 12, 13, none, none, none, none, none, none, none, none });
            const padding_word: u32 = @as(u32, sha256.padding_byte) << byte_bits;
            const length_bits: u64 = final_block.messageBits();

            fn shuffleMask(comptime sources: [16]i32) [16]i32 {
                var mask: [16]i32 = undefined;
                for (&mask, sources) |*index, source| index.* = if (source < 0) ~@as(i32, 0) else source;
                return mask;
            }

            fn digestWords(state: arch.Packed) Vector {
                if (arch == sha256.x86) return @shuffle(u32, state.abef, state.cdgh, [4]i32{ 3, 2, ~@as(i32, 3), ~@as(i32, 2) });
                return state.abcd;
            }

            fn blockWords(fixed: *const [2]Vector, digest: Vector, hash_word: u32) arch.BlockWords {
                const bytes: Bytes = @bitCast(digest);
                const vector1: Vector = @bitCast(@shuffle(u8, bytes, zero_bytes, vector1_mask));
                const vector2: Vector = @bitCast(@shuffle(u8, bytes, zero_bytes, vector2_mask));
                return .{
                    fixed[0],
                    vector1 | fixed[1] | Vector{ 0, hash_word, 0, 0 },
                    vector2 | Vector{ 0, padding_word, 0, 0 },
                    Vector{ 0, 0, @truncate(length_bits >> 32), @truncate(length_bits) },
                };
            }

            fn run(prefix: *const engine.RoundsPrefix, address: *const T.AddressWords, starts: Word, steps: Word, value: *Value, valid: usize, comptime inject: bool) void {
                comptime assert(final_block.dataWordsCount() == 10);
                var fixed: [lanes][2]Vector = undefined;
                var digests: [lanes]Vector = undefined;
                inline for (0..lanes) |lane| {
                    fixed[lane] = .{
                        .{ address[0][lane], address[1][lane], address[2][lane], address[3][lane] },
                        .{ address[4][lane], 0, 0, 0 },
                    };
                    digests[lane] = .{ value[0][lane], value[1][lane], value[2][lane], value[3][lane] };
                }
                const starts_array: [lanes]u32 = starts;
                const steps_array: [lanes]u32 = steps;
                const steps_max = @reduce(.Max, steps);
                const midstate = arch.pack(&prefix.midstate);
                var step: u32 = 0;
                while (step < steps_max) : (step += 1) {
                    var words: [lanes]arch.BlockWords = undefined;
                    inline for (0..lanes) |lane| {
                        words[lane] = blockWords(&fixed[lane], digests[lane], (starts_array[lane] +% step) << half_bits);
                    }
                    var states: [lanes]arch.Packed = @splat(midstate);
                    arch.compressStreams(lanes, &states, &words);
                    inline for (0..lanes) |lane| {
                        if (step < steps_array[lane]) digests[lane] = digestWords(states[lane]);
                    }
                    if (fault.enabled and inject) injectStreams(&digests, &steps_array, step, valid);
                }
                inline for (0..T.value_words) |index| {
                    var word: [lanes]u32 = undefined;
                    inline for (0..lanes) |lane| word[lane] = digests[lane][index];
                    value[index] = word;
                }
            }

            fn injectStreams(digests: *[lanes]Vector, steps_array: *const [lanes]u32, step: u32, valid: usize) void {
                for (digests[0..valid], steps_array[0..valid]) |*digest, lane_steps| {
                    if (step >= lane_steps) continue;
                    var bytes: [n]u8 = undefined;
                    inline for (0..T.value_words) |index| std.mem.writeInt(u32, bytes[index * word_bytes ..][0..word_bytes], digest[index], .big);
                    fault.inject(.wots_chain, &bytes);
                    inline for (0..T.value_words) |index| digest[index] = std.mem.readInt(u32, bytes[index * word_bytes ..][0..word_bytes], .big);
                }
            }
        };
    };
}

const testing = std.testing;
const params = @import("../params.zig");
const hash_mod = @import("../hash.zig");
const address_mod = @import("../address.zig");
const wots = @import("../wots.zig");

fn expectChainsMatchScalar(comptime E: type, comptime p: params.Params, random: std.Random) !void {
    const C = Chains(E, p.n);
    const T = tweak.Tweak(E, p.n);
    var pk_seed: [p.n]u8 = undefined;
    random.bytes(&pk_seed);
    const context = hash_mod.Hash(p).init(&pk_seed);
    var address: address_mod.Address = .{};
    address.setLayerAddress(random.uintLessThan(u32, p.d));
    address.setTreeAddress(random.int(u64) >> 8);
    address.setTypeAndClear(.wots_hash);
    const key_pair = random.uintLessThan(u32, p.xmssLeaves());
    const chain_first = random.uintLessThan(u32, p.len());
    const words = T.addressWords(T.uniformOf(&address), @splat(key_pair), T.iota(chain_first), @splat(0));
    const prefix = engine.RoundsPrefix.init(&context.midstate_sha256, &T.uniformWords(rounds_uniform, &words));
    var starts_array: [C.lanes]u32 = undefined;
    var steps_array: [C.lanes]u32 = undefined;
    var inputs: [C.lanes][p.n]u8 = undefined;
    var value: T.Value = undefined;
    const w = p.w();
    for (0..C.lanes) |lane| {
        starts_array[lane] = random.uintLessThan(u32, w);
        steps_array[lane] = random.uintLessThan(u32, w - starts_array[lane]);
        random.bytes(&inputs[lane]);
        T.setLaneBytes(&value, lane, &inputs[lane]);
    }
    var uniform_value = value;
    C.chainLanes(&prefix, &words, starts_array, steps_array, &value, C.lanes);
    C.chain(&prefix, &words, 1, w - 2, &uniform_value, C.lanes, true);
    for (0..C.lanes) |lane| {
        var lane_address = address;
        lane_address.setKeyPairAddress(key_pair);
        lane_address.setChainAddress(chain_first + @as(u32, @intCast(lane)));
        var expected = inputs[lane];
        wots.Wots(p).chain(&context, &expected, starts_array[lane], steps_array[lane], &lane_address);
        var actual: [p.n]u8 = undefined;
        T.laneBytes(&value, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
        expected = inputs[lane];
        wots.Wots(p).chain(&context, &expected, 1, w - 2, &lane_address);
        T.laneBytes(&uniform_value, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "chains of every lane equal the scalar WOTS+ chain" {
    var prng = std.Random.DefaultPrng.init(0x5a256_e020);
    inline for (.{ params.sha2_128s, params.sha2_192s, params.sha2_256s }) |p| {
        for (0..8) |_| {
            try expectChainsMatchScalar(engine.Transposed(8), p, prng.random());
            try expectChainsMatchScalar(engine.Transposed(32), p, prng.random());
            if (sha256.x86.compiles and sha256.x86.detect()) try expectChainsMatchScalar(engine.Streams(sha256.x86, 8), p, prng.random());
            if (sha256.x86.compiles and sha256.x86.detect()) try expectChainsMatchScalar(engine.Streams(sha256.x86, 4), p, prng.random());
            if (sha256.aarch64.compiles and sha256.aarch64.detect()) try expectChainsMatchScalar(engine.Streams(sha256.aarch64, 8), p, prng.random());
        }
    }
}
