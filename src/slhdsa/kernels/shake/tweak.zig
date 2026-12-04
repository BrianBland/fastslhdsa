//! SHAKE tweakable hashes (FIPS 205 section 11.1) on lane_count Keccak states: every lane
//! hashes PK.seed || ADRS || M for its own ADRS and M.
//!
//! PK.seed (n bytes), ADRS (32 bytes) and M are whole 8-byte Keccak lanes, so the input is
//! seed, address and message words in that order, then the SHAKE padding. F, H and PRF take
//! at most 32 + 32 + 64 = 128 bytes, inside one 136-byte block at every n: one permutation per
//! hash. T_l absorbs its blocks in turn.

const std = @import("std");
const assert = std.debug.assert;
const keccak = @import("../../../keccak.zig");
const address_mod = @import("../../address.zig");

pub const word_bytes = keccak.lane_bytes;
/// ADRS as four little-endian words: layer and the high tree bytes, the low tree bytes, type
/// with key pair, chain or height with hash or index.
pub const address_words = address_mod.bytes_full / word_bytes;
const half_bits = 32;
const low_half_mask: u64 = 0xffff_ffff;
const rate_words = keccak.shake256_rate_lanes;

pub fn Tweak(comptime lane_count: usize, comptime n: usize) type {
    comptime assert(n % word_bytes == 0);
    return struct {
        pub const lanes = lane_count;
        pub const Keccak = keccak.Multi(lane_count);
        pub const Word = Keccak.Word;
        /// One ADRS word (key pair, chain, height, hash or index) per lane.
        pub const Index = @Vector(lane_count, u32);
        pub const value_words = n / word_bytes;
        pub const Value = [value_words]Word;
        pub const AddressWords = [address_words]Word;
        /// PK.seed as words, the same in every lane.
        pub const Seed = Value;
        pub const zero: Word = @splat(0);

        /// The scalar part of ADRS shared by every lane: layer, tree and type.
        pub const Uniform = struct {
            layer: u32,
            tree: u64,
            type: address_mod.Type,
        };

        pub fn uniformOf(address: *const address_mod.Address) Uniform {
            return .{ .layer = address.layer, .tree = address.tree, .type = address.type };
        }

        /// The big-endian 4-byte ADRS word of each lane as the low or high half of a lane word.
        fn indexWord(index: Index) Word {
            const swapped: @Vector(lane_count, u64) = @byteSwap(index);
            return swapped;
        }

        /// The high half of ADRS word 3 (hash or index) for hash or index value.
        pub fn hashWord(hash_or_index: Index) Word {
            return indexWord(hash_or_index) << @splat(half_bits);
        }

        /// ADRS words for per-lane key pair, chain or height, and hash or index.
        pub fn addressWords(uniform: Uniform, key_pair: Index, chain_or_height: Index, hash_or_index: Index) AddressWords {
            var template: address_mod.Address = .{ .layer = uniform.layer, .tree = uniform.tree, .type = uniform.type };
            var bytes: [address_mod.bytes_full]u8 = undefined;
            template.toBytes(&bytes);
            var words: AddressWords = undefined;
            inline for (0..address_words) |index| {
                words[index] = @splat(std.mem.readInt(u64, bytes[index * word_bytes ..][0..word_bytes], .little));
            }
            assert(@reduce(.And, words[3] == zero));
            assert(@reduce(.And, (words[2] >> @splat(half_bits)) == zero));
            words[2] |= indexWord(key_pair) << @splat(half_bits);
            words[3] = indexWord(chain_or_height) | hashWord(hash_or_index);
            return words;
        }

        /// words with the hash or index half of ADRS word 3 replaced.
        pub fn withHash(words: *const AddressWords, hash_or_index: Index) AddressWords {
            var out = words.*;
            out[3] = (words[3] & @as(Word, @splat(low_half_mask))) | hashWord(hash_or_index);
            return out;
        }

        pub fn seedOf(pk_seed: *const [n]u8) Seed {
            return splatBytes(pk_seed);
        }

        /// F, H or PRF of every lane: PK.seed || ADRS || input in one block, one permutation.
        pub inline fn single(comptime input_words: usize, seed: *const Seed, address: *const AddressWords, input: *const [input_words]Word) Value {
            const used = value_words + address_words + input_words;
            comptime assert(used < rate_words);
            var state: Keccak.States = @splat(zero);
            inline for (0..value_words) |index| state[index] = seed[index];
            inline for (0..address_words) |index| state[value_words + index] = address[index];
            inline for (0..input_words) |index| state[value_words + address_words + index] = input[index];
            state[used] = @splat(keccak.shake_domain_byte);
            state[rate_words - 1] ^= @splat(keccak.pad_last_lane);
            Keccak.permuteInline(&state);
            return state[0..value_words].*;
        }

        /// The word at position index of PK.seed || ADRS || input.
        inline fn messageWord(comptime index: usize, seed: *const Seed, address: *const AddressWords, input: []const Word) Word {
            if (index < value_words) return seed[index];
            if (index < value_words + address_words) return address[index - value_words];
            return input[index - value_words - address_words];
        }

        /// T_l of every lane over input_words words: PK.seed || ADRS || input over its blocks.
        pub fn multiBlock(comptime input_words: usize, seed: *const Seed, address: *const AddressWords, input: *const [input_words]Word) Value {
            const total = value_words + address_words + input_words;
            const full_blocks = total / rate_words;
            const tail_words = total % rate_words;
            @setEvalBranchQuota(16 * total + 1000);
            var state: Keccak.States = @splat(zero);
            inline for (0..full_blocks) |block| {
                inline for (0..rate_words) |offset| {
                    state[offset] ^= messageWord(block * rate_words + offset, seed, address, input);
                }
                Keccak.permute(&state);
            }
            inline for (0..tail_words) |offset| {
                state[offset] ^= messageWord(full_blocks * rate_words + offset, seed, address, input);
            }
            state[tail_words] ^= @splat(keccak.shake_domain_byte);
            state[rate_words - 1] ^= @splat(keccak.pad_last_lane);
            Keccak.permute(&state);
            return state[0..value_words].*;
        }

        /// Lane lane of value as n bytes.
        pub fn laneBytes(value: *const Value, lane: usize, out: *[n]u8) void {
            assert(lane < lanes);
            inline for (0..value_words) |index| {
                const lane_words: [lanes]u64 = value[index];
                std.mem.writeInt(u64, out[index * word_bytes ..][0..word_bytes], lane_words[lane], .little);
            }
        }

        pub fn setLaneBytes(value: *Value, lane: usize, bytes: *const [n]u8) void {
            assert(lane < lanes);
            inline for (0..value_words) |index| {
                var lane_words: [lanes]u64 = value[index];
                lane_words[lane] = std.mem.readInt(u64, bytes[index * word_bytes ..][0..word_bytes], .little);
                value[index] = lane_words;
            }
        }

        /// The value whose lane i is rows[i].
        pub fn transposeBytes(rows: *const [lanes]*const [n]u8) Value {
            var columns: [value_words][lanes]u64 = undefined;
            for (rows, 0..) |row, lane| {
                inline for (0..value_words) |index| {
                    columns[index][lane] = std.mem.readInt(u64, row[index * word_bytes ..][0..word_bytes], .little);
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
                value[index] = @splat(std.mem.readInt(u64, bytes[index * word_bytes ..][0..word_bytes], .little));
            }
            return value;
        }

        pub fn laneIndex(index: Index, lane: usize) u32 {
            assert(lane < lanes);
            const lane_words: [lanes]u32 = index;
            return lane_words[lane];
        }

        pub fn iota(first: u32) Index {
            return @as(Index, @splat(first)) +% std.simd.iota(u32, lanes);
        }
    };
}

const testing = std.testing;
const hash_mod = @import("../../hash.zig");
const params = @import("../../params.zig");

fn randomIndex(comptime T: type, random: std.Random) T.Index {
    var words: [T.lanes]u32 = undefined;
    for (&words) |*word| word.* = random.int(u32);
    return words;
}

fn laneAddress(comptime T: type, base: address_mod.Address, key_pairs: T.Index, chains: T.Index, hashes: T.Index, lane: usize) address_mod.Address {
    var address = base;
    address.key_pair = T.laneIndex(key_pairs, lane);
    address.chain_or_height = T.laneIndex(chains, lane);
    address.hash_or_index = T.laneIndex(hashes, lane);
    return address;
}

fn expectTweakMatchesHash(comptime lane_count: usize, comptime p: params.Params, random: std.Random) !void {
    const T = Tweak(lane_count, p.n);
    var pk_seed: [p.n]u8 = undefined;
    random.bytes(&pk_seed);
    const context = hash_mod.Hash(p).init(&pk_seed);
    const seed = T.seedOf(&pk_seed);
    var address: address_mod.Address = .{};
    address.setLayerAddress(random.uintLessThan(u32, p.d));
    address.setTreeAddress(random.int(u64));
    address.setTypeAndClear(.tree);
    const key_pairs = randomIndex(T, random);
    const chains = randomIndex(T, random);
    const hashes = randomIndex(T, random);
    const words = T.addressWords(T.uniformOf(&address), key_pairs, chains, hashes);
    var inputs: [T.lanes][3 * p.n]u8 = undefined;
    var input: [3 * T.value_words]T.Word = undefined;
    for (&inputs, 0..) |*bytes, lane| {
        random.bytes(bytes);
        for (0..3) |part| T.setLaneBytes(input[part * T.value_words ..][0..T.value_words], lane, bytes[part * p.n ..][0..p.n]);
    }
    const f_out = T.single(T.value_words, &seed, &words, input[0..T.value_words]);
    const h_out = T.single(2 * T.value_words, &seed, &words, input[0 .. 2 * T.value_words]);
    const t_out = T.multiBlock(3 * T.value_words, &seed, &words, &input);
    for (0..T.lanes) |lane| {
        const lane_address = laneAddress(T, address, key_pairs, chains, hashes, lane);
        var expected: [p.n]u8 = undefined;
        var actual: [p.n]u8 = undefined;
        context.f(&lane_address, inputs[lane][0..p.n], &expected);
        T.laneBytes(&f_out, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
        context.h(&lane_address, inputs[lane][0..p.n], inputs[lane][p.n .. 2 * p.n], &expected);
        T.laneBytes(&h_out, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
        context.t(&lane_address, &inputs[lane], &expected);
        T.laneBytes(&t_out, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
}

/// T_len over every chain end, the longest T_l, crossing many block boundaries.
fn expectLongTweak(comptime lane_count: usize, comptime p: params.Params, random: std.Random) !void {
    const T = Tweak(lane_count, p.n);
    const words_count = comptime p.len() * T.value_words;
    var pk_seed: [p.n]u8 = undefined;
    random.bytes(&pk_seed);
    const context = hash_mod.Hash(p).init(&pk_seed);
    var address: address_mod.Address = .{};
    address.setTreeAddress(random.int(u64));
    address.setTypeAndClear(.wots_pk);
    const key_pairs = randomIndex(T, random);
    const words = T.addressWords(T.uniformOf(&address), key_pairs, @splat(0), @splat(0));
    var input: [words_count]T.Word = undefined;
    for (&input) |*word| {
        var lane_words: [T.lanes]u64 = undefined;
        for (&lane_words) |*lane_word| lane_word.* = random.int(u64);
        word.* = lane_words;
    }
    const out = T.multiBlock(words_count, &T.seedOf(&pk_seed), &words, &input);
    for (0..T.lanes) |lane| {
        var lane_address = address;
        lane_address.key_pair = T.laneIndex(key_pairs, lane);
        var bytes: [words_count * word_bytes]u8 = undefined;
        for (0..words_count) |index| {
            const lane_words: [T.lanes]u64 = input[index];
            std.mem.writeInt(u64, bytes[index * word_bytes ..][0..word_bytes], lane_words[lane], .little);
        }
        var expected: [p.n]u8 = undefined;
        context.t(&lane_address, &bytes, &expected);
        var actual: [p.n]u8 = undefined;
        T.laneBytes(&out, lane, &actual);
        try testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "multi-state F, H and T_l equal the scalar SHAKE tweakable hashes for every n" {
    var prng = std.Random.DefaultPrng.init(0x5a4b_e001);
    inline for (.{ params.shake_128s, params.shake_192s, params.shake_256s }) |p| {
        inline for (.{ 2, 4, 8 }) |lane_count| {
            for (0..4) |_| try expectTweakMatchesHash(lane_count, p, prng.random());
            try expectLongTweak(lane_count, p, prng.random());
        }
    }
}
