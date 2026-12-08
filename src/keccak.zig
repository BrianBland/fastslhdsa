//! Keccak-f[1600] (FIPS 202 section 3.4) on one state or on lane_count independent states at
//! once, and the SHAKE256 sponge (FIPS 202 section 6.2) on one state.
//!
//! Multi(lane_count) holds lane x + 5y of every state in one vector, so each step of a round
//! is one vector operation for all states: AVX-512 runs 8 states (vprolq for rho, vpternlogq
//! for the parities of theta and for chi), AVX2 4, SSE2 2. On AArch64 Multi(4) is NeonScalar:
//! two states in NEON vectors and two in general registers, in one loop. The scalar permutation
//! uses the plain round where BMI1 gives a fused and-not and AVX-512 is absent (870 against
//! 942 cycles on Zen 5 built for x86_64_v3); elsewhere the lane-complementing transform of the
//! Keccak team's implementation notes, which trades the 25 NOTs of chi for 6 complements per
//! row pattern and, with AVX-512, keeps the compiler from vectorizing the round across lanes
//! (the plain round measured 2.1x slower there).
//!
//! Callers that know some lanes are zero before the permutation, or need only the first few
//! lanes after it, call permuteInline so the first and last rounds fold to what is used.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;

pub const backend = @import("keccak/backend.zig");

pub const state_lanes = 25;
pub const row_lanes = 5;
pub const lane_bytes = 8;
pub const lane_bits = 64;
pub const state_bytes = state_lanes * lane_bytes;
pub const rounds = 24;
/// SHAKE256: capacity 512 bits, so 136 bytes (17 lanes) of rate.
pub const shake256_rate_bytes = 136;
pub const shake256_rate_lanes = shake256_rate_bytes / lane_bytes;
/// SHAKE domain bits 1111 then the first pad10*1 bit (FIPS 202 section 6.2 and B.2).
pub const shake_domain_byte: u8 = 0x1f;
/// The last pad10*1 bit, in the last byte of the rate.
pub const pad_last_byte: u8 = 0x80;
pub const pad_last_lane: u64 = @as(u64, pad_last_byte) << (lane_bits - 8);

pub const State = [state_lanes]u64;

/// RC[i] of the 24 rounds of Keccak-p[1600, 24] (FIPS 202 algorithm 5 and 6).
pub const round_constants = [rounds]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

/// rho offsets of lane x + 5y (FIPS 202 table 2).
pub const rotations = [state_lanes]u6{
    0,  1,  62, 28, 27,
    36, 44, 6,  55, 20,
    3,  10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2,  61, 56, 14,
};

/// pi moves lane x + 5y to lane y + 5((2x + 3y) mod 5).
pub fn piTarget(comptime index: usize) usize {
    const x = index % row_lanes;
    const y = index / row_lanes;
    return y + row_lanes * ((2 * x + 3 * y) % row_lanes);
}

/// Comptime unrolling budget of the inlined rounds at one call site.
const unroll_branch_quota = 20_000;

/// Lanes complemented in the lane-complementing representation (lanes 1, 2, 8, 12, 17, 20).
const complemented_lanes = [_]usize{ 1, 2, 8, 12, 17, 20 };

/// The rounds of Keccak-f[1600] on Word, a u64 or a vector of u64 (one state per element).
pub fn Rounds(comptime Word: type) type {
    return struct {
        pub inline fn splat(value: u64) Word {
            return if (@typeInfo(Word) == .vector) @splat(value) else value;
        }

        pub inline fn rotate(word: Word, comptime amount: u6) Word {
            if (amount == 0) return word;
            return std.math.rotl(Word, word, @as(u7, amount));
        }

        /// One round (theta, rho, pi, chi, iota) on lanes.
        pub inline fn round(lanes: *[state_lanes]Word, round_constant: u64) void {
            @setEvalBranchQuota(unroll_branch_quota);
            var parity: [row_lanes]Word = undefined;
            inline for (0..row_lanes) |x| {
                parity[x] = lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20];
            }
            var moved: [state_lanes]Word = undefined;
            inline for (0..row_lanes) |x| {
                const column_effect = parity[(x + 4) % row_lanes] ^ rotate(parity[(x + 1) % row_lanes], 1);
                inline for (0..row_lanes) |y| {
                    const index = x + row_lanes * y;
                    moved[comptime piTarget(index)] = rotate(lanes[index] ^ column_effect, rotations[index]);
                }
            }
            inline for (0..row_lanes) |y| {
                const row = row_lanes * y;
                inline for (0..row_lanes) |x| {
                    lanes[row + x] = moved[row + x] ^ (~moved[row + (x + 1) % row_lanes] & moved[row + (x + 2) % row_lanes]);
                }
            }
            lanes[0] ^= splat(round_constant);
        }

        /// One round in the lane-complementing representation: the lanes of
        /// complemented_lanes hold their complements before and after.
        pub inline fn roundComplemented(lanes: *[state_lanes]Word, round_constant: u64) void {
            @setEvalBranchQuota(unroll_branch_quota);
            var parity: [row_lanes]Word = undefined;
            inline for (0..row_lanes) |x| {
                parity[x] = lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20];
            }
            var moved: [state_lanes]Word = undefined;
            inline for (0..row_lanes) |x| {
                const column_effect = parity[(x + 4) % row_lanes] ^ rotate(parity[(x + 1) % row_lanes], 1);
                inline for (0..row_lanes) |y| {
                    const index = x + row_lanes * y;
                    moved[comptime piTarget(index)] = rotate(lanes[index] ^ column_effect, rotations[index]);
                }
            }
            chiComplemented(lanes, &moved);
            lanes[0] ^= splat(round_constant);
        }

        /// chi with lanes 1, 2, 8, 12, 17 and 20 complemented on input and output (the
        /// "bebigokimisa" pattern): one NOT per row instead of five.
        inline fn chiComplemented(lanes: *[state_lanes]Word, b: *const [state_lanes]Word) void {
            lanes[0] = b[0] ^ (b[1] | b[2]);
            lanes[1] = b[1] ^ (~b[2] | b[3]);
            lanes[2] = b[2] ^ (b[3] & b[4]);
            lanes[3] = b[3] ^ (b[4] | b[0]);
            lanes[4] = b[4] ^ (b[0] & b[1]);
            lanes[5] = b[5] ^ (b[6] | b[7]);
            lanes[6] = b[6] ^ (b[7] & b[8]);
            lanes[7] = b[7] ^ (b[8] | ~b[9]);
            lanes[8] = b[8] ^ (b[9] | b[5]);
            lanes[9] = b[9] ^ (b[5] & b[6]);
            lanes[10] = b[10] ^ (b[11] | b[12]);
            lanes[11] = b[11] ^ (b[12] & b[13]);
            lanes[12] = b[12] ^ (~b[13] & b[14]);
            lanes[13] = ~b[13] ^ (b[14] | b[10]);
            lanes[14] = b[14] ^ (b[10] & b[11]);
            lanes[15] = b[15] ^ (b[16] & b[17]);
            lanes[16] = b[16] ^ (b[17] | b[18]);
            lanes[17] = b[17] ^ (~b[18] | b[19]);
            lanes[18] = ~b[18] ^ (b[19] & b[15]);
            lanes[19] = b[19] ^ (b[15] | b[16]);
            lanes[20] = b[20] ^ (~b[21] & b[22]);
            lanes[21] = ~b[21] ^ (b[22] | b[23]);
            lanes[22] = b[22] ^ (b[23] & b[24]);
            lanes[23] = b[23] ^ (b[24] | b[20]);
            lanes[24] = b[24] ^ (b[20] & b[21]);
        }

        /// Keccak-f[1600] inlined at the call site: the first round folds lanes the caller
        /// set to comptime zeros, and the last round drops lanes the caller never reads.
        /// The middle rounds go two per iteration, which measured 6% faster than one.
        pub inline fn permuteLanesInline(lanes: *[state_lanes]Word) void {
            @setEvalBranchQuota(unroll_branch_quota);
            comptime assert((rounds - 2) % 2 == 0);
            round(lanes, round_constants[0]);
            var index: usize = 1;
            while (index < rounds - 1) : (index += 2) {
                round(lanes, round_constants[index]);
                round(lanes, round_constants[index + 1]);
            }
            assert(index == rounds - 1);
            round(lanes, round_constants[rounds - 1]);
        }

        pub fn permuteLanes(lanes: *[state_lanes]Word) void {
            permuteLanesInline(lanes);
        }

        pub fn complement(lanes: *[state_lanes]Word) void {
            inline for (complemented_lanes) |index| lanes[index] = ~lanes[index];
        }

        /// Keccak-f[1600] through the lane-complementing representation.
        pub fn permuteLanesComplemented(lanes: *[state_lanes]Word) void {
            complement(lanes);
            for (round_constants) |round_constant| roundComplemented(lanes, round_constant);
            complement(lanes);
        }
    };
}

const Scalar = Rounds(u64);

/// Whether the scalar permutation runs the plain round: and-not without AVX-512 (or AArch64 BIC).
pub const scalar_plain = (builtin.cpu.arch == .x86_64 and
    builtin.cpu.has(.x86, .bmi) and
    !builtin.cpu.has(.x86, .avx512f)) or
    builtin.cpu.arch == .aarch64;

/// Keccak-f[1600] on one state.
pub fn permute(state: *State) void {
    if (scalar_plain) {
        Scalar.permuteLanes(state);
    } else {
        Scalar.permuteLanesComplemented(state);
    }
}

const has_neon = builtin.cpu.arch == .aarch64 and builtin.cpu.has(.aarch64, .neon);

/// Four states on AArch64: states 0 and 1 in one 128-bit NEON vector per lane, states 2 and 3
/// in general registers, each round of all three in one loop body so the vector and integer
/// pipelines run at once. A second vector pair would share the vector pipelines and a third
/// scalar state spills general registers. Per permutation and state on Neoverse V2: 248 ns
/// for two vector pairs, 276 for scalar, 174 for this split.
pub const NeonScalar = struct {
    pub const vector_states = 2;
    pub const scalar_states = 2;
    pub const lanes = vector_states + scalar_states;
    const Pair = @Vector(vector_states, u64);
    const Quad = @Vector(lanes, u64);
    const PairRounds = Rounds(Pair);

    /// Whether the vector round lets the compiler fuse theta's parities into EOR3, its rotate
    /// by one into RAX1 and chi into BCAX (FEAT_SHA3). Apple cores run those on every vector
    /// pipeline; Neoverse V2 runs them on one of four, where the unfused round, whose rotations
    /// still become XAR, signs SHAKE-128s in 630 ms against 778 fused.
    pub const fuse_default = std.mem.startsWith(u8, builtin.cpu.model.name, "apple_");

    /// value, through an empty asm the compiler cannot see into: the operation that made it
    /// stays its own instruction instead of fusing into EOR3, BCAX or RAX1.
    inline fn unfused(value: Pair) Pair {
        return asm (""
            : [out] "=w" (-> Pair),
            : [in] "0" (value),
        );
    }

    /// Rounds(Pair).round with every partial parity, theta's rotate by one and chi's
    /// and-not kept as their own instructions.
    inline fn roundUnfused(lanes_of: *[state_lanes]Pair, round_constant: u64) void {
        @setEvalBranchQuota(unroll_branch_quota);
        var parity: [row_lanes]Pair = undefined;
        inline for (0..row_lanes) |x| {
            var sum = lanes_of[x];
            inline for (1..row_lanes) |y| sum = unfused(sum ^ lanes_of[x + row_lanes * y]);
            parity[x] = sum;
        }
        var moved: [state_lanes]Pair = undefined;
        inline for (0..row_lanes) |x| {
            const column_effect = parity[(x + 4) % row_lanes] ^ unfused(PairRounds.rotate(parity[(x + 1) % row_lanes], 1));
            inline for (0..row_lanes) |y| {
                const index = x + row_lanes * y;
                moved[comptime piTarget(index)] = PairRounds.rotate(unfused(lanes_of[index] ^ column_effect), rotations[index]);
            }
        }
        inline for (0..row_lanes) |y| {
            const row = row_lanes * y;
            inline for (0..row_lanes) |x| {
                lanes_of[row + x] = moved[row + x] ^ unfused(~moved[row + (x + 1) % row_lanes] & moved[row + (x + 2) % row_lanes]);
            }
        }
        lanes_of[0] ^= PairRounds.splat(round_constant);
    }

    inline fn round(comptime fuse: bool, pair: *[state_lanes]Pair, scalar: *[scalar_states]State, round_constant: u64) void {
        if (fuse) {
            PairRounds.round(pair, round_constant);
        } else {
            roundUnfused(pair, round_constant);
        }
        inline for (scalar) |*state| Scalar.round(state, round_constant);
    }

    /// Keccak-f[1600] on four states; the first and last rounds stay outside the loop so
    /// lanes the caller fixed or never reads fold, as in permuteLanesInline.
    pub inline fn permuteInline(comptime fuse: bool, states: *[state_lanes]Quad) void {
        @setEvalBranchQuota(unroll_branch_quota);
        var pair: [state_lanes]Pair = undefined;
        var scalar: [scalar_states]State = undefined;
        inline for (0..state_lanes) |index| {
            const word: [lanes]u64 = states[index];
            pair[index] = word[0..vector_states].*;
            inline for (0..scalar_states) |state| scalar[state][index] = word[vector_states + state];
        }
        round(fuse, &pair, &scalar, round_constants[0]);
        for (round_constants[1 .. rounds - 1]) |round_constant| round(fuse, &pair, &scalar, round_constant);
        round(fuse, &pair, &scalar, round_constants[rounds - 1]);
        inline for (0..state_lanes) |index| {
            var word: [lanes]u64 = undefined;
            word[0..vector_states].* = pair[index];
            inline for (0..scalar_states) |state| word[vector_states + state] = scalar[state][index];
            states[index] = word;
        }
    }
};

/// lane_count states, lane x + 5y of state i in element i of vector x + 5y.
pub fn Multi(comptime lane_count: usize) type {
    comptime assert(lane_count >= 2);
    comptime assert(std.math.isPowerOfTwo(lane_count));
    return struct {
        pub const lanes = lane_count;
        pub const Word = @Vector(lane_count, u64);
        pub const States = [state_lanes]Word;
        const R = Rounds(Word);
        pub const splat = R.splat;
        const split = has_neon and lane_count == NeonScalar.lanes;

        pub fn permute(states: *States) void {
            if (split) {
                NeonScalar.permuteInline(NeonScalar.fuse_default, states);
            } else {
                R.permuteLanes(states);
            }
        }

        pub inline fn permuteInline(states: *States) void {
            if (split) {
                NeonScalar.permuteInline(NeonScalar.fuse_default, states);
            } else {
                R.permuteLanesInline(states);
            }
        }

        /// The states with lane index of state lane set from states[lane].
        pub fn transpose(states: *const [lane_count]State) States {
            var out: States = undefined;
            inline for (0..state_lanes) |index| {
                var word: [lane_count]u64 = undefined;
                inline for (0..lane_count) |lane| word[lane] = states[lane][index];
                out[index] = word;
            }
            return out;
        }

        pub fn untranspose(states: *const States) [lane_count]State {
            var out: [lane_count]State = undefined;
            inline for (0..state_lanes) |index| {
                const word: [lane_count]u64 = states[index];
                inline for (0..lane_count) |lane| out[lane][index] = word[lane];
            }
            return out;
        }
    };
}

/// SHAKE256 (FIPS 202 section 6.2) on one state: absorb with update, then squeeze once.
pub const Shake256 = struct {
    state: State,
    /// Bytes of the current block absorbed so far.
    offset: usize,

    pub fn init() Shake256 {
        return .{ .state = @splat(0), .offset = 0 };
    }

    fn xorByte(self: *Shake256, position: usize, byte: u8) void {
        assert(position < shake256_rate_bytes);
        const shift: u6 = @intCast((position % lane_bytes) * 8);
        self.state[position / lane_bytes] ^= @as(u64, byte) << shift;
    }

    pub fn update(self: *Shake256, bytes: []const u8) void {
        assert(self.offset < shake256_rate_bytes);
        var rest = bytes;
        while (rest.len > 0) {
            if (self.offset % lane_bytes == 0 and rest.len >= lane_bytes) {
                const lane_count = @min(rest.len, shake256_rate_bytes - self.offset) / lane_bytes;
                for (0..lane_count) |index| {
                    self.state[self.offset / lane_bytes + index] ^= std.mem.readInt(u64, rest[index * lane_bytes ..][0..lane_bytes], .little);
                }
                self.offset += lane_count * lane_bytes;
                rest = rest[lane_count * lane_bytes ..];
            } else {
                self.xorByte(self.offset, rest[0]);
                self.offset += 1;
                rest = rest[1..];
            }
            if (self.offset == shake256_rate_bytes) {
                permute(&self.state);
                self.offset = 0;
            }
        }
        assert(self.offset < shake256_rate_bytes);
    }

    /// Pads, then squeezes out.len bytes.
    pub fn final(self: *Shake256, out: []u8) void {
        assert(self.offset < shake256_rate_bytes);
        self.xorByte(self.offset, shake_domain_byte);
        self.xorByte(shake256_rate_bytes - 1, pad_last_byte);
        var written: usize = 0;
        while (written < out.len) {
            permute(&self.state);
            const take = @min(out.len - written, shake256_rate_bytes);
            squeezeBytes(&self.state, out[written..][0..take]);
            written += take;
        }
        assert(written == out.len);
    }

    fn squeezeBytes(state: *const State, out: []u8) void {
        assert(out.len <= shake256_rate_bytes);
        for (out, 0..) |*byte, index| {
            const shift: u6 = @intCast((index % lane_bytes) * 8);
            byte.* = @truncate(state[index / lane_bytes] >> shift);
        }
    }
};

const testing = std.testing;
const StdKeccak = std.crypto.core.keccak.KeccakF(1600);

fn randomState(random: std.Random) State {
    var state: State = undefined;
    for (&state) |*lane| lane.* = random.int(u64);
    return state;
}

fn stdPermute(state: *const State) State {
    var reference: StdKeccak = .{ .st = state.* };
    reference.permute();
    return reference.st;
}

test "Keccak-f[1600] of the zero state is the FIPS 202 known answer" {
    var state: State = @splat(0);
    permute(&state);
    try testing.expectEqual(@as(u64, 0xf1258f7940e1dde7), state[0]);
    try testing.expectEqual(@as(u64, 0x84d5ccf933c0478a), state[1]);
    try testing.expectEqual(@as(u64, 0xeaf1ff7b5ceca249), state[24]);
    permute(&state);
    try testing.expectEqual(@as(u64, 0x2d5c954df96ecb3c), state[0]);
}

test "scalar, complemented and multi-state permutations equal std's Keccak-f[1600]" {
    var prng = std.Random.DefaultPrng.init(0x6b656363_616b0001);
    const random = prng.random();
    for (0..64) |_| {
        const input = randomState(random);
        const expected = stdPermute(&input);
        var plain = input;
        Scalar.permuteLanes(&plain);
        try testing.expectEqualSlices(u64, &expected, &plain);
        var complemented = input;
        Scalar.permuteLanesComplemented(&complemented);
        try testing.expectEqualSlices(u64, &expected, &complemented);
        var selected = input;
        permute(&selected);
        try testing.expectEqualSlices(u64, &expected, &selected);
    }
    inline for (.{ 2, 4, 8 }) |lane_count| {
        const M = Multi(lane_count);
        for (0..16) |_| {
            var inputs: [lane_count]State = undefined;
            for (&inputs) |*input| input.* = randomState(random);
            var states = M.transpose(&inputs);
            M.permute(&states);
            const outputs = M.untranspose(&states);
            for (&inputs, &outputs) |*input, *output| {
                try testing.expectEqualSlices(u64, &stdPermute(input), output);
            }
        }
    }
}

test "NeonScalar fused and unfused equal std's Keccak-f[1600]" {
    if (!has_neon) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x6b656363_616b0003);
    const random = prng.random();
    const M = Multi(NeonScalar.lanes);
    for (0..16) |_| {
        var inputs: [NeonScalar.lanes]State = undefined;
        for (&inputs) |*input| input.* = randomState(random);
        inline for (.{ false, true }) |fuse| {
            var states = M.transpose(&inputs);
            NeonScalar.permuteInline(fuse, &states);
            const outputs = M.untranspose(&states);
            for (&inputs, &outputs) |*input, *output| {
                try testing.expectEqualSlices(u64, &stdPermute(input), output);
            }
        }
    }
}

test "SHAKE256 equals std's SHAKE256 for every split of the input and output lengths" {
    var prng = std.Random.DefaultPrng.init(0x6b656363_616b0002);
    const random = prng.random();
    var input: [3 * shake256_rate_bytes + 7]u8 = undefined;
    random.bytes(&input);
    const lengths = [_]usize{ 0, 1, 7, 8, 9, 64, 135, 136, 137, 271, 272, input.len };
    for (lengths) |length| {
        for ([_]usize{ 1, 16, 32, 136, 137, 300 }) |out_length| {
            var expected: [300]u8 = undefined;
            std.crypto.hash.sha3.Shake256.hash(input[0..length], expected[0..out_length], .{});
            const split = random.uintAtMost(usize, length);
            var shake = Shake256.init();
            shake.update(input[0..split]);
            shake.update(input[split..length]);
            var actual: [300]u8 = undefined;
            shake.final(actual[0..out_length]);
            try testing.expectEqualSlices(u8, expected[0..out_length], actual[0..out_length]);
        }
    }
}

test "SHAKE256 of the empty string is the FIPS 202 example" {
    var out: [32]u8 = undefined;
    var shake = Shake256.init();
    shake.final(&out);
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    try testing.expectEqualSlices(u8, &expected, &out);
}

test {
    _ = backend;
}
