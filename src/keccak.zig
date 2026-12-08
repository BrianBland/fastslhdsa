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
pub const rows = @import("keccak/rows.zig");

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

const has_neon = builtin.cpu.arch == .aarch64 and builtin.cpu.has(.aarch64, .neon);
const has_apple_sha3 = backend.apple_sha3;

/// Keccak-f[1600] on one state: as row vectors with AVX-512, else in general registers.
pub fn permute(state: *State) void {
    if (comptime has_apple_sha3) {
        Sha3Single.permute(state);
    } else if (rows.supported) {
        rows.permute(state);
    } else if (scalar_plain) {
        Scalar.permuteLanes(state);
    } else {
        Scalar.permuteLanesComplemented(state);
    }
}

/// Single-state Keccak-f[1600] on Apple Silicon FEAT_SHA3: duplicates each word into a
/// 128-bit NEON vector so theta/rho/pi/chi execute with EOR3, RAX1, XAR and BCAX, and
/// keeps all 25 vectors live across consecutive SHAKE256 rate blocks.
pub const Sha3Single = struct {
    const Pair = @Vector(2, u64);
    const PairRounds = Rounds(Pair);

    pub fn permute(state: *State) void {
        var lanes: [state_lanes]Pair = undefined;
        inline for (0..state_lanes) |index| lanes[index] = @splat(state[index]);
        PairRounds.permuteLanes(&lanes);
        inline for (0..state_lanes) |index| state[index] = lanes[index][0];
    }

    pub fn absorbBlocks(state: *State, blocks: []const u8) void {
        assert(blocks.len % shake256_rate_bytes == 0);
        var lanes: [state_lanes]Pair = undefined;
        inline for (0..state_lanes) |index| lanes[index] = @splat(state[index]);
        var offset: usize = 0;
        while (offset < blocks.len) : (offset += shake256_rate_bytes) {
            const block = blocks[offset..][0..shake256_rate_bytes];
            inline for (0..shake256_rate_lanes) |index| {
                const word = std.mem.readInt(u64, block[index * lane_bytes ..][0..lane_bytes], .little);
                lanes[index] ^= @as(Pair, @splat(word));
            }
            PairRounds.permuteLanes(&lanes);
        }
        inline for (0..state_lanes) |index| state[index] = lanes[index][0];
    }
};

/// Eight states on Apple Silicon FEAT_SHA3: three 2-lane NEON SHA3 pairs (6 states) and
/// two scalar states interleaved at a 3:2 round cadence (72 NEON pair rounds paired with
/// 48 scalar rounds) to saturate both vector crypto pipes and integer ALUs simultaneously.
pub const Sha3Hybrid = struct {
    pub const lanes = 8;
    const Pair = @Vector(2, u64);
    const Oct = @Vector(lanes, u64);
    const Table = [state_lanes][lanes]u64;
    const PairRounds = Rounds(Pair);
    const sha3_asm = has_apple_sha3 and builtin.zig_backend == .stage2_llvm;
    const sha3_ext = ".arch_extension sha3\n";

    inline fn eor3(x: Pair, y: Pair, z: Pair) Pair {
        if (comptime sha3_asm) {
            return asm (sha3_ext ++ "eor3 %[out].16b, %[x].16b, %[y].16b, %[z].16b"
                : [out] "=w" (-> Pair),
                : [x] "w" (x),
                  [y] "w" (y),
                  [z] "w" (z),
            );
        }
        return x ^ y ^ z;
    }

    inline fn rax1(x: Pair, y: Pair) Pair {
        if (comptime sha3_asm) {
            return asm (sha3_ext ++ "rax1 %[out].2d, %[x].2d, %[y].2d"
                : [out] "=w" (-> Pair),
                : [x] "w" (x),
                  [y] "w" (y),
            );
        }
        return x ^ PairRounds.rotate(y, 1);
    }

    inline fn xar(x: Pair, y: Pair, comptime rotl: u6) Pair {
        if (comptime sha3_asm) {
            const rotr: u6 = @intCast((64 - @as(usize, rotl)) % 64);
            const digits = [2]u8{ '0' + (rotr / 10), '0' + (rotr % 10) };
            const imm: []const u8 = if (rotr >= 10) &digits else digits[1..2];
            return asm (sha3_ext ++ "xar %[out].2d, %[x].2d, %[y].2d, #" ++ imm
                : [out] "=w" (-> Pair),
                : [x] "w" (x),
                  [y] "w" (y),
            );
        }
        return PairRounds.rotate(x ^ y, rotl);
    }

    inline fn bcax(x: Pair, z: Pair, y: Pair) Pair {
        if (comptime sha3_asm) {
            return asm (sha3_ext ++ "bcax %[out].16b, %[x].16b, %[z].16b, %[y].16b"
                : [out] "=w" (-> Pair),
                : [x] "w" (x),
                  [z] "w" (z),
                  [y] "w" (y),
            );
        }
        return x ^ (~y & z);
    }

    /// In-place NEON SHA3 round: follows the 24-lane pi/rho cycle with one temporary vector
    /// and explicit EOR3/RAX1/XAR/BCAX instructions so all 25 vectors stay in v0..v31.
    inline fn roundPairInplace(a: *[state_lanes]Pair, round_constant: u64) void {
        @setEvalBranchQuota(unroll_branch_quota);
        var c: [row_lanes]Pair = undefined;
        inline for (0..row_lanes) |x| {
            c[x] = eor3(a[x], a[x + 5], eor3(a[x + 10], a[x + 15], a[x + 20]));
        }
        var d: [row_lanes]Pair = undefined;
        inline for (0..row_lanes) |x| {
            d[x] = rax1(c[(x + 4) % row_lanes], c[(x + 1) % row_lanes]);
        }
        const t = xar(a[1], d[1], 1);
        a[0] ^= d[0];
        a[1] = xar(a[6], d[1], 44);
        a[6] = xar(a[9], d[4], 20);
        a[9] = xar(a[22], d[2], 61);
        a[22] = xar(a[14], d[4], 39);
        a[14] = xar(a[20], d[0], 18);
        a[20] = xar(a[2], d[2], 62);
        a[2] = xar(a[12], d[2], 43);
        a[12] = xar(a[13], d[3], 25);
        a[13] = xar(a[19], d[4], 8);
        a[19] = xar(a[23], d[3], 56);
        a[23] = xar(a[15], d[0], 41);
        a[15] = xar(a[4], d[4], 27);
        a[4] = xar(a[24], d[4], 14);
        a[24] = xar(a[21], d[1], 2);
        a[21] = xar(a[8], d[3], 55);
        a[8] = xar(a[16], d[1], 45);
        a[16] = xar(a[5], d[0], 36);
        a[5] = xar(a[3], d[3], 28);
        a[3] = xar(a[18], d[3], 21);
        a[18] = xar(a[17], d[2], 15);
        a[17] = xar(a[11], d[1], 10);
        a[11] = xar(a[7], d[2], 6);
        a[7] = xar(a[10], d[0], 3);
        a[10] = t;
        inline for (0..row_lanes) |y| {
            const row = row_lanes * y;
            const b0 = a[row];
            const b1 = a[row + 1];
            const b2 = a[row + 2];
            const b3 = a[row + 3];
            const b4 = a[row + 4];
            a[row] = bcax(b0, b2, b1);
            a[row + 1] = bcax(b1, b3, b2);
            a[row + 2] = bcax(b2, b4, b3);
            a[row + 3] = bcax(b3, b0, b4);
            a[row + 4] = bcax(b4, b1, b0);
        }
        a[0] ^= @as(Pair, @splat(round_constant));
    }

    /// In-place scalar Keccak round running on integer ALUs concurrently with NEON SHA3.
    inline fn roundScalarInplace(a: *State, round_constant: u64) void {
        @setEvalBranchQuota(unroll_branch_quota);
        const c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const d0 = c4 ^ std.math.rotl(u64, c1, 1);
        const d1 = c0 ^ std.math.rotl(u64, c2, 1);
        const d2 = c1 ^ std.math.rotl(u64, c3, 1);
        const d3 = c2 ^ std.math.rotl(u64, c4, 1);
        const d4 = c3 ^ std.math.rotl(u64, c0, 1);
        inline for (0..row_lanes) |y| {
            const row = row_lanes * y;
            a[row] ^= d0;
            a[row + 1] ^= d1;
            a[row + 2] ^= d2;
            a[row + 3] ^= d3;
            a[row + 4] ^= d4;
        }
        const t = std.math.rotl(u64, a[1], 1);
        a[1] = std.math.rotl(u64, a[6], 44);
        a[6] = std.math.rotl(u64, a[9], 20);
        a[9] = std.math.rotl(u64, a[22], 61);
        a[22] = std.math.rotl(u64, a[14], 39);
        a[14] = std.math.rotl(u64, a[20], 18);
        a[20] = std.math.rotl(u64, a[2], 62);
        a[2] = std.math.rotl(u64, a[12], 43);
        a[12] = std.math.rotl(u64, a[13], 25);
        a[13] = std.math.rotl(u64, a[19], 8);
        a[19] = std.math.rotl(u64, a[23], 56);
        a[23] = std.math.rotl(u64, a[15], 41);
        a[15] = std.math.rotl(u64, a[4], 27);
        a[4] = std.math.rotl(u64, a[24], 14);
        a[24] = std.math.rotl(u64, a[21], 2);
        a[21] = std.math.rotl(u64, a[8], 55);
        a[8] = std.math.rotl(u64, a[16], 45);
        a[16] = std.math.rotl(u64, a[5], 36);
        a[5] = std.math.rotl(u64, a[3], 28);
        a[3] = std.math.rotl(u64, a[18], 21);
        a[18] = std.math.rotl(u64, a[17], 15);
        a[17] = std.math.rotl(u64, a[11], 10);
        a[11] = std.math.rotl(u64, a[7], 6);
        a[7] = std.math.rotl(u64, a[10], 3);
        a[10] = t;
        inline for (0..row_lanes) |y| {
            const row = row_lanes * y;
            const b0 = a[row];
            const b1 = a[row + 1];
            const b2 = a[row + 2];
            const b3 = a[row + 3];
            const b4 = a[row + 4];
            a[row] = b0 ^ (~b1 & b2);
            a[row + 1] = b1 ^ (~b2 & b3);
            a[row + 2] = b2 ^ (~b3 & b4);
            a[row + 3] = b3 ^ (~b4 & b0);
            a[row + 4] = b4 ^ (~b0 & b1);
        }
        a[0] ^= round_constant;
    }

    inline fn loadPair(table: *const Table, comptime offset: usize) [state_lanes]Pair {
        var out: [state_lanes]Pair = undefined;
        inline for (0..state_lanes) |index| out[index] = table[index][offset..][0..2].*;
        return out;
    }

    inline fn storePair(table: *Table, comptime offset: usize, pair: *const [state_lanes]Pair) void {
        inline for (0..state_lanes) |index| table[index][offset..][0..2].* = pair[index];
    }

    inline fn loadScalar(table: *const Table, comptime offset: usize) State {
        var out: State = undefined;
        inline for (0..state_lanes) |index| out[index] = table[index][offset];
        return out;
    }

    inline fn storeScalar(table: *Table, comptime offset: usize, scalar: *const State) void {
        inline for (0..state_lanes) |index| table[index][offset] = scalar[index];
    }

    inline fn step3to2(pair: *[state_lanes]Pair, scalar: *State, pair_round: usize, scalar_round: usize) void {
        roundPairInplace(pair, round_constants[pair_round]);
        roundPairInplace(pair, round_constants[pair_round + 1]);
        roundScalarInplace(scalar, round_constants[scalar_round]);
        roundPairInplace(pair, round_constants[pair_round + 2]);
        roundScalarInplace(scalar, round_constants[scalar_round + 1]);
    }

    pub fn permute(states: *[state_lanes]Oct) void {
        const table: *Table = @ptrCast(states);
        var a0 = loadPair(table, 0);
        var s = loadScalar(table, 6);
        for (0..8) |k| step3to2(&a0, &s, 3 * k, 2 * k);
        storePair(table, 0, &a0);

        var a1 = loadPair(table, 2);
        for (0..4) |k| step3to2(&a1, &s, 3 * k, 16 + 2 * k);
        storeScalar(table, 6, &s);

        s = loadScalar(table, 7);
        for (0..4) |k| step3to2(&a1, &s, 12 + 3 * k, 2 * k);
        storePair(table, 2, &a1);

        var a2 = loadPair(table, 4);
        for (0..8) |k| step3to2(&a2, &s, 3 * k, 8 + 2 * k);
        storePair(table, 4, &a2);
        storeScalar(table, 7, &s);
    }
};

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
    pub const fuse_default = builtin.os.tag == .macos or
        std.mem.startsWith(u8, builtin.cpu.model.name, "apple_");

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
        const hybrid_sha3 = has_apple_sha3 and lane_count == Sha3Hybrid.lanes;

        pub fn permute(states: *States) void {
            if (hybrid_sha3) {
                Sha3Hybrid.permute(states);
            } else if (split) {
                NeonScalar.permuteInline(NeonScalar.fuse_default, states);
            } else {
                R.permuteLanes(states);
            }
        }

        pub inline fn permuteInline(states: *States) void {
            if (hybrid_sha3) {
                Sha3Hybrid.permute(states);
            } else if (split) {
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
        if (comptime has_apple_sha3) {
            if (self.offset == 0 and rest.len >= shake256_rate_bytes) {
                const whole = (rest.len / shake256_rate_bytes) * shake256_rate_bytes;
                Sha3Single.absorbBlocks(&self.state, rest[0..whole]);
                rest = rest[whole..];
            }
        }
        while (rest.len > 0) {
            if (rows.supported and self.offset == 0 and rest.len >= shake256_rate_bytes) {
                // Whole blocks stay in vector registers between permutations.
                const length = rest.len - rest.len % shake256_rate_bytes;
                rows.absorbBlocks(&self.state, rest[0..length]);
                rest = rest[length..];
                continue;
            }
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

test "Sha3Single and Sha3Hybrid equal std's Keccak-f[1600]" {
    var prng = std.Random.DefaultPrng.init(0x6b656363_616b0004);
    const random = prng.random();
    for (0..16) |_| {
        const input = randomState(random);
        var actual = input;
        Sha3Single.permute(&actual);
        try testing.expectEqualSlices(u64, &stdPermute(&input), &actual);
    }
    var blocks: [3 * shake256_rate_bytes]u8 = undefined;
    random.bytes(&blocks);
    var expected_blocks = randomState(random);
    var actual_blocks = expected_blocks;
    Sha3Single.absorbBlocks(&actual_blocks, &blocks);
    var offset: usize = 0;
    while (offset < blocks.len) : (offset += shake256_rate_bytes) {
        for (0..shake256_rate_lanes) |index| {
            expected_blocks[index] ^= std.mem.readInt(u64, blocks[offset + index * lane_bytes ..][0..lane_bytes], .little);
        }
        expected_blocks = stdPermute(&expected_blocks);
    }
    try testing.expectEqualSlices(u64, &expected_blocks, &actual_blocks);

    const M = Multi(Sha3Hybrid.lanes);
    for (0..16) |_| {
        var inputs: [Sha3Hybrid.lanes]State = undefined;
        for (&inputs) |*input| input.* = randomState(random);
        var states = M.transpose(&inputs);
        Sha3Hybrid.permute(&states);
        const outputs = M.untranspose(&states);
        for (&inputs, &outputs) |*input, *output| {
            try testing.expectEqualSlices(u64, &stdPermute(input), output);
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
    _ = rows;
}
