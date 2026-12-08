//! Keccak-f[1600] on one state held as five 512-bit rows (x86_64 with AVX-512): elements
//! 0..4 of vector y hold lanes x + 5y, x = 0..4, and elements 5..7 are don't-care. Rounds go
//! in pairs: the even round leaves vector t holding the diagonal of lanes x + 5((x + t) mod 5)
//! in element x, so theta of the odd round still sums the five vectors element-wise, and the
//! odd round's pi brings the rows back. Lane moves are one vpermq each, rho one vprolvq per
//! vector, and theta's parities and chi vpternlogq.
//!
//! One state's rounds then cost a short chain of vector operations instead of 25 dependent
//! general-register lanes, which is what a lone sequential sponge (H_msg, PRF_msg, T_l, a
//! verifier's climb) waits on. absorbBlocks keeps the rows in registers across rate blocks.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const keccak = @import("../keccak.zig");

pub const vector_lanes = 8;
pub const V = @Vector(vector_lanes, u64);
const Amounts = @Vector(vector_lanes, u6);
const row_lanes = keccak.row_lanes;
/// The five row (or diagonal) vectors of one state.
pub const Grid = [row_lanes]V;
/// Rate lanes in the first three rows, and the two of the fourth.
const full_rate_rows = keccak.shake256_rate_lanes / row_lanes;
const partial_rate_lanes = keccak.shake256_rate_lanes % row_lanes;

/// Whether the target has the AVX-512 foundation instructions this permutation lowers to.
pub const supported = builtin.cpu.arch == .x86_64 and builtin.cpu.has(.x86, .avx512f);

/// The vpermq selector whose element i reads element (base + step * i) mod 5.
fn moveMask(comptime base: usize, comptime step: usize) @Vector(vector_lanes, i32) {
    var mask: [vector_lanes]i32 = undefined;
    for (&mask, 0..) |*element, index| element.* = @intCast((base + step * index) % row_lanes);
    return mask;
}

inline fn moveLanes(comptime base: usize, comptime step: usize, vector: V) V {
    return @shuffle(u64, vector, undefined, moveMask(base, step));
}

/// vprolvq: LLVM does not match the shift pair as a rotate when an amount is zero.
inline fn rotate(vector: V, comptime amounts: Amounts) V {
    const wide: V = amounts;
    return asm ("vprolvq %[amounts], %[vector], %[out]"
        : [out] "=v" (-> V),
        : [vector] "v" (vector),
          [amounts] "v" (wide),
    );
}

/// rho offsets of the vector holding lanes x + 5((x + offset) mod 5): rows when diagonal is
/// false (offset is the row), diagonals otherwise.
fn rotationsOf(comptime diagonal: bool, comptime offset: usize) Amounts {
    var amounts: [vector_lanes]u6 = @splat(0);
    for (0..row_lanes) |x| {
        const y = if (diagonal) (x + offset) % row_lanes else offset;
        amounts[x] = keccak.rotations[x + row_lanes * y];
    }
    return amounts;
}

/// theta's D[x] = C[x - 1] ^ rotl(C[x + 1], 1) in element x, as its two terms so each lane's
/// xor with D is one three-input vpternlogq.
const ColumnEffect = struct { previous: V, next: V };

inline fn columnEffect(grid: *const Grid) ColumnEffect {
    const parity = grid[0] ^ grid[1] ^ grid[2] ^ grid[3] ^ grid[4];
    return .{
        .previous = moveLanes(row_lanes - 1, 1, parity),
        .next = std.math.rotl(V, moveLanes(1, 1, parity), 1),
    };
}

/// vpternlogq 0x96, a ^ b ^ c: kept as one instruction, which LLVM would reassociate into two
/// xors through the shared theta term.
inline fn xor3(a: V, b: V, c: V) V {
    return asm ("vpternlogq $0x96, %[c], %[b], %[a]"
        : [a] "=v" (-> V),
        : [in] "0" (a),
          [b] "v" (b),
          [c] "v" (c),
    );
}

inline fn rho(comptime diagonal: bool, comptime offset: usize, vector: V, effect: ColumnEffect) V {
    return rotate(xor3(vector, effect.previous, effect.next), comptime rotationsOf(diagonal, offset));
}

inline fn iota(vector: V, round_constant: u64) V {
    var constant: V = @splat(0);
    constant[0] = round_constant;
    return vector ^ constant;
}

/// Diagonal t of the state whose vector x holds column x in element y: element x of the
/// result is lane x + 5((x + t) mod 5).
inline fn diagonalOf(comptime offset: usize, columns: *const Grid) V {
    var mixed = columns[0];
    inline for (1..row_lanes) |x| {
        const selector = comptime blk: {
            var select: [vector_lanes]bool = @splat(false);
            select[(x + offset) % row_lanes] = true;
            break :blk select;
        };
        mixed = @select(u64, selector, columns[x], mixed);
    }
    return moveLanes(offset, 1, mixed);
}

/// A round from rows to diagonals.
inline fn roundEven(rows: *const Grid, round_constant: u64) Grid {
    const effect = columnEffect(rows);
    // Element i of moved[y] is row y's lane x = (y + 3i) mod 5, which pi sends to column y, row i.
    var columns: Grid = undefined;
    inline for (0..row_lanes) |y| columns[y] = moveLanes(y, 3, rho(false, y, rows[y], effect));
    var chi: Grid = undefined;
    inline for (0..row_lanes) |x| {
        chi[x] = columns[x] ^ (~columns[(x + 1) % row_lanes] & columns[(x + 2) % row_lanes]);
    }
    chi[0] = iota(chi[0], round_constant);
    var diagonals: Grid = undefined;
    inline for (0..row_lanes) |offset| diagonals[offset] = diagonalOf(offset, &chi);
    return diagonals;
}

/// A round from diagonals to rows: pi sends lane (x, x + t) to (x + t, 3t).
inline fn roundOdd(diagonals: *const Grid, round_constant: u64) Grid {
    const effect = columnEffect(diagonals);
    var rows: Grid = undefined;
    inline for (0..row_lanes) |offset| {
        const target_row = (3 * offset) % row_lanes;
        const shift = (row_lanes - offset) % row_lanes;
        rows[target_row] = moveLanes(shift, 1, rho(true, offset, diagonals[offset], effect));
    }
    var out: Grid = undefined;
    inline for (0..row_lanes) |y| {
        const row = rows[y];
        out[y] = row ^ (~moveLanes(1, 1, row) & moveLanes(2, 1, row));
    }
    out[0] = iota(out[0], round_constant);
    return out;
}

/// The 24 rounds on rows, two per iteration.
pub inline fn permuteGrid(grid: *Grid) void {
    comptime assert(keccak.rounds % 2 == 0);
    var index: usize = 0;
    while (index < keccak.rounds) : (index += 2) {
        const diagonals = roundEven(grid, keccak.round_constants[index]);
        grid.* = roundOdd(&diagonals, keccak.round_constants[index + 1]);
    }
    assert(index == keccak.rounds);
}

pub fn load(state: *const keccak.State) Grid {
    var grid: Grid = undefined;
    inline for (0..row_lanes) |y| {
        var row: [vector_lanes]u64 = @splat(0);
        row[0..row_lanes].* = state[row_lanes * y ..][0..row_lanes].*;
        grid[y] = row;
    }
    return grid;
}

pub fn store(grid: *const Grid, state: *keccak.State) void {
    inline for (0..row_lanes) |y| {
        const row: [vector_lanes]u64 = grid[y];
        state[row_lanes * y ..][0..row_lanes].* = row[0..row_lanes].*;
    }
}

/// Keccak-f[1600] on one state.
pub fn permute(state: *keccak.State) void {
    comptime assert(supported);
    var grid = load(state);
    permuteGrid(&grid);
    store(&grid, state);
}

/// The little-endian rate lanes of block xored into grid.
inline fn xorBlock(grid: *Grid, block: *const [keccak.shake256_rate_bytes]u8) void {
    inline for (0..full_rate_rows + 1) |y| {
        var row: [vector_lanes]u64 = @splat(0);
        const count = if (y < full_rate_rows) row_lanes else partial_rate_lanes;
        inline for (0..count) |x| {
            row[x] = std.mem.readInt(u64, block[(row_lanes * y + x) * keccak.lane_bytes ..][0..keccak.lane_bytes], .little);
        }
        grid[y] ^= @as(V, row);
    }
}

/// SHAKE256 absorption of whole rate blocks: each xored into the rate, then permuted.
pub fn absorbBlocks(state: *keccak.State, blocks: []const u8) void {
    comptime assert(supported);
    assert(blocks.len % keccak.shake256_rate_bytes == 0);
    var grid = load(state);
    var rest = blocks;
    while (rest.len > 0) {
        xorBlock(&grid, rest[0..keccak.shake256_rate_bytes]);
        permuteGrid(&grid);
        rest = rest[keccak.shake256_rate_bytes..];
    }
    store(&grid, state);
}

const testing = std.testing;

test "row-vector Keccak-f[1600] and block absorption equal std's" {
    if (!supported) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x6b656363_616b0004);
    const random = prng.random();
    for (0..64) |_| {
        var state: keccak.State = undefined;
        for (&state) |*lane| lane.* = random.int(u64);
        var reference: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state };
        reference.permute();
        permute(&state);
        try testing.expectEqualSlices(u64, &reference.st, &state);
    }
    var blocks: [3 * keccak.shake256_rate_bytes]u8 = undefined;
    random.bytes(&blocks);
    var state: keccak.State = @splat(0);
    absorbBlocks(&state, &blocks);
    var expected: keccak.State = @splat(0);
    for (0..3) |block| {
        for (0..keccak.shake256_rate_lanes) |index| {
            expected[index] ^= std.mem.readInt(u64, blocks[block * keccak.shake256_rate_bytes + index * keccak.lane_bytes ..][0..keccak.lane_bytes], .little);
        }
        var reference: std.crypto.core.keccak.KeccakF(1600) = .{ .st = expected };
        reference.permute();
        expected = reference.st;
    }
    try testing.expectEqualSlices(u64, &expected, &state);
}
