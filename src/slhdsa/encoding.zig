//! Byte-string conversions of FIPS 205 section 4.4.

const std = @import("std");
const assert = std.debug.assert;

pub const bits_per_byte = 8;

/// base_2^b (algorithm 4): out.len integers of b bits each, most significant first.
pub fn base2b(input: []const u8, comptime b: u32, out: []u32) void {
    comptime assert(b >= 1 and b <= 24);
    assert(input.len * bits_per_byte >= out.len * b);
    const mask: u64 = (@as(u64, 1) << b) - 1;
    var input_index: usize = 0;
    var bits: u32 = 0;
    var total: u64 = 0;
    for (out) |*value| {
        while (bits < b) {
            total = (total << bits_per_byte) | input[input_index];
            input_index += 1;
            bits += bits_per_byte;
        }
        bits -= b;
        value.* = @intCast((total >> @intCast(bits)) & mask);
        total &= (@as(u64, 1) << @intCast(bits)) - 1;
    }
    assert(input_index <= input.len);
}

/// toInt (algorithm 2) for at most eight bytes, big-endian.
pub fn toInt(input: []const u8) u64 {
    assert(input.len <= 8);
    var total: u64 = 0;
    for (input) |byte| total = (total << bits_per_byte) | byte;
    return total;
}

/// toByte (algorithm 3): x as out.len bytes, big-endian.
pub fn toByte(x: u64, out: []u8) void {
    assert(out.len <= 8);
    assert(out.len == 8 or x >> @intCast(out.len * bits_per_byte) == 0);
    var rest = x;
    var index = out.len;
    while (index > 0) {
        index -= 1;
        out[index] = @truncate(rest);
        rest >>= bits_per_byte;
    }
    assert(rest == 0);
}

test "base_2^b splits big-endian bit strings" {
    var out: [4]u32 = undefined;
    base2b(&.{ 0x12, 0x34 }, 4, &out);
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 3, 4 }, &out);
    var wide: [3]u32 = undefined;
    base2b(&.{ 0xab, 0xcd, 0xef, 0x12, 0x34 }, 12, &wide);
    try std.testing.expectEqualSlices(u32, &.{ 0xabc, 0xdef, 0x123 }, &wide);
    var nine: [2]u32 = undefined;
    base2b(&.{ 0xff, 0x80, 0x00 }, 9, &nine);
    try std.testing.expectEqualSlices(u32, &.{ 0x1ff, 0x000 }, &nine);
    var fourteen: [2]u32 = undefined;
    base2b(&.{ 0xff, 0xff, 0xff, 0xff }, 14, &fourteen);
    try std.testing.expectEqualSlices(u32, &.{ 0x3fff, 0x3fff }, &fourteen);
}

test "toInt and toByte round trip" {
    var bytes: [7]u8 = undefined;
    toByte(0x00_2a_bc_de_f0_12_34, &bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x2a, 0xbc, 0xde, 0xf0, 0x12, 0x34 }, &bytes);
    try std.testing.expectEqual(0x00_2a_bc_de_f0_12_34, toInt(&bytes));
}
