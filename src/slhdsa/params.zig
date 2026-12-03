//! FIPS 205 parameter sets (table 2) and the quantities derived from them.

const std = @import("std");
const assert = std.debug.assert;

pub const HashFamily = enum { sha2, shake };

pub const Params = struct {
    name: []const u8,
    family: HashFamily,
    /// Security parameter n in bytes.
    n: u32,
    /// Total hypertree height h.
    h: u32,
    /// Hypertree layers d.
    d: u32,
    /// XMSS tree height h' = h / d.
    hp: u32,
    /// FORS tree height a.
    a: u32,
    /// FORS trees k.
    k: u32,
    /// Winternitz log2(w).
    lg_w: u32,
    /// H_msg output bytes m.
    m: u32,
    /// NIST security category: 1, 3 or 5.
    category: u32,

    pub fn w(comptime p: Params) u32 {
        return @as(u32, 1) << @intCast(p.lg_w);
    }

    pub fn len1(comptime p: Params) u32 {
        return (8 * p.n + p.lg_w - 1) / p.lg_w;
    }

    pub fn len2(comptime p: Params) u32 {
        const checksum_max = p.len1() * (p.w() - 1);
        return std.math.log2_int(u32, checksum_max) / p.lg_w + 1;
    }

    pub fn len(comptime p: Params) u32 {
        return p.len1() + p.len2();
    }

    pub fn xmssLeaves(comptime p: Params) u32 {
        return @as(u32, 1) << @intCast(p.hp);
    }

    pub fn forsLeaves(comptime p: Params) u32 {
        return @as(u32, 1) << @intCast(p.a);
    }

    pub fn wotsSignatureBytes(comptime p: Params) u32 {
        return p.len() * p.n;
    }

    pub fn xmssSignatureBytes(comptime p: Params) u32 {
        return (p.len() + p.hp) * p.n;
    }

    pub fn forsSignatureBytes(comptime p: Params) u32 {
        return p.k * (1 + p.a) * p.n;
    }

    pub fn hypertreeSignatureBytes(comptime p: Params) u32 {
        return p.d * p.xmssSignatureBytes();
    }

    pub fn signatureBytes(comptime p: Params) u32 {
        return p.n + p.forsSignatureBytes() + p.hypertreeSignatureBytes();
    }

    pub fn publicKeyBytes(comptime p: Params) u32 {
        return 2 * p.n;
    }

    pub fn secretKeyBytes(comptime p: Params) u32 {
        return 4 * p.n;
    }

    /// Bytes of H_msg output holding the FORS message digest md.
    pub fn forsMessageBytes(comptime p: Params) u32 {
        return (p.k * p.a + 7) / 8;
    }

    /// Bits of idx_tree: h - h/d.
    pub fn treeIndexBits(comptime p: Params) u32 {
        return p.h - p.hp;
    }

    pub fn treeIndexBytes(comptime p: Params) u32 {
        return (p.treeIndexBits() + 7) / 8;
    }

    pub fn leafIndexBytes(comptime p: Params) u32 {
        return (p.hp + 7) / 8;
    }

    pub fn validate(comptime p: Params) void {
        assert(p.n == 16 or p.n == 24 or p.n == 32);
        assert(p.hp * p.d == p.h);
        assert(p.lg_w == 4);
        assert(p.treeIndexBits() <= 64);
        assert(p.hp <= 32);
        assert(p.forsMessageBytes() + p.treeIndexBytes() + p.leafIndexBytes() == p.m);
        assert(p.category == switch (p.n) {
            16 => 1,
            24 => 3,
            32 => 5,
            else => unreachable,
        });
    }
};

fn set(name: []const u8, family: HashFamily, n: u32, h: u32, d: u32, a: u32, k: u32, m: u32) Params {
    const p: Params = .{
        .name = name,
        .family = family,
        .n = n,
        .h = h,
        .d = d,
        .hp = h / d,
        .a = a,
        .k = k,
        .lg_w = 4,
        .m = m,
        .category = switch (n) {
            16 => 1,
            24 => 3,
            32 => 5,
            else => unreachable,
        },
    };
    return p;
}

pub const sha2_128s = set("SLH-DSA-SHA2-128s", .sha2, 16, 63, 7, 12, 14, 30);
pub const sha2_128f = set("SLH-DSA-SHA2-128f", .sha2, 16, 66, 22, 6, 33, 34);
pub const sha2_192s = set("SLH-DSA-SHA2-192s", .sha2, 24, 63, 7, 14, 17, 39);
pub const sha2_192f = set("SLH-DSA-SHA2-192f", .sha2, 24, 66, 22, 8, 33, 42);
pub const sha2_256s = set("SLH-DSA-SHA2-256s", .sha2, 32, 64, 8, 14, 22, 47);
pub const sha2_256f = set("SLH-DSA-SHA2-256f", .sha2, 32, 68, 17, 9, 35, 49);
pub const shake_128s = set("SLH-DSA-SHAKE-128s", .shake, 16, 63, 7, 12, 14, 30);
pub const shake_128f = set("SLH-DSA-SHAKE-128f", .shake, 16, 66, 22, 6, 33, 34);
pub const shake_192s = set("SLH-DSA-SHAKE-192s", .shake, 24, 63, 7, 14, 17, 39);
pub const shake_192f = set("SLH-DSA-SHAKE-192f", .shake, 24, 66, 22, 8, 33, 42);
pub const shake_256s = set("SLH-DSA-SHAKE-256s", .shake, 32, 64, 8, 14, 22, 47);
pub const shake_256f = set("SLH-DSA-SHAKE-256f", .shake, 32, 68, 17, 9, 35, 49);

pub const all = [_]Params{
    sha2_128s,  sha2_128f,  sha2_192s,  sha2_192f,  sha2_256s,  sha2_256f,
    shake_128s, shake_128f, shake_192s, shake_192f, shake_256s, shake_256f,
};

test "derived sizes match FIPS 205 table 2" {
    const expected_signature_bytes = [_]u32{ 7856, 17088, 16224, 35664, 29792, 49856 };
    inline for (all, 0..) |p, index| {
        comptime p.validate();
        try std.testing.expectEqual(expected_signature_bytes[index % 6], p.signatureBytes());
        try std.testing.expectEqual(3, p.len2());
        try std.testing.expectEqual(2 * p.n, p.len1());
    }
    try std.testing.expectEqual(35, sha2_128s.len());
    try std.testing.expectEqual(54, sha2_128s.treeIndexBits());
    try std.testing.expectEqual(7, sha2_128s.treeIndexBytes());
    try std.testing.expectEqual(2, sha2_128s.leafIndexBytes());
    try std.testing.expectEqual(21, sha2_128s.forsMessageBytes());
}
