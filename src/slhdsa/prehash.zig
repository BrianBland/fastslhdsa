//! Pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2) and their DER OIDs.

const std = @import("std");
const assert = std.debug.assert;
const sha256 = @import("../sha256.zig");
const sha2 = std.crypto.hash.sha2;
const sha3 = std.crypto.hash.sha3;

pub const digest_bytes_max = 64;
pub const Digest = [digest_bytes_max]u8;
pub const oid_bytes = 11;

/// The value is the last arc of 2.16.840.1.101.3.4.2.x.
pub const PreHash = enum(u8) {
    sha2_256 = 1,
    sha2_384 = 2,
    sha2_512 = 3,
    sha2_224 = 4,
    sha2_512_224 = 5,
    sha2_512_256 = 6,
    sha3_224 = 7,
    sha3_256 = 8,
    sha3_384 = 9,
    sha3_512 = 10,
    shake_128 = 11,
    shake_256 = 12,

    /// DER encoding: 06 09 60 86 48 01 65 03 04 02 x.
    pub fn oid(pre_hash: PreHash) *const [oid_bytes]u8 {
        return switch (pre_hash) {
            inline else => |tag| comptime &oidBytes(@backingInt(tag)),
        };
    }

    pub fn digestBytes(pre_hash: PreHash) usize {
        return switch (pre_hash) {
            .sha2_224, .sha2_512_224, .sha3_224 => 28,
            .sha2_256, .sha2_512_256, .sha3_256, .shake_128 => 32,
            .sha2_384, .sha3_384 => 48,
            .sha2_512, .sha3_512, .shake_256 => 64,
        };
    }

    /// PH(M) into out; returns the digest bytes.
    pub fn digest(pre_hash: PreHash, message: []const u8, out: *Digest) []const u8 {
        const bytes = pre_hash.digestBytes();
        switch (pre_hash) {
            .sha2_256 => sha256.hash(message, out[0..sha256.digest_bytes]),
            .sha2_224 => sha2.Sha224.hash(message, out[0..28], .{}),
            .sha2_384 => sha2.Sha384.hash(message, out[0..48], .{}),
            .sha2_512 => sha2.Sha512.hash(message, out[0..64], .{}),
            .sha2_512_224 => sha2.Sha512_224.hash(message, out[0..28], .{}),
            .sha2_512_256 => sha2.Sha512_256.hash(message, out[0..32], .{}),
            .sha3_224 => sha3.Sha3_224.hash(message, out[0..28], .{}),
            .sha3_256 => sha3.Sha3_256.hash(message, out[0..32], .{}),
            .sha3_384 => sha3.Sha3_384.hash(message, out[0..48], .{}),
            .sha3_512 => sha3.Sha3_512.hash(message, out[0..64], .{}),
            .shake_128 => sha3.Shake128.hash(message, out[0..32], .{}),
            .shake_256 => sha3.Shake256.hash(message, out[0..64], .{}),
        }
        assert(bytes <= digest_bytes_max);
        return out[0..bytes];
    }
};

fn oidBytes(last_arc: u8) [oid_bytes]u8 {
    return .{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last_arc };
}

test "pre-hash OIDs and digest sizes" {
    try std.testing.expectEqualSlices(u8, &.{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 }, PreHash.sha2_256.oid());
    try std.testing.expectEqual(0x0c, PreHash.shake_256.oid()[10]);
    var out: Digest = undefined;
    const digest = PreHash.sha2_256.digest("abc", &out);
    var expected: [32]u8 = undefined;
    sha2.Sha256.hash("abc", &expected, .{});
    try std.testing.expectEqualSlices(u8, &expected, digest);
}
