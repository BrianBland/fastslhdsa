//! Bounded labels of the behaviour one campaign case reached (mode, length
//! classes, rejection kinds, fault outcomes). Every label is built from enum
//! tags and small buckets, so the label space is finite and new labels mean
//! new behaviour, not new values.

const std = @import("std");
const assert = std.debug.assert;

pub const Features = struct {
    arena: std.mem.Allocator,
    labels: std.StringArrayHashMapUnmanaged(void) = .empty,

    pub fn init(arena: std.mem.Allocator) Features {
        return .{ .arena = arena };
    }

    pub fn print(features: *Features, comptime format: []const u8, arguments: anytype) !void {
        const label = try std.fmt.allocPrint(features.arena, format, arguments);
        assert(label.len > 0);
        try features.labels.put(features.arena, label, {});
    }

    pub fn slice(features: *const Features) []const []const u8 {
        return features.labels.keys();
    }
};

/// floor(log2(value)) + 1, and 0 for 0: the bucket of a count.
pub fn bucket(value: u64) u32 {
    if (value == 0) return 0;
    return 64 - @as(u32, @clz(value));
}

test "buckets grow with the logarithm" {
    try std.testing.expectEqual(0, bucket(0));
    try std.testing.expectEqual(1, bucket(1));
    try std.testing.expectEqual(2, bucket(3));
    try std.testing.expectEqual(11, bucket(1024));
}
