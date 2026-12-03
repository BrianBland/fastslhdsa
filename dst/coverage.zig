//! Code coverage of the library under test: with -Ddst-coverage the library
//! module is built with inline 8-bit counters, one per instrumented edge,
//! which the linker places between __start___sancov_cntrs and
//! __stop___sancov_cntrs. Without it every function is a no-op.

const std = @import("std");
const assert = std.debug.assert;
const options = @import("dst_options");

pub const enabled: bool = options.coverage;

extern var __start___sancov_cntrs: u8;
extern var __stop___sancov_cntrs: u8;

pub fn counters() []u8 {
    if (comptime !enabled) return &.{};
    const start = @intFromPtr(&__start___sancov_cntrs);
    const stop = @intFromPtr(&__stop___sancov_cntrs);
    assert(stop >= start);
    const base: [*]u8 = @ptrFromInt(start);
    return base[0 .. stop - start];
}

pub fn reset() void {
    @memset(counters(), 0);
}

/// Edges hit since reset.
pub fn hitCount() u64 {
    var count: u64 = 0;
    for (counters()) |counter| count += @intFromBool(counter != 0);
    return count;
}

/// Appends to new_edges every edge hit since reset that known lacks, and
/// marks it known. known has one byte per counter.
pub fn collectNew(known: []u8, arena: std.mem.Allocator, new_edges: *std.ArrayList(u32)) !void {
    const hits = counters();
    assert(known.len == hits.len);
    for (hits, known, 0..) |counter, *seen, index| {
        if (counter == 0 or seen.* != 0) continue;
        seen.* = 1;
        try new_edges.append(arena, @intCast(index));
    }
}
