//! Fault injection for the deterministic simulation in dst/.
//!
//! Core code calls inject(point, bytes) right after it produces a value at a
//! named point and before anything consumes it. Library builds set
//! fault_options.enabled = false, so every call compiles to nothing. The
//! simulator builds its own instance with enabled = true, counts hits per
//! point during a clean run, then arms a Plan that flips one bit of one hit.
//! Counters are atomic so multi-threaded signing may call inject.

const std = @import("std");
const assert = std.debug.assert;
const options = @import("fault_options");

pub const enabled: bool = options.enabled;

pub const Point = enum(u8) {
    /// R = PRF_msg(SK.prf, opt_rand, M').
    randomizer,
    /// H_msg output before it is split into FORS indices and tree/leaf index.
    message_digest,
    /// FORS secret value PRF(PK.seed, SK.seed, ADRS).
    fors_secret,
    /// FORS tree node, leaves included.
    fors_node,
    /// FORS public key T_k(roots).
    fors_root,
    /// WOTS+ chain value after any number of F steps.
    wots_chain,
    /// WOTS+ public key T_len(chain ends), the XMSS leaf.
    wots_public_key,
    /// XMSS tree node above the leaves.
    xmss_node,
    /// Root of an XMSS tree in the hypertree, as signed by the layer above.
    hypertree_root,
    /// Any value read from a precomputed or cached table.
    cache_entry,
};

pub const point_count = std.enums.values(Point).len;
pub const bits_per_byte = 8;

pub const Plan = struct {
    point: Point,
    /// Zero-based index of the hit at point whose bytes get the flip.
    occurrence: u64,
    /// Bit to flip, reduced modulo the bit length of the hit's bytes.
    bit: u32,
};

pub const Report = struct {
    hits: [point_count]u64,
    fired: bool,
};

const State = struct {
    active: bool = false,
    armed: bool = false,
    plan: Plan = undefined,
    hits: [point_count]std.atomic.Value(u64) = @splat(.init(0)),
    fired: std.atomic.Value(bool) = .init(false),
};

var state: State = .{};

pub inline fn inject(comptime point: Point, bytes: []u8) void {
    if (comptime !enabled) return;
    injectEnabled(point, bytes);
}

fn injectEnabled(point: Point, bytes: []u8) void {
    assert(bytes.len > 0);
    const hit = state.hits[@backingInt(point)].fetchAdd(1, .monotonic);
    if (!state.armed) return;
    if (state.plan.point != point) return;
    if (state.plan.occurrence != hit) return;
    const bit = state.plan.bit % (bytes.len * bits_per_byte);
    bytes[bit / bits_per_byte] ^= @as(u8, 1) << @intCast(bit % bits_per_byte);
    const fired_before = state.fired.swap(true, .monotonic);
    assert(!fired_before);
}

/// Starts a session: zeroes the hit counters and arms plan when given.
/// Call from one thread while no signing is in flight.
pub fn begin(plan: ?Plan) void {
    comptime assert(enabled);
    assert(!state.active);
    state = .{};
    state.active = true;
    if (plan) |p| {
        state.plan = p;
        state.armed = true;
    }
    assert(state.active);
}

/// Ends the session begun by begin and reports hits per point and whether
/// the planned flip happened.
pub fn end() Report {
    comptime assert(enabled);
    assert(state.active);
    var report: Report = .{ .hits = undefined, .fired = state.fired.load(.monotonic) };
    for (&report.hits, &state.hits) |*hits, *counter| hits.* = counter.load(.monotonic);
    assert(!report.fired or state.armed);
    state = .{};
    assert(!state.active);
    return report;
}

test "inject is a no-op unless the simulator enables it" {
    var bytes: [4]u8 = @splat(0);
    inject(.xmss_node, &bytes);
    if (!enabled) try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &bytes);
}

test "an armed plan flips exactly one bit of the planned hit" {
    if (!enabled) return error.SkipZigTest;
    var bytes: [4]u8 = @splat(0);
    begin(.{ .point = .wots_chain, .occurrence = 1, .bit = 33 });
    inject(.wots_chain, &bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &bytes);
    inject(.xmss_node, &bytes);
    inject(.wots_chain, &bytes);
    try std.testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0 }, &bytes);
    inject(.wots_chain, &bytes);
    const report = end();
    try std.testing.expect(report.fired);
    try std.testing.expectEqual(3, report.hits[@backingInt(Point.wots_chain)]);
    try std.testing.expectEqual(1, report.hits[@backingInt(Point.xmss_node)]);
}
