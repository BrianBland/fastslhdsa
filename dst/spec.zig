//! A campaign case descriptor: everything one case does, as JSON. The
//! campaign generator writes specs, the simulation executes them, and the
//! corpus keeps them, so an interesting case replays exactly after its
//! generator changes. Bytes (seeds, message, context, opt_rand) derive from
//! seed; every structural choice is an explicit field.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("fastslhdsa").fault;
const params = @import("params.zig");
const case_mod = @import("case.zig");
const faults = @import("faults.zig");
pub const ParameterSet = @import("parameter_sets.zig").ParameterSet;
const scheduled = @import("scheduled.zig");

pub const OptRand = enum { deterministic, random, pk_seed, zero, ones };
pub const Fill = enum { random, zero, ones, counter };

/// One more than the largest valid context: signing must fail with
/// ContextTooLong and verification must reject.
pub const context_bytes_oversized = params.context_bytes_max + 1;

pub const FaultSpec = struct {
    point: fault.Point,
    position_permille: u32 = 0,
    bit: u32 = 0,
    pass: faults.Pass = .all,
};

pub const Spec = struct {
    seed: u64,
    mode: params.Mode = .pure,
    pre_hash: params.PreHash = .sha2_256,
    message_bytes: u32 = 0,
    context_bytes: u32 = 0,
    opt_rand: OptRand = .deterministic,
    fill: Fill = .random,
    faults: []const FaultSpec = &.{},
    /// Sets other than SHA2-128s run the generic checks (parameter_sets.zig),
    /// without faults.
    parameter_set: ParameterSet = .sha2_128s,
    /// Structured corrupted signatures whose verification must agree with
    /// the reference (campaign.zig checkVerifyProbes).
    verify_probes: u32 = 0,
    /// Job-decomposed signing of the same request (scheduled.zig). With a
    /// cache, the key comes from the cache key pool instead of seed.
    scheduled: ?scheduled.Spec = null,
};

pub const Invalid = error{InvalidSpec};
pub const verify_probes_max = 64;

pub fn parse(arena: std.mem.Allocator, line: []const u8) !Spec {
    const spec = try std.json.parseFromSliceLeaky(Spec, arena, line, .{ .ignore_unknown_fields = true });
    try validate(&spec);
    return spec;
}

pub fn validate(spec: *const Spec) Invalid!void {
    if (spec.message_bytes > case_mod.message_bytes_limit) return error.InvalidSpec;
    if (spec.context_bytes > context_bytes_oversized) return error.InvalidSpec;
    if (spec.mode == .internal and spec.context_bytes != 0) return error.InvalidSpec;
    if (spec.verify_probes > verify_probes_max) return error.InvalidSpec;
    if (spec.scheduled) |*scheduled_spec| {
        if (spec.parameter_set != .sha2_128s) return error.InvalidSpec;
        if (spec.context_bytes > params.context_bytes_max) return error.InvalidSpec;
        try scheduled.validate(scheduled_spec);
    }
    if (spec.parameter_set != .sha2_128s) {
        if (spec.faults.len != 0) return error.InvalidSpec;
        if (spec.verify_probes != 0) return error.InvalidSpec;
        if (spec.context_bytes > params.context_bytes_max) return error.InvalidSpec;
    }
    for (spec.faults) |fault_spec| {
        if (fault_spec.position_permille >= faults.permille) return error.InvalidSpec;
    }
}

/// The case a valid spec describes; context may be the oversized one.
pub fn materialize(spec: *const Spec, arena: std.mem.Allocator) !case_mod.Case {
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(spec.seed, 0));
    const random = prng.random();
    var case: case_mod.Case = undefined;
    random.bytes(&case.seeds.sk_seed);
    random.bytes(&case.seeds.sk_prf);
    random.bytes(&case.seeds.pk_seed);
    random.bytes(&case.opt_rand_bytes);
    if (spec.scheduled) |scheduled_spec| {
        if (scheduled_spec.cache_layers > 0) case.seeds = scheduled.keySeeds(scheduled_spec.key);
    }
    case.deterministic = spec.opt_rand == .deterministic;
    switch (spec.opt_rand) {
        .deterministic, .random => {},
        .pk_seed => case.opt_rand_bytes = case.seeds.pk_seed,
        .zero => @memset(&case.opt_rand_bytes, 0),
        .ones => @memset(&case.opt_rand_bytes, 0xff),
    }
    case.mode = spec.mode;
    case.pre_hash = spec.pre_hash;
    case.context = try arena.alloc(u8, spec.context_bytes);
    random.bytes(case.context);
    case.message = try arena.alloc(u8, spec.message_bytes);
    fill(random, spec.fill, case.message);
    assert(case.message.len == spec.message_bytes);
    return case;
}

fn fill(random: std.Random, kind: Fill, bytes: []u8) void {
    switch (kind) {
        .random => random.bytes(bytes),
        .zero => @memset(bytes, 0),
        .ones => @memset(bytes, 0xff),
        .counter => for (bytes, 0..) |*byte, index| {
            byte.* = @truncate(index);
        },
    }
}

test "a spec round-trips through JSON and validates" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const spec = try parse(arena, "{\"seed\":7,\"mode\":\"prehash\",\"pre_hash\":\"shake_256\",\"message_bytes\":55,\"context_bytes\":255,\"faults\":[{\"point\":\"wots_chain\",\"position_permille\":999}]}");
    try std.testing.expectEqual(params.PreHash.shake_256, spec.pre_hash);
    try std.testing.expectEqual(1, spec.faults.len);
    const case = try materialize(&spec, arena);
    try std.testing.expectEqual(55, case.message.len);
    try std.testing.expectError(error.InvalidSpec, parse(arena, "{\"seed\":1,\"mode\":\"internal\",\"context_bytes\":1}"));
    try std.testing.expectError(error.InvalidSpec, parse(arena, "{\"seed\":1,\"context_bytes\":257}"));
}
