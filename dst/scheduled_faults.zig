//! Fault runs against job-decomposed signing: one bit flipped at one hit of
//! a serial, seeded-order signing with redundant roots, with and without a
//! cached top layer. A released signature must be the clean one, or valid
//! and changed only by a flipped randomizer; anything else must be
//! FaultDetected or CacheMismatch, and a flipped cache entry CacheMismatch.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("fastslhdsa").fault;
const params = @import("params.zig");
const case_mod = @import("case.zig");
const simulation = @import("simulation.zig");

/// Scheduled fault runs draw their streams apart from case and fault streams.
const stream_base: u64 = 2 << 32;

pub const Stats = struct {
    runs: u64 = 0,
    fault_detected: u64 = 0,
    cache_mismatch: u64 = 0,
    masked: u64 = 0,
    valid_other: u64 = 0,
    cache_entry_runs: u64 = 0,
};

pub fn run(sim: *simulation.Simulation, stats: *Stats, subject: anytype, arena: std.mem.Allocator, run_index: u64) !void {
    const Subject = @TypeOf(subject);
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(sim.seed, stream_base + run_index));
    const random = prng.random();
    const case = try case_mod.generate(random, arena);
    const key_pair = try subject.keygen(&case.seeds);
    const request: params.SignRequest = .{
        .mode = case.mode,
        .pre_hash = case.pre_hash,
        .secret_key = &key_pair.secret_key,
        .message = case.message,
        .context = case.context,
        .opt_rand = case.optRand(),
    };
    const target = Subject.fault_targets[run_index % Subject.fault_targets.len];
    try subject.ensureCache(&key_pair.secret_key);

    var clean: [params.signature_bytes]u8 = undefined;
    try subject.sign(&request, &clean);
    var signature: [params.signature_bytes]u8 = undefined;
    fault.begin(null);
    const census_result = subject.signScheduledFaultable(target, &request, &signature);
    const census = fault.end();
    try census_result;
    try sim.expect(std.mem.eql(u8, &signature, &clean), "determinism", "scheduled {s} signing differs from sequential signing", .{@tagName(target)});
    const prefer_cache = target == .cached_checked and random.boolean();
    const plan = choosePlan(random, &census, prefer_cache) orelse {
        try sim.violation("fault_points", "scheduled signing reached no fault point", .{});
        return;
    };

    fault.begin(plan);
    const result = subject.signScheduledFaultable(target, &request, &signature);
    const report = fault.end();
    try sim.expect(report.fired, "fault_plan", "scheduled hit {d} of {s} not reached on a repeat run", .{ plan.occurrence, @tagName(plan.point) });
    stats.runs += 1;
    if (plan.point == .cache_entry) stats.cache_entry_runs += 1;
    const hits = census.hits[@backingInt(plan.point)];
    if (result) |_| {
        if (std.mem.eql(u8, &signature, &clean)) {
            stats.masked += 1;
        } else {
            const valid = try isValid(sim, subject, &request, &key_pair.public_key, &signature);
            try sim.expect(valid and plan.point == .randomizer, "fault_release", "scheduled {s} signing released a changed signature (fault at {s} hit {d} of {d} bit {d}, valid={})", .{ @tagName(target), @tagName(plan.point), plan.occurrence, hits, plan.bit, valid });
            stats.valid_other += 1;
        }
    } else |err| switch (err) {
        error.FaultDetected => stats.fault_detected += 1,
        error.CacheMismatch => stats.cache_mismatch += 1,
        else => return err,
    }
    // A corrupted cached value is caught by the cache check itself, before
    // the generic verification would call it FaultDetected.
    if (plan.point == .cache_entry and report.fired) {
        const caught_by_cache = if (result) |_| false else |err| err == error.CacheMismatch;
        const masked = if (result) |_| std.mem.eql(u8, &signature, &clean) else |_| false;
        try sim.expect(caught_by_cache or masked, "fault_cache", "cache_entry flip (hit {d} of {d}) not reported as CacheMismatch", .{ plan.occurrence, hits });
    }
    if (sim.verbose) {
        try sim.out.print("scheduled-fault seed={d} run={d} target={s} point={s} hit={d}/{d} bit={d} result={s}\n", .{
            sim.seed,        run_index, @tagName(target), @tagName(plan.point),
            plan.occurrence, hits,      plan.bit,         if (result) |_| "released" else |err| @errorName(err),
        });
    }
}

/// Valid means both the subject and the reference (when present) accept it.
fn isValid(sim: *simulation.Simulation, subject: anytype, request: *const params.SignRequest, public_key: *const [params.public_key_bytes]u8, signature: *const [params.signature_bytes]u8) !bool {
    const verify_request: params.VerifyRequest = .{
        .mode = request.mode,
        .pre_hash = request.pre_hash,
        .public_key = public_key,
        .message = request.message,
        .context = request.context,
        .signature = signature,
    };
    const subject_valid = try subject.verify(&verify_request);
    const reference = sim.reference orelse return subject_valid;
    return subject_valid and try reference.verify(&verify_request);
}

/// A reached point uniformly (cache_entry when preferred and reached), then
/// one of its hits and a bit uniformly.
fn choosePlan(random: std.Random, census: *const fault.Report, prefer_cache: bool) ?fault.Plan {
    var reached: [fault.point_count]fault.Point = undefined;
    var reached_count: usize = 0;
    for (census.hits, 0..) |hits, index| {
        if (hits == 0) continue;
        reached[reached_count] = @fromBackingInt(@intCast(index));
        reached_count += 1;
    }
    if (reached_count == 0) return null;
    const cache_hits = census.hits[@backingInt(fault.Point.cache_entry)];
    const point = if (prefer_cache and cache_hits > 0) fault.Point.cache_entry else reached[random.uintLessThan(usize, reached_count)];
    const hits = census.hits[@backingInt(point)];
    assert(hits > 0);
    return .{ .point = point, .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
}
