//! Fault campaign: flip one bit at one planned inject() hit while signing and
//! check that verify-after-sign never releases a signature that differs from
//! the clean one unless that signature is itself valid under the reference.

const std = @import("std");
const assert = std.debug.assert;
const fault = @import("fastslhdsa").fault;
const params = @import("params.zig");
const case_mod = @import("case.zig");
const simulation = @import("simulation.zig");

comptime {
    assert(fault.enabled);
}

/// Fault runs draw their streams far from case streams.
const fault_stream_base: u64 = 1 << 32;

pub const Stats = struct {
    runs: u64 = 0,
    /// Verify-after-sign returned error.FaultDetected.
    rejected: u64 = 0,
    /// The flip did not change the signature.
    masked: u64 = 0,
    /// The signature changed but is still valid (e.g. a flipped randomizer).
    valid_other: u64 = 0,
    /// Released, valid and changed by a fault at a point other than the
    /// randomizer; a violation unless --allow-changed-valid.
    changed_valid: u64 = 0,
    /// Without verify-after-sign the faulted signature failed verification.
    unchecked_invalid: u64 = 0,
    per_point: [fault.point_count]u64 = @splat(0),
    /// Checked signings faulted at a hit of any pass (see runAnywhere).
    anywhere_runs: u64 = 0,
    anywhere_rejected: u64 = 0,
    anywhere_masked: u64 = 0,
};

const Outcome = enum { rejected, masked, valid_other };

/// The hook must flip exactly the planned bit of the planned hit; checked
/// before every campaign so a broken hook cannot pass as "all masked".
pub fn checkHook(sim: *simulation.Simulation) !void {
    var bytes: [params.n]u8 = @splat(0);
    const hit_planned = 2;
    const bit_planned = 8 * params.n + 9;
    fault.begin(.{ .point = .cache_entry, .occurrence = hit_planned, .bit = bit_planned });
    for (0..hit_planned + 2) |_| fault.inject(.cache_entry, &bytes);
    const report = fault.end();
    var expected: [params.n]u8 = @splat(0);
    expected[1] = 1 << 1;
    try sim.expect(report.fired, "fault_hook", "planned hit never fired", .{});
    try sim.expect(report.hits[@backingInt(fault.Point.cache_entry)] == hit_planned + 2, "fault_hook", "hit count wrong", .{});
    try sim.expect(std.mem.eql(u8, &bytes, &expected), "fault_hook", "planned bit not flipped exactly once", .{});
}

pub fn run(sim: *simulation.Simulation, stats: *Stats, subject: anytype, arena: std.mem.Allocator, fault_index: u64) !void {
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(sim.seed, fault_stream_base + fault_index));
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
    var clean: [params.signature_bytes]u8 = undefined;
    fault.begin(null);
    try subject.sign(&request, &clean);
    const census = fault.end();
    const plan = choosePlan(random, &census) orelse {
        try sim.violation("fault_points", "signing reached no fault point; the core calls no fault.inject", .{});
        return;
    };
    stats.runs += 1;
    stats.per_point[@backingInt(plan.point)] += 1;

    var unchecked: [params.signature_bytes]u8 = undefined;
    fault.begin(plan);
    try subject.sign(&request, &unchecked);
    const unchecked_report = fault.end();
    try sim.expect(unchecked_report.fired, "fault_plan", "planned hit {d} of {s} not reached on a repeat run", .{ plan.occurrence, @tagName(plan.point) });
    const unchecked_valid = try isValid(sim, subject, &request, &key_pair.public_key, &unchecked);
    const unchecked_masked = std.mem.eql(u8, &unchecked, &clean);
    if (!unchecked_masked and !unchecked_valid) stats.unchecked_invalid += 1;

    var checked: [params.signature_bytes]u8 = undefined;
    fault.begin(plan);
    const checked_result = subject.signChecked(&request, &checked);
    _ = fault.end();
    const outcome: Outcome = if (checked_result) |_| outcome: {
        if (std.mem.eql(u8, &checked, &clean)) break :outcome .masked;
        const valid = try isValid(sim, subject, &request, &key_pair.public_key, &checked);
        try sim.expect(valid, "fault_release", "verify-after-sign released an invalid signature (fault at {s} hit {d} of {d} bit {d})", .{ @tagName(plan.point), plan.occurrence, census.hits[@backingInt(plan.point)], plan.bit });
        // Only a flipped randomizer may change a released signature.
        if (plan.point != .randomizer) {
            stats.changed_valid += 1;
            if (!sim.allow_changed_valid) {
                try sim.violation("fault_release", "verify-after-sign released a changed signature (fault at {s} hit {d} of {d} bit {d})", .{ @tagName(plan.point), plan.occurrence, census.hits[@backingInt(plan.point)], plan.bit });
            }
        }
        break :outcome .valid_other;
    } else |err| switch (err) {
        error.FaultDetected => .rejected,
        else => return err,
    };
    switch (outcome) {
        .rejected => stats.rejected += 1,
        .masked => stats.masked += 1,
        .valid_other => stats.valid_other += 1,
    }
    try runAnywhere(sim, stats, subject, random, &request, &key_pair.public_key, &clean, plan.point);
    if (sim.verbose) {
        try sim.out.print("fault seed={d} run={d} point={s} hit={d}/{d} bit={d} unchecked={s} checked={s}\n", .{
            sim.seed,                                                                              fault_index,                          @tagName(plan.point),
            plan.occurrence,                                                                       census.hits[@backingInt(plan.point)], plan.bit,
            if (unchecked_masked) "masked" else if (unchecked_valid) "valid_other" else "invalid", @tagName(outcome),
        });
    }
}

/// Flips one bit at a hit drawn from a clean checked signing, so the fault
/// can land in any pass verify-after-sign makes (a second signing, the
/// verification), not only the first signing.
fn runAnywhere(
    sim: *simulation.Simulation,
    stats: *Stats,
    subject: anytype,
    random: std.Random,
    request: *const params.SignRequest,
    public_key: *const [params.public_key_bytes]u8,
    clean: *const [params.signature_bytes]u8,
    point: fault.Point,
) !void {
    var signature: [params.signature_bytes]u8 = undefined;
    fault.begin(null);
    try subject.signChecked(request, &signature);
    const census = fault.end();
    try sim.expect(std.mem.eql(u8, &signature, clean), "determinism", "verify-after-sign changed the clean signature", .{});
    const hits = census.hits[@backingInt(point)];
    assert(hits > 0);
    const plan: fault.Plan = .{ .point = point, .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
    fault.begin(plan);
    const result = subject.signChecked(request, &signature);
    const report = fault.end();
    try sim.expect(report.fired, "fault_plan", "planned checked hit {d} of {s} not reached", .{ plan.occurrence, @tagName(plan.point) });
    stats.anywhere_runs += 1;
    if (result) |_| {
        if (std.mem.eql(u8, &signature, clean)) {
            stats.anywhere_masked += 1;
            return;
        }
        const valid = try isValid(sim, subject, request, public_key, &signature);
        try sim.expect(valid, "fault_release", "verify-after-sign released an invalid signature (fault at {s} checked hit {d} of {d})", .{ @tagName(point), plan.occurrence, hits });
        if (point != .randomizer) {
            stats.changed_valid += 1;
            if (!sim.allow_changed_valid) {
                try sim.violation("fault_release", "verify-after-sign released a changed signature (fault at {s} checked hit {d} of {d})", .{ @tagName(point), plan.occurrence, hits });
            }
        }
    } else |err| switch (err) {
        error.FaultDetected => stats.anywhere_rejected += 1,
        else => return err,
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
    const reference_valid = try reference.verify(&verify_request);
    try sim.expect(subject_valid == reference_valid, "fault_verify", "subject and reference disagree on a faulted signature ({} vs {})", .{ subject_valid, reference_valid });
    return subject_valid and reference_valid;
}

/// Picks uniformly among the points signing reached, then a hit of that
/// point and a bit uniformly, so rare points get faults as often as chains.
fn choosePlan(random: std.Random, census: *const fault.Report) ?fault.Plan {
    var reached: [fault.point_count]fault.Point = undefined;
    var reached_count: usize = 0;
    for (census.hits, 0..) |hits, index| {
        if (hits == 0) continue;
        reached[reached_count] = @fromBackingInt(@intCast(index));
        reached_count += 1;
    }
    if (reached_count == 0) return null;
    const point = reached[random.uintLessThan(usize, reached_count)];
    const hits = census.hits[@backingInt(point)];
    assert(hits > 0);
    return .{ .point = point, .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
}
