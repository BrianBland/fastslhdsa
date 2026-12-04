//! Fault runs against the key-cache build: one bit flipped at one hit while
//! building a two-layer SLH-DSA-SHA2-128f cache must fail the build
//! (FaultDetected or KeyInconsistent) or build exactly the clean cache, so a
//! fault while building never leaves a cached layer that signs a wrong root.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const fault = fastslhdsa.fault;
const simulation = @import("simulation.zig");
const case_mod = @import("case.zig");

const Scheme = fastslhdsa.slhdsa.SlhDsaSha2_128f;
/// Two layers, so the lower cached layer's trees have twins.
const Cached = Scheme.Scheduled(2);
/// Cache build fault runs draw their streams apart from the other fault runs.
const stream_base: u64 = 4 << 32;

pub const Stats = struct {
    runs: u64 = 0,
    detected: u64 = 0,
    identical: u64 = 0,
};

// Built once per process from fixed seeds: the clean cache and census.
var clean: Cached.Cache = undefined;
var faulted: Cached.Cache = undefined;
var census: ?fault.Report = null;
var key_pair: Scheme.KeyPair = undefined;

fn ensureClean() !*const fault.Report {
    if (census) |*report| return report;
    const sk_seed: Scheme.Seed = @splat(0x61);
    const sk_prf: Scheme.Seed = @splat(0x62);
    const pk_seed: Scheme.Seed = @splat(0x63);
    key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var serial: fastslhdsa.slhdsa.Serial = .{};
    fault.begin(null);
    const result = clean.build(&serial, &key_pair.secret_key);
    census = fault.end();
    try result;
    return &census.?;
}

pub fn run(sim: *simulation.Simulation, stats: *Stats, run_index: u64) !void {
    const report_clean = try ensureClean();
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(sim.seed, stream_base + run_index));
    const random = prng.random();
    var reached: [fault.point_count]fault.Point = undefined;
    var reached_count: usize = 0;
    for (report_clean.hits, 0..) |hits, index| {
        if (hits == 0) continue;
        reached[reached_count] = @fromBackingInt(@intCast(index));
        reached_count += 1;
    }
    if (reached_count == 0) return sim.violation("fault_points", "building a key cache reached no fault point", .{});
    const point = reached[random.uintLessThan(usize, reached_count)];
    const hits = report_clean.hits[@backingInt(point)];
    const plan: fault.Plan = .{ .point = point, .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
    var serial: fastslhdsa.slhdsa.Serial = .{};
    fault.begin(plan);
    const result = faulted.build(&serial, &key_pair.secret_key);
    const report = fault.end();
    try sim.expect(report.fired, "fault_plan", "cache build hit {d} of {s} not reached", .{ plan.occurrence, @tagName(point) });
    stats.runs += 1;
    if (result) |_| {
        const same = std.mem.eql(u8, std.mem.asBytes(&clean.trees), std.mem.asBytes(&faulted.trees)) and
            std.mem.eql(u8, std.mem.asBytes(&clean.signatures), std.mem.asBytes(&faulted.signatures));
        try sim.expect(same, "cache_build", "a fault at {s} hit {d} of {d} built a cache that differs from the clean one", .{ @tagName(point), plan.occurrence, hits });
        stats.identical += 1;
        try sim.note("cache_build:{s}:identical", .{@tagName(point)});
    } else |err| {
        try sim.expect(!faulted.built, "cache_build", "a failed build left the cache marked built", .{});
        stats.detected += 1;
        try sim.note("cache_build:{s}:{s}", .{ @tagName(point), @errorName(err) });
    }
    faulted.zeroize();
}
