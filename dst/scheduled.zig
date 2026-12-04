//! Job-decomposed signing (Scheduled, Pool, KeyCache) against sequential
//! signing of the same request: any thread count, job order, shape, cache
//! tier and redundancy must give the same bytes (parallel_determinism,
//! cache_equivalence); a corrupted cache entry gives CacheMismatch with a
//! zeroed signature or the same bytes, and never a changed signature that
//! verifies (cache_corruption); a fault during hardened scheduled signing
//! releases the clean bytes or an error (fault_release). unhardened runs the
//! same on the bench-only path without self-checks.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const fault = fastslhdsa.fault;
const params = @import("params.zig");
const simulation = @import("simulation.zig");

const Scheme = fastslhdsa.SlhDsaSha2_128s;
pub const threads_max = 8;
const Pool = fastslhdsa.slhdsa.Pool(threads_max - 1);
pub const cache_layers_max = 2;
/// Keys whose caches the process keeps: cache specs draw their key from
/// this pool so a cache is built once per process, not per spec.
pub const keys_max = 2;
pub const permille = 1000;

/// A finer split than the default: more, smaller jobs.
const fine_shape: fastslhdsa.slhdsa.ScheduleShape = .{ .xmss_subtree_height_max = 2, .fors_subtree_height_max = 4 };

pub const Shape = enum { default, fine };
pub const CorruptTarget = enum { random, auth_path, root, wots_signature };

pub const Corruption = struct {
    target: CorruptTarget = .random,
    position_permille: u32 = 0,
    bit: u32 = 0,
};

pub const FaultSpec = struct {
    point: fault.Point,
    position_permille: u32 = 0,
    bit: u32 = 0,
    /// Counts the hit from the last one instead (0 is the last hit): the
    /// per-layer WOTS+ signatures make up far less than 0.1% of chain hits.
    from_end: ?u32 = null,
};

pub const Spec = struct {
    threads: u32 = 1,
    order_seed: ?u64 = null,
    shape: Shape = .default,
    /// Sign on the bench-only path without self-checks.
    unhardened: bool = false,
    cache_layers: u32 = 0,
    key: u32 = 0,
    corrupt: ?Corruption = null,
    fault: ?FaultSpec = null,
};

pub fn validate(spec: *const Spec) error{InvalidSpec}!void {
    if (spec.threads < 1 or spec.threads > threads_max) return error.InvalidSpec;
    if (spec.cache_layers > cache_layers_max) return error.InvalidSpec;
    if (spec.key >= keys_max) return error.InvalidSpec;
    if (spec.shape == .fine and spec.cache_layers != 0) return error.InvalidSpec;
    if (spec.corrupt != null and spec.cache_layers == 0) return error.InvalidSpec;
    if (spec.corrupt) |corrupt| if (corrupt.position_permille >= permille) return error.InvalidSpec;
    if (spec.fault) |fault_spec| if (fault_spec.position_permille >= permille) return error.InvalidSpec;
}

/// Seeds of key index key of the cache key pool.
pub fn keySeeds(key: u32) params.Seeds {
    var prng = std.Random.DefaultPrng.init(0x5c4ed_0000 + @as(u64, key));
    var seeds: params.Seeds = undefined;
    prng.random().bytes(&seeds.sk_seed);
    prng.random().bytes(&seeds.sk_prf);
    prng.random().bytes(&seeds.pk_seed);
    return seeds;
}

// The pool must not move after init, and schedule states and caches are
// large: all live in static storage, one simulation thread drives them.
var pool: Pool = undefined;
var states: struct {
    plain: Scheme.Scheduled(0).State = .init,
    fine: Scheme.ScheduledShaped(0, fine_shape).State = .init,
    one: Scheme.Scheduled(1).State = .init,
    two: Scheme.Scheduled(2).State = .init,
} = .{};
var caches_one: [keys_max]?*Scheme.Scheduled(1).Cache = @splat(null);
var caches_two: [keys_max]?*Scheme.Scheduled(2).Cache = @splat(null);

pub fn run(sim: *simulation.Simulation, spec: *const Spec, request: *const params.SignRequest, public_key: *const [params.public_key_bytes]u8, clean: *const [params.signature_bytes]u8) !void {
    try sim.note("scheduled:threads{d}", .{spec.threads});
    try sim.note("scheduled:cache{d}", .{spec.cache_layers});
    try sim.note("scheduled:order:{s}", .{if (spec.order_seed == null) "natural" else "permuted"});
    try sim.note("scheduled:shape:{s}", .{@tagName(spec.shape)});
    try sim.note("scheduled:{s}", .{if (spec.unhardened) "unhardened" else "hardened"});
    if (spec.threads == 1) {
        var serial: fastslhdsa.slhdsa.Serial = .{};
        return dispatch(sim, spec, &serial, request, public_key, clean);
    }
    try pool.init(sim.io.?, spec.threads - 1);
    defer pool.deinit();
    assert(pool.threadCount() == spec.threads);
    return dispatch(sim, spec, &pool, request, public_key, clean);
}

fn dispatch(sim: *simulation.Simulation, spec: *const Spec, runner: anytype, request: *const params.SignRequest, public_key: *const [params.public_key_bytes]u8, clean: *const [params.signature_bytes]u8) !void {
    switch (spec.cache_layers) {
        0 => switch (spec.shape) {
            .default => try runTier(0, Scheme.Scheduled(0), &states.plain, {}, sim, spec, runner, request, public_key, clean),
            .fine => try runTier(0, Scheme.ScheduledShaped(0, fine_shape), &states.fine, {}, sim, spec, runner, request, public_key, clean),
        },
        1 => try runTier(1, Scheme.Scheduled(1), &states.one, try cacheFor(1, &caches_one, spec.key, runner, request.secret_key), sim, spec, runner, request, public_key, clean),
        2 => try runTier(2, Scheme.Scheduled(2), &states.two, try cacheFor(2, &caches_two, spec.key, runner, request.secret_key), sim, spec, runner, request, public_key, clean),
        else => unreachable,
    }
}

fn cacheFor(comptime layers: u32, caches: *[keys_max]?*Scheme.Scheduled(layers).Cache, key: u32, runner: anytype, secret_key: *const [params.secret_key_bytes]u8) !*Scheme.Scheduled(layers).Cache {
    if (caches[key]) |cache| {
        // Cache specs take their key from the pool, so the key matches.
        assert(std.mem.eql(u8, &cache.pk_root, secret_key[3 * params.n ..]));
        return cache;
    }
    const cache = try std.heap.page_allocator.create(Scheme.Scheduled(layers).Cache);
    // The hardened build is the library subject's (library.zig); here the
    // cache only needs to be right, so the twin trees are skipped.
    try cache.buildMode(runner, secret_key, .unhardened);
    caches[key] = cache;
    return cache;
}

/// How a spec signs: its job order and whether self-checks run.
const Options = struct { order_seed: ?u64, unhardened: bool };

fn sign(comptime Scheduled: type, runner: anytype, state: *Scheduled.State, cache: Scheduled.CachePointer, request: *const params.SignRequest, options: Options, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.ScheduledSignError!void {
    state.order_seed = options.order_seed;
    if (options.unhardened) return signWith(Scheduled.Unhardened, runner, state, cache, request, signature);
    return signWith(Scheduled, runner, state, cache, request, signature);
}

fn signWith(comptime Sign: type, runner: anytype, state: anytype, cache: anytype, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.ScheduledSignError!void {
    return switch (request.mode) {
        .pure => Sign.sign(runner, state, cache, request.secret_key, request.message, request.context, request.opt_rand, signature),
        .prehash => Sign.signPrehash(runner, state, cache, request.secret_key, request.message, request.context, libraryPreHash(request.pre_hash), request.opt_rand, signature),
        .internal => Sign.signInternal(runner, state, cache, request.message, request.secret_key, request.opt_rand, signature),
    };
}

fn libraryPreHash(pre_hash: params.PreHash) fastslhdsa.PreHash {
    return switch (pre_hash) {
        inline else => |tag| @field(fastslhdsa.PreHash, @tagName(tag)),
    };
}

fn runTier(
    comptime layers: u32,
    comptime Scheduled: type,
    state: *Scheduled.State,
    cache: Scheduled.CachePointer,
    sim: *simulation.Simulation,
    spec: *const Spec,
    runner: anytype,
    request: *const params.SignRequest,
    public_key: *const [params.public_key_bytes]u8,
    clean: *const [params.signature_bytes]u8,
) !void {
    const options: Options = .{ .order_seed = spec.order_seed, .unhardened = spec.unhardened };
    var signature: [params.signature_bytes]u8 = undefined;
    sign(Scheduled, runner, state, cache, request, options, &signature) catch |err| {
        try sim.violation(if (layers == 0) "parallel_determinism" else "cache_equivalence", "clean scheduled signing ({d} threads, {d}-layer cache) failed with {s}", .{ spec.threads, layers, @errorName(err) });
        return;
    };
    const first_difference = std.mem.indexOfDiff(u8, &signature, clean);
    if (layers == 0) {
        try sim.expect(first_difference == null, "parallel_determinism", "{d} threads, order {?d}, shape {s} signed different bytes from byte {?d}", .{ spec.threads, spec.order_seed, @tagName(spec.shape), first_difference });
    } else {
        try sim.expect(first_difference == null, "cache_equivalence", "{d}-layer cache, {d} threads signed different bytes from byte {?d}", .{ layers, spec.threads, first_difference });
    }
    if (spec.corrupt) |corruption| {
        // The simulation owns the cache and corrupts it on purpose.
        if (layers > 0) try checkCorruption(layers, Scheduled, state, @constCast(cache), sim, spec, corruption, runner, request, public_key, clean, options);
    }
    if (spec.fault) |fault_spec| try checkFault(Scheduled, state, cache, sim, spec, fault_spec, runner, request, public_key, clean, options);
}

/// Flips one bit of the cache, signs, and restores the bit.
fn checkCorruption(
    comptime layers: u32,
    comptime Scheduled: type,
    state: *Scheduled.State,
    cache: *Scheme.Scheduled(layers).Cache,
    sim: *simulation.Simulation,
    spec: *const Spec,
    corruption: Corruption,
    runner: anytype,
    request: *const params.SignRequest,
    public_key: *const [params.public_key_bytes]u8,
    clean: *const [params.signature_bytes]u8,
    options: Options,
) !void {
    const trees = std.mem.asBytes(&cache.trees);
    const signatures = std.mem.asBytes(&cache.signatures);
    const target = locate(layers, corruption, trees, signatures, clean) orelse {
        try sim.note("cache_corrupt:{s}:not_found", .{@tagName(corruption.target)});
        return;
    };
    const bit = corruption.bit % (params.n * 8);
    target[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    defer target[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    var signature: [params.signature_bytes]u8 = @splat(0xa5);
    const result = sign(Scheduled, runner, state, cache, request, options, &signature);
    const label = @tagName(corruption.target);
    if (result) |_| {
        if (std.mem.eql(u8, &signature, clean)) {
            try sim.note("cache_corrupt:{s}:unhardened{}:identical", .{ label, spec.unhardened });
            return;
        }
        const valid = try verifies(request, public_key, &signature);
        try sim.note("cache_corrupt:{s}:unhardened{}:{s}", .{ label, spec.unhardened, if (valid) "changed_valid" else "changed_invalid" });
        try sim.expect(!valid, "cache_corruption", "a corrupted {s} entry released a changed signature that verifies (a WOTS+ key signed a second value)", .{label});
        try sim.expect(spec.unhardened, "cache_corruption", "hardened signing released a changed signature for a corrupted {s} entry", .{label});
    } else |err| {
        try sim.note("cache_corrupt:{s}:unhardened{}:{s}", .{ label, spec.unhardened, @errorName(err) });
        try sim.expect(err == error.CacheMismatch or err == error.FaultDetected, "cache_corruption", "a corrupted {s} entry failed with {s}", .{ label, @errorName(err) });
        try sim.expect(std.mem.allEqual(u8, &signature, 0), "cache_corruption", "a failed signing left signature bytes (corrupted {s})", .{label});
    }
}

/// The n bytes of the cache a corruption targets: a node anywhere, a node
/// of this signature's cached authentication path, the root of a tree on
/// its path, or one chain of a cached WOTS+ signature it copies.
fn locate(comptime layers: u32, corruption: Corruption, trees: []u8, signatures: []u8, clean: *const [params.signature_bytes]u8) ?[]u8 {
    const layer_start = params.n + params.fors_signature_bytes;
    const fresh_layers = params.layers - layers;
    const Cache = Scheme.Scheduled(layers).Cache;
    const tree_bytes = @sizeOf(Cache.Tree);
    const cached_layer = fresh_layers + corruption.position_permille * layers / permille;
    const layer_signature = clean[layer_start + cached_layer * params.layer_signature_bytes ..][0..params.layer_signature_bytes];
    switch (corruption.target) {
        .random => {
            const node = corruption.position_permille * (trees.len / params.n) / permille;
            return trees[node * params.n ..][0..params.n];
        },
        .auth_path, .root => {
            const auth = layer_signature[params.wots_chains * params.n ..];
            // Caches may store nodes only from some height up and recompute below it.
            const lowest = if (@hasDecl(Cache, "lowest_stored_height")) Cache.lowest_stored_height else 0;
            const level = lowest + corruption.position_permille % (params.layer_height - lowest);
            const node = findNode(trees, auth[level * params.n ..][0..params.n]) orelse return null;
            if (corruption.target == .auth_path) return trees[node..][0..params.n];
            const tree_start = node / tree_bytes * tree_bytes;
            return trees[tree_start + tree_bytes - params.n ..][0..params.n];
        },
        .wots_signature => {
            // Cached WOTS+ signatures exist only above the lowest cached layer.
            if (layers < 2 or signatures.len == 0) return null;
            const wots_layer = fresh_layers + 1 + corruption.position_permille * (layers - 1) / permille;
            const wots = clean[layer_start + wots_layer * params.layer_signature_bytes ..][0 .. params.wots_chains * params.n];
            const start = std.mem.indexOf(u8, signatures, wots) orelse return null;
            const chain = corruption.position_permille % params.wots_chains;
            return signatures[start + chain * params.n ..][0..params.n];
        },
    }
}

fn findNode(trees: []const u8, node: *const [params.n]u8) ?usize {
    var offset: usize = 0;
    while (offset + params.n <= trees.len) : (offset += params.n) {
        if (std.mem.eql(u8, trees[offset..][0..params.n], node)) return offset;
    }
    return null;
}

/// One bit flipped at a hit of a scheduled signing. Hardened, the release
/// must be the clean bytes or an error; unhardened, a cache_entry fault must
/// never release a changed signature that verifies.
fn checkFault(
    comptime Scheduled: type,
    state: *Scheduled.State,
    cache: Scheduled.CachePointer,
    sim: *simulation.Simulation,
    spec: *const Spec,
    fault_spec: FaultSpec,
    runner: anytype,
    request: *const params.SignRequest,
    public_key: *const [params.public_key_bytes]u8,
    clean: *const [params.signature_bytes]u8,
    options: Options,
) !void {
    var signature: [params.signature_bytes]u8 = undefined;
    fault.begin(null);
    const census_result = sign(Scheduled, runner, state, cache, request, options, &signature);
    const census = fault.end();
    try census_result;
    var point = fault_spec.point;
    if (census.hits[@backingInt(point)] == 0) {
        try sim.note("scheduled_fault:unreached:{s}", .{@tagName(point)});
        point = .wots_chain;
    }
    const hits = census.hits[@backingInt(point)];
    assert(hits > 0);
    const occurrence = if (fault_spec.from_end) |back| hits - 1 - @min(back, hits - 1) else hits * fault_spec.position_permille / permille;
    const plan: fault.Plan = .{ .point = point, .occurrence = occurrence, .bit = fault_spec.bit };
    @memset(&signature, 0xa5);
    fault.begin(plan);
    const result = sign(Scheduled, runner, state, cache, request, options, &signature);
    const report = fault.end();
    try sim.expect(report.fired, "fault_plan", "scheduled hit {d} of {s} not reached", .{ plan.occurrence, @tagName(point) });
    const hardened = !spec.unhardened;
    const label = @tagName(point);
    if (result) |_| {
        if (std.mem.eql(u8, &signature, clean)) {
            try sim.note("scheduled_fault:{s}:hardened{}:masked", .{ label, hardened });
            return;
        }
        const valid = try verifies(request, public_key, &signature);
        try sim.note("scheduled_fault:{s}:hardened{}:{s}", .{ label, hardened, if (valid) "valid_other" else "invalid" });
        try sim.expect(!hardened, "fault_release", "hardened scheduled signing released a changed signature (fault at {s} hit {d} of {d}, {d} threads)", .{ label, plan.occurrence, hits, spec.threads });
        try sim.expect(!(valid and point == .cache_entry), "cache_corruption", "a fault reading the cache released a changed signature that verifies", .{});
    } else |err| {
        try sim.note("scheduled_fault:{s}:hardened{}:{s}", .{ label, hardened, @errorName(err) });
        try sim.expect(err == error.FaultDetected or err == error.CacheMismatch, "fault_release", "scheduled signing failed with {s} under a fault", .{@errorName(err)});
    }
}

const seed_stream_base: u64 = 3 << 32;
/// Fewer than the chain hits of one per-layer WOTS+ signature.
const seed_fault_from_end_max = 200;

/// The seed mode's scheduled case: a short message signed with a seed-drawn
/// thread count and job order, then with a cached top layer whose
/// authentication path gets one flipped bit, then serially hardened with a
/// fault in one of the last WOTS+ chain hits (the final verification, or
/// the per-layer WOTS+ signatures after the root comparison).
pub fn runSeed(sim: *simulation.Simulation, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed +% seed_stream_base);
    const random = prng.random();
    const key = random.uintLessThan(u32, keys_max);
    const seeds = keySeeds(key);
    const key_pair = Scheme.keyGenInternal(&seeds.sk_seed, &seeds.sk_prf, &seeds.pk_seed);
    var message: [64]u8 = undefined;
    random.bytes(&message);
    var context: [8]u8 = undefined;
    random.bytes(&context);
    const request: params.SignRequest = .{
        .mode = .pure,
        .secret_key = &key_pair.secret_key,
        .message = message[0 .. 1 + random.uintLessThan(usize, message.len)],
        .context = &context,
        .opt_rand = null,
    };
    var clean: [params.signature_bytes]u8 = undefined;
    try Scheme.sign(request.secret_key, request.message, request.context, null, &clean);
    sim.stats.cases += 1;
    const specs = [_]Spec{
        .{ .threads = 1 + random.uintLessThan(u32, threads_max), .order_seed = random.int(u64) },
        .{ .threads = 2, .cache_layers = 1, .key = key, .corrupt = .{ .target = .auth_path, .position_permille = random.uintLessThan(u32, permille), .bit = random.int(u32) } },
        .{ .threads = 1, .fault = .{ .point = .wots_chain, .from_end = random.uintLessThan(u32, seed_fault_from_end_max), .bit = random.int(u32) } },
    };
    for (&specs) |*spec| try run(sim, spec, &request, &key_pair.public_key, &clean);
}

fn verifies(request: *const params.SignRequest, public_key: *const [params.public_key_bytes]u8, signature: *const [params.signature_bytes]u8) !bool {
    return switch (request.mode) {
        .pure => Scheme.verify(public_key, request.message, request.context, signature),
        .prehash => Scheme.verifyPrehash(public_key, request.message, request.context, libraryPreHash(request.pre_hash), signature),
        .internal => Scheme.verifyInternal(request.message, signature, public_key),
    };
}
