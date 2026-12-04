//! Fault injection against every public signing entry point: one bit flipped
//! at one hit of any fault point never releases a signature other than the
//! clean one. Runs where fault injection is compiled in (the simulation's
//! library instance, zig build test); skipped in the plain library build.

const std = @import("std");
const fault = @import("../fault.zig");
const params = @import("params.zig");
const slhdsa = @import("slhdsa.zig");
const pool_mod = @import("pool.zig");

const testing = std.testing;
const Scheme = slhdsa.SlhDsa(params.sha2_128f);
const Fresh = Scheme.Scheduled(0);
const Cached = Scheme.Scheduled(2);
const message = "hardened signing";
const context_string = "ctx";
/// Flips per reached fault point and entry point.
const flips_per_point = 3;
const pool_workers = 3;

const Runner = enum { sequential, scheduled_serial, scheduled_pool, cached_serial };
const Interface = enum { pure, prehash, internal };

const Entry = struct { runner: Runner, interface: Interface, hedged: bool };

const Fixture = struct {
    key_pair: Scheme.KeyPair,
    serial: pool_mod.Serial = .{},
    pool: *pool_mod.Pool(pool_workers),
    fresh: Fresh.State = .init,
    cached: Cached.State = .init,
    cache: *Cached.Cache,
    order_seed: ?u64 = null,

    fn sign(self: *Fixture, entry: Entry, signature: *Scheme.Signature) slhdsa.ScheduledSignError!void {
        const opt_rand: Scheme.Seed = @splat(0x5a);
        const rand: ?*const Scheme.Seed = if (entry.hedged) &opt_rand else null;
        const secret_key = &self.key_pair.secret_key;
        self.fresh.order_seed = self.order_seed;
        self.cached.order_seed = self.order_seed;
        return switch (entry.runner) {
            .sequential => switch (entry.interface) {
                .pure => Scheme.sign(secret_key, message, context_string, rand, signature),
                .prehash => Scheme.signPrehash(secret_key, message, context_string, .sha2_256, rand, signature),
                .internal => Scheme.signInternal(message, secret_key, rand, signature),
            },
            .scheduled_serial => scheduled(Fresh, &self.serial, &self.fresh, {}, entry.interface, secret_key, rand, signature),
            .scheduled_pool => scheduled(Fresh, self.pool, &self.fresh, {}, entry.interface, secret_key, rand, signature),
            .cached_serial => scheduled(Cached, &self.serial, &self.cached, self.cache, entry.interface, secret_key, rand, signature),
        };
    }

    fn scheduled(comptime Scheduled: type, runner: anytype, state: *Scheduled.State, cache: Scheduled.CachePointer, interface: Interface, secret_key: *const Scheme.SecretKey, rand: ?*const Scheme.Seed, signature: *Scheme.Signature) slhdsa.ScheduledSignError!void {
        return switch (interface) {
            .pure => Scheduled.sign(runner, state, cache, secret_key, message, context_string, rand, signature),
            .prehash => Scheduled.signPrehash(runner, state, cache, secret_key, message, context_string, .sha2_256, rand, signature),
            .internal => Scheduled.signInternal(runner, state, cache, message, secret_key, rand, signature),
        };
    }
};

/// Signs entry clean (counting hits), then once per planned flip; each
/// release must be the clean bytes, each failure a typed error with a
/// zeroed signature.
fn expectFlipsCaught(fixture: *Fixture, entry: Entry, random: std.Random) !u64 {
    var clean: Scheme.Signature = undefined;
    fault.begin(null);
    const clean_result = fixture.sign(entry, &clean);
    const census = fault.end();
    try clean_result;
    var flips: u64 = 0;
    for (census.hits, 0..) |hits, point_index| {
        if (hits == 0) continue;
        for (0..flips_per_point) |_| {
            const plan: fault.Plan = .{ .point = @fromBackingInt(@intCast(point_index)), .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
            var signature: Scheme.Signature = @splat(0xa5);
            fault.begin(plan);
            const result = fixture.sign(entry, &signature);
            const report = fault.end();
            try testing.expect(report.fired);
            flips += 1;
            if (result) |_| {
                try testing.expectEqualSlices(u8, &clean, &signature);
            } else |err| {
                try testing.expect(err == error.FaultDetected or err == error.CacheMismatch);
                try testing.expect(std.mem.allEqual(u8, &signature, 0));
            }
        }
    }
    return flips;
}

test "no single flipped bit at any fault point releases a changed signature from any signing entry point" {
    if (!fault.enabled) return error.SkipZigTest;
    const sk_seed: Scheme.Seed = @splat(0x41);
    const sk_prf: Scheme.Seed = @splat(0x42);
    const pk_seed: Scheme.Seed = @splat(0x43);
    var pool: pool_mod.Pool(pool_workers) = undefined;
    try pool.init(testing.io, pool_workers);
    defer pool.deinit();
    const cache = try testing.allocator.create(Cached.Cache);
    defer testing.allocator.destroy(cache);
    var fixture: Fixture = .{ .key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed), .pool = &pool, .cache = cache };
    try cache.build(&fixture.serial, &fixture.key_pair.secret_key);
    defer cache.zeroize();
    var prng = std.Random.DefaultPrng.init(0x4a7d);
    var flips: u64 = 0;
    var entry_index: u32 = 0;
    for (std.enums.values(Runner)) |runner| {
        for (std.enums.values(Interface)) |interface| {
            entry_index += 1;
            const entry: Entry = .{ .runner = runner, .interface = interface, .hedged = entry_index % 2 == 0 };
            fixture.order_seed = if (entry_index % 3 == 0) prng.random().int(u64) else null;
            flips += try expectFlipsCaught(&fixture, entry, prng.random());
        }
    }
    try testing.expect(flips >= std.enums.values(Runner).len * std.enums.values(Interface).len * flips_per_point);
}

test "a flipped bit while building a key cache fails the build or builds the clean cache" {
    if (!fault.enabled) return error.SkipZigTest;
    const sk_seed: Scheme.Seed = @splat(0x51);
    const sk_prf: Scheme.Seed = @splat(0x52);
    const pk_seed: Scheme.Seed = @splat(0x53);
    const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var serial: pool_mod.Serial = .{};
    const caches = try testing.allocator.alloc(Cached.Cache, 2);
    defer testing.allocator.free(caches);
    const clean = &caches[0];
    const faulted = &caches[1];
    fault.begin(null);
    const clean_result = clean.build(&serial, &key_pair.secret_key);
    const census = fault.end();
    try clean_result;
    defer clean.zeroize();
    var prng = std.Random.DefaultPrng.init(0xcac4e);
    const random = prng.random();
    for (census.hits, 0..) |hits, point_index| {
        if (hits == 0) continue;
        for (0..flips_per_point) |_| {
            const plan: fault.Plan = .{ .point = @fromBackingInt(@intCast(point_index)), .occurrence = random.uintLessThan(u64, hits), .bit = random.int(u32) };
            fault.begin(plan);
            const result = faulted.build(&serial, &key_pair.secret_key);
            const report = fault.end();
            try testing.expect(report.fired);
            if (result) |_| {
                try testing.expectEqualSlices(u8, std.mem.asBytes(&clean.trees), std.mem.asBytes(&faulted.trees));
                try testing.expectEqualSlices(u8, std.mem.asBytes(&clean.signatures), std.mem.asBytes(&faulted.signatures));
            } else |err| {
                try testing.expect(err == error.FaultDetected or err == error.KeyInconsistent);
                try testing.expect(!faulted.built);
            }
        }
    }
    faulted.zeroize();
}
