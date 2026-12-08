//! Signing without self-checks (SlhDsa(p).Unhardened and
//! Scheduled(c).Unhardened) releases exactly the bytes of hardened signing
//! for every parameter set, interface, runner and cache, hedged and
//! deterministic, with the cache built in either mode.

const std = @import("std");
const params = @import("params.zig");
const slhdsa = @import("slhdsa.zig");
const pool_mod = @import("pool.zig");
const test_options = @import("test_options");

const testing = std.testing;
const TestPool = pool_mod.Pool(3);
const message = "unhardened signing";
const context_string = "ctx";

/// The f sets have d >= 17 layers; the s sets 7 or 8.
const fast_layers_min = 17;

fn testKeyPair(comptime Scheme: type) Scheme.KeyPair {
    const sk_seed: Scheme.Seed = @splat(0x41);
    const sk_prf: Scheme.Seed = @splat(0x42);
    const pk_seed: Scheme.Seed = @splat(0x43);
    return Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
}

/// The hardened signatures of one key: pure, pre-hash and internal.
fn Expected(comptime Scheme: type) type {
    return struct { pure: Scheme.Signature, prehash: Scheme.Signature, internal: Scheme.Signature };
}

fn signHardened(comptime Scheme: type, secret_key: *const Scheme.SecretKey, opt_rand: ?*const Scheme.Seed) !Expected(Scheme) {
    var expected: Expected(Scheme) = undefined;
    try Scheme.sign(secret_key, message, context_string, opt_rand, &expected.pure);
    try Scheme.signPrehash(secret_key, message, context_string, .sha2_256, opt_rand, &expected.prehash);
    try Scheme.signInternal(message, secret_key, opt_rand, &expected.internal);
    return expected;
}

fn expectOneShot(comptime Scheme: type, secret_key: *const Scheme.SecretKey, opt_rand: ?*const Scheme.Seed, expected: *const Expected(Scheme)) !void {
    var signature: Scheme.Signature = undefined;
    try Scheme.Unhardened.sign(secret_key, message, context_string, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.pure, &signature);
    try Scheme.Unhardened.signPrehash(secret_key, message, context_string, .sha2_256, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.prehash, &signature);
    try Scheme.Unhardened.signInternal(message, secret_key, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.internal, &signature);
}

fn expectScheduled(
    comptime Scheme: type,
    comptime cached_layers: u32,
    runner: anytype,
    cache: Scheme.Scheduled(cached_layers).CachePointer,
    secret_key: *const Scheme.SecretKey,
    opt_rand: ?*const Scheme.Seed,
    expected: *const Expected(Scheme),
) !void {
    const Unhardened = Scheme.Scheduled(cached_layers).Unhardened;
    var state: Scheme.Scheduled(cached_layers).State = .init;
    var signature: Scheme.Signature = undefined;
    try Unhardened.sign(runner, &state, cache, secret_key, message, context_string, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.pure, &signature);
    try Unhardened.signPrehash(runner, &state, cache, secret_key, message, context_string, .sha2_256, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.prehash, &signature);
    try Unhardened.signInternal(runner, &state, cache, message, secret_key, opt_rand, &signature);
    try testing.expectEqualSlices(u8, &expected.internal, &signature);
}

/// Cached unhardened signing with a cache built hardened and one built unhardened.
fn expectCached(comptime Scheme: type, comptime cached_layers: u32, pool: *TestPool, secret_key: *const Scheme.SecretKey, opt_rand: ?*const Scheme.Seed, expected: *const Expected(Scheme)) !void {
    const Cache = Scheme.Scheduled(cached_layers).Cache;
    const cache = try testing.allocator.create(Cache);
    defer testing.allocator.destroy(cache);
    try cache.build(pool, secret_key);
    try expectScheduled(Scheme, cached_layers, pool, cache, secret_key, opt_rand, expected);
    cache.zeroize();
    try cache.buildMode(pool, secret_key, .unhardened);
    try expectScheduled(Scheme, cached_layers, pool, cache, secret_key, opt_rand, expected);
    cache.zeroize();
}

test "unhardened signing equals hardened signing for all 12 parameter sets, one-shot, scheduled and cached" {
    var pool: TestPool = undefined;
    try pool.init(testing.io, 3);
    defer pool.deinit();
    inline for (params.all) |p| {
        const fast = p.d >= fast_layers_min;
        if (comptime !test_options.small_sets and !fast and !std.mem.eql(u8, p.name, params.sha2_128s.name)) continue;
        const Scheme = slhdsa.SlhDsa(p);
        const key_pair = testKeyPair(Scheme);
        const secret_key = &key_pair.secret_key;
        const hedge: Scheme.Seed = @splat(0x5a);
        for ([_]?*const Scheme.Seed{ null, &hedge }) |opt_rand| {
            const expected = try signHardened(Scheme, secret_key, opt_rand);
            try expectOneShot(Scheme, secret_key, opt_rand, &expected);
            var serial: pool_mod.Serial = .{};
            try expectScheduled(Scheme, 0, &serial, {}, secret_key, opt_rand, &expected);
            try expectScheduled(Scheme, 0, &pool, {}, secret_key, opt_rand, &expected);
            try expectCached(Scheme, if (fast) 2 else 1, &pool, secret_key, opt_rand, &expected);
        }
    }
}
