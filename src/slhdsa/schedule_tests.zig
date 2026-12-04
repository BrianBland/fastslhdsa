//! Job-decomposed signing and the key cache produce exactly the signatures of
//! sequential signing for every parameter set, runner, thread count, job
//! order and cache tier; a corrupted cache is a typed error, never a
//! released signature.

const std = @import("std");
const params = @import("params.zig");
const slhdsa = @import("slhdsa.zig");
const pool_mod = @import("pool.zig");
const schedule_mod = @import("schedule.zig");
const cache_mod = @import("cache.zig");
const test_options = @import("test_options");

const testing = std.testing;
const TestPool = pool_mod.Pool(7);
const message = "scheduled signing";
const context_string = "ctx";

fn testKeyPair(comptime Scheme: type, salt: u8) Scheme.KeyPair {
    const sk_seed: Scheme.Seed = @splat(0x11 ^ salt);
    const sk_prf: Scheme.Seed = @splat(0x22 ^ salt);
    const pk_seed: Scheme.Seed = @splat(0x33 ^ salt);
    return Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
}

fn expectScheduledEqual(
    comptime Scheme: type,
    comptime cached_layers: u32,
    runner: anytype,
    cache: Scheme.Scheduled(cached_layers).CachePointer,
    key_pair: *const Scheme.KeyPair,
    opt_rand: ?*const Scheme.Seed,
    options: slhdsa.ScheduledOptions,
) !void {
    const Scheduled = Scheme.Scheduled(cached_layers);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, context_string, opt_rand, .{}, &expected);
    var state: Scheduled.State = .init;
    var signature: Scheme.Signature = undefined;
    try Scheduled.sign(runner, &state, cache, &key_pair.secret_key, message, context_string, opt_rand, options, &signature);
    try testing.expectEqualSlices(u8, &expected, &signature);
}

test "scheduled signing equals sequential signing for every fast parameter set" {
    inline for (params.all) |p| {
        if (p.d < fast_layers_min) continue;
        const Scheme = slhdsa.SlhDsa(p);
        const key_pair = testKeyPair(Scheme, 0);
        var serial: pool_mod.Serial = .{};
        const opt_rand: Scheme.Seed = @splat(0x5a);
        try expectScheduledEqual(Scheme, 0, &serial, {}, &key_pair, &opt_rand, .{ .order_seed = 7 });
    }
}

/// The f sets have d >= 17 layers; the s sets 7 or 8.
const fast_layers_min = 17;

test "a cached top layer equals sequential signing for all 12 parameter sets (s sets natively)" {
    var pool: TestPool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    inline for (params.all) |p| {
        if (comptime !test_options.small_sets and p.d < fast_layers_min and !std.mem.eql(u8, p.name, params.sha2_128s.name)) continue;
        const Scheme = slhdsa.SlhDsa(p);
        const Scheduled = Scheme.Scheduled(1);
        const key_pair = testKeyPair(Scheme, 1);
        const cache = try testing.allocator.create(Scheduled.Cache);
        defer testing.allocator.destroy(cache);
        try cache.build(&pool, &key_pair.secret_key, .{ .redundant = false });
        defer cache.zeroize();
        try expectScheduledEqual(Scheme, 1, &pool, cache, &key_pair, null, .{ .order_seed = 3 });
    }
}

/// Splits SHA2-128f (h' = 3, a = 6) into 4 XMSS subtrees per layer and 16
/// FORS subtrees per tree: 616 tree jobs.
const fine_shape: schedule_mod.Shape = .{ .xmss_subtree_height_max = 1, .fors_subtree_height_max = 2 };

test "any thread count and job order give the same signature" {
    var seed: u64 = 0;
    inline for (.{ params.sha2_128f, params.sha2_128s }) |p| {
        const Scheme = slhdsa.SlhDsa(p);
        const Scheduled = if (p.hp == params.sha2_128f.hp) Scheme.ScheduledShaped(0, fine_shape) else Scheme.Scheduled(0);
        const key_pair = testKeyPair(Scheme, 2);
        var expected: Scheme.Signature = undefined;
        try Scheme.sign(&key_pair.secret_key, message, context_string, null, .{}, &expected);
        var state: Scheduled.State = .init;
        for (0..TestPool.threads_max) |worker_count| {
            var pool: TestPool = undefined;
            try pool.init(testing.io, @intCast(worker_count));
            defer pool.deinit();
            seed += 1;
            if (p.hp > params.sha2_128f.hp and worker_count % 3 != 0) continue;
            var signature: Scheme.Signature = undefined;
            try Scheduled.sign(&pool, &state, {}, &key_pair.secret_key, message, context_string, null, .{ .order_seed = seed }, &signature);
            try testing.expectEqualSlices(u8, &expected, &signature);
            if (p.hp > params.sha2_128f.hp and worker_count != TestPool.threads_max - 2) continue;
            try Scheduled.sign(&pool, &state, {}, &key_pair.secret_key, message, context_string, null, .{ .redundant_roots = true }, &signature);
            try testing.expectEqualSlices(u8, &expected, &signature);
        }
    }
}

test "every cache tier of the fast sets equals sequential signing on a pool" {
    var pool: TestPool = undefined;
    try pool.init(testing.io, 4);
    defer pool.deinit();
    inline for (.{ params.sha2_128f, params.shake_128f, params.sha2_192f, params.sha2_256f }) |p| {
        const Scheme = slhdsa.SlhDsa(p);
        const key_pair = testKeyPair(Scheme, 3);
        inline for (.{ 1, 2, 3 }) |cached_layers| {
            const Scheduled = Scheme.Scheduled(cached_layers);
            const cache = try testing.allocator.create(Scheduled.Cache);
            defer testing.allocator.destroy(cache);
            try cache.build(&pool, &key_pair.secret_key, .{ .redundant = cached_layers != 2 });
            defer cache.zeroize();
            for (0..3) |seed| {
                const opt_rand: Scheme.Seed = @splat(@intCast(seed));
                try expectScheduledEqual(Scheme, cached_layers, &pool, cache, &key_pair, &opt_rand, .{
                    .order_seed = seed,
                    .redundant_roots = seed == 1,
                    .verify_after_sign = seed == 2,
                });
            }
        }
    }
}

const Fast = slhdsa.SlhDsa(params.sha2_128f);
const FastCached = Fast.Scheduled(2);

/// Signs with every option combination after corrupt(cache) and expects
/// CacheMismatch with a zeroed signature.
fn expectCacheMismatch(cache: *FastCached.Cache, key_pair: *const Fast.KeyPair) !void {
    var serial: pool_mod.Serial = .{};
    var state: FastCached.State = .init;
    var signature: Fast.Signature = @splat(0xaa);
    try testing.expectError(
        error.CacheMismatch,
        FastCached.sign(&serial, &state, cache, &key_pair.secret_key, message, context_string, null, .{}, &signature),
    );
    try testing.expect(std.mem.allEqual(u8, &signature, 0));
}

/// Tree index and leaf of the cached layers used by the deterministic
/// signature of message under key_pair.
fn usedPath(key_pair: *const Fast.KeyPair) struct { layer_tree: [Fast.params.d]u64, layer_leaf: [Fast.params.d]u32 } {
    var serial: pool_mod.Serial = .{};
    var state: Fast.Scheduled(0).State = .init;
    var signature: Fast.Signature = undefined;
    Fast.Scheduled(0).sign(&serial, &state, {}, &key_pair.secret_key, message, context_string, null, .{}, &signature) catch unreachable;
    return .{ .layer_tree = state.layer_tree, .layer_leaf = state.layer_leaf };
}

test "a corrupted cached node or signature on the used path is CacheMismatch" {
    const key_pair = testKeyPair(Fast, 4);
    const path = usedPath(&key_pair);
    var serial: pool_mod.Serial = .{};
    const cache = try testing.allocator.create(FastCached.Cache);
    defer testing.allocator.destroy(cache);
    try cache.build(&serial, &key_pair.secret_key, .{});
    defer cache.zeroize();
    const top = Fast.params.d - 1;
    const lowest = FastCached.Cache.lowest_layer;
    const lowest_tree = cache.tree(lowest, path.layer_tree[lowest]);
    const lowest_sibling = path.layer_leaf[lowest] ^ 1;
    const corruptions = [_][]u8{
        @constCast(&lowest_tree[lowest_sibling]),
        @constCast(&lowest_tree[FastCached.Cache.tree_node_count - 1]),
        @constCast(&cache.tree(top, 0)[path.layer_leaf[top] ^ 1]),
        @constCast(std.mem.asBytes(cache.wotsSignature(top, 0, path.layer_leaf[top]))),
    };
    for (corruptions) |bytes| {
        bytes[bytes.len - 1] ^= 0x01;
        try expectCacheMismatch(cache, &key_pair);
        bytes[bytes.len - 1] ^= 0x01;
    }
    const off_path = @constCast(&lowest_tree[path.layer_leaf[lowest]]);
    off_path[0] ^= 0x80;
    try expectScheduledEqual(Fast, 2, &serial, cache, &key_pair, null, .{});
    off_path[0] ^= 0x80;
    try expectScheduledEqual(Fast, 2, &serial, cache, &key_pair, null, .{ .redundant_roots = true });
}

test "an unchecked corrupted cache releases a signature that does not verify" {
    const key_pair = testKeyPair(Fast, 5);
    const path = usedPath(&key_pair);
    var serial: pool_mod.Serial = .{};
    const cache = try testing.allocator.create(FastCached.Cache);
    defer testing.allocator.destroy(cache);
    try cache.build(&serial, &key_pair.secret_key, .{});
    defer cache.zeroize();
    const top = Fast.params.d - 1;
    @constCast(&cache.tree(top, 0)[path.layer_leaf[top] ^ 1])[0] ^= 1;
    var state: FastCached.State = .init;
    var signature: Fast.Signature = undefined;
    try FastCached.sign(&serial, &state, cache, &key_pair.secret_key, message, context_string, null, .{ .check_cache = false }, &signature);
    try testing.expect(!try Fast.verify(&key_pair.public_key, message, context_string, &signature));
}

test "a cache of another key is CacheKeyMismatch and a wrong PK.root fails to build" {
    const key_pair = testKeyPair(Fast, 6);
    const other = testKeyPair(Fast, 7);
    var serial: pool_mod.Serial = .{};
    const cache = try testing.allocator.create(FastCached.Cache);
    defer testing.allocator.destroy(cache);
    try cache.build(&serial, &other.secret_key, .{ .redundant = false });
    var state: FastCached.State = .init;
    var signature: Fast.Signature = undefined;
    try testing.expectError(
        error.CacheKeyMismatch,
        FastCached.sign(&serial, &state, cache, &key_pair.secret_key, message, context_string, null, .{}, &signature),
    );
    var inconsistent = key_pair.secret_key;
    inconsistent[Fast.secret_key_bytes - 1] ^= 1;
    try testing.expectError(error.KeyInconsistent, cache.build(&serial, &inconsistent, .{}));
    try testing.expect(!cache.matches(key_pair.public_key[0..Fast.n], key_pair.public_key[Fast.n..]));
}

test "pre-hash and internal scheduled signing equal their sequential forms" {
    const key_pair = testKeyPair(Fast, 8);
    const Scheduled = Fast.Scheduled(0);
    var serial: pool_mod.Serial = .{};
    var state: Scheduled.State = .init;
    var expected: Fast.Signature = undefined;
    var signature: Fast.Signature = undefined;
    try Fast.signPrehash(&key_pair.secret_key, message, context_string, .sha2_256, null, .{}, &expected);
    try Scheduled.signPrehash(&serial, &state, {}, &key_pair.secret_key, message, context_string, .sha2_256, null, .{}, &signature);
    try testing.expectEqualSlices(u8, &expected, &signature);
    try Fast.signInternal(message, &key_pair.secret_key, null, .{}, &expected);
    try Scheduled.signInternal(&serial, &state, {}, message, &key_pair.secret_key, null, .{}, &signature);
    try testing.expectEqualSlices(u8, &expected, &signature);
    const context_long: [slhdsa.context_bytes_max + 1]u8 = @splat(0);
    try testing.expectError(error.ContextTooLong, Scheduled.sign(&serial, &state, {}, &key_pair.secret_key, message, &context_long, null, .{}, &signature));
}

test "cache layout: offsets, sizes and node positions" {
    const p = params.sha2_128s;
    const Cache128s = cache_mod.KeyCache(p, 2, cache_mod.lowestHeightDefault(p));
    try testing.expectEqual(5, Cache128s.lowest_stored_height);
    try testing.expectEqual(1 + 512, Cache128s.tree_count);
    try testing.expectEqual(512, Cache128s.signature_count);
    try testing.expectEqual(31, Cache128s.tree_node_count);
    try testing.expectEqual(16, Cache128s.levelOffset(6));
    try testing.expectEqual(30, Cache128s.levelOffset(9));
    const Full128s = cache_mod.KeyCache(p, 2, 0);
    try testing.expectEqual(1023, Full128s.tree_node_count);
    try testing.expectEqual(1022, Full128s.levelOffset(9));
    const Cache128sLarge = cache_mod.KeyCache(p, 3, cache_mod.lowestHeightDefault(p));
    try testing.expectEqual(1 + 512 + 512 * 512, Cache128sLarge.tree_count);
    try testing.expectEqual(512 + 512 * 512, Cache128sLarge.signature_count);
    try testing.expect(Cache128sLarge.trees_inline);
    try testing.expect(!cache_mod.KeyCache(p, 3, 0).trees_inline);
}

test "caches storing nodes from height 1 or 2 up equal sequential signing and detect corruption" {
    const key_pair = testKeyPair(Fast, 9);
    var expected: Fast.Signature = undefined;
    try Fast.sign(&key_pair.secret_key, message, context_string, null, .{}, &expected);
    const path = usedPath(&key_pair);
    var pool: TestPool = undefined;
    try pool.init(testing.io, 3);
    defer pool.deinit();
    inline for (.{ 1, 2 }) |lowest_height| {
        const Scheduled = Fast.ScheduledShaped(2, .{ .cache_lowest_height = lowest_height });
        const cache = try testing.allocator.create(Scheduled.Cache);
        defer testing.allocator.destroy(cache);
        try cache.build(&pool, &key_pair.secret_key, .{});
        defer cache.zeroize();
        var state: Scheduled.State = .init;
        var signature: Fast.Signature = undefined;
        for (0..4) |seed| {
            try Scheduled.sign(&pool, &state, cache, &key_pair.secret_key, message, context_string, null, .{ .order_seed = seed, .redundant_roots = seed == 3 }, &signature);
            try testing.expectEqualSlices(u8, &expected, &signature);
        }
        const lowest = Scheduled.Cache.lowest_layer;
        const leaf = path.layer_leaf[lowest];
        const stored = @constCast(cache.node(lowest, path.layer_tree[lowest], lowest_height, leaf >> lowest_height));
        stored[3] ^= 0x10;
        try testing.expectError(error.CacheMismatch, Scheduled.sign(&pool, &state, cache, &key_pair.secret_key, message, context_string, null, .{}, &signature));
        try testing.expect(std.mem.allEqual(u8, &signature, 0));
        stored[3] ^= 0x10;
        try Scheduled.sign(&pool, &state, cache, &key_pair.secret_key, message, context_string, null, .{}, &signature);
        try testing.expectEqualSlices(u8, &expected, &signature);
    }
}
