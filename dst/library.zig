//! The library under test, SLH-DSA-SHA2-128s from src/slhdsa.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const params = @import("params.zig");

const Scheme = fastslhdsa.SlhDsaSha2_128s;

comptime {
    assert(Scheme.n == params.n);
    assert(Scheme.public_key_bytes == params.public_key_bytes);
    assert(Scheme.secret_key_bytes == params.secret_key_bytes);
    assert(Scheme.signature_bytes == params.signature_bytes);
    assert(fastslhdsa.slhdsa.context_bytes_max == params.context_bytes_max);
}

const slhdsa = fastslhdsa.slhdsa;
const Fresh = Scheme.Scheduled(0);
/// One cached hypertree layer: the smallest cache that exercises CacheMismatch.
const cached_layers = 1;
const Cached = Scheme.Scheduled(cached_layers);
/// Pool workers besides the calling thread; enough to interleave jobs.
const pool_workers = 3;
const Pool = slhdsa.Pool(pool_workers);

const Runner = enum { sequential, serial, pool };
const Mode = slhdsa.hardening.Mode;

comptime {
    assert(slhdsa.hardening.unhardened_available);
}

const Variant = struct {
    name: []const u8,
    runner: Runner,
    mode: Mode = .hardened,
    cached: bool = false,
    /// Permute the job order with a seed derived from the request.
    permuted: bool = false,
};

/// Every way of signing that must produce the same bytes: sequential, and
/// job-decomposed on one thread or a pool, in order or permuted, with and
/// without a cached top layer, hardened and unhardened.
const variants = [_]Variant{
    .{ .name = "repeat", .runner = .sequential },
    .{ .name = "unhardened", .runner = .sequential, .mode = .unhardened },
    .{ .name = "scheduled-serial", .runner = .serial },
    .{ .name = "scheduled-serial-permuted-unhardened", .runner = .serial, .permuted = true, .mode = .unhardened },
    .{ .name = "scheduled-pool-permuted", .runner = .pool, .permuted = true },
    .{ .name = "scheduled-pool-cached", .runner = .pool, .permuted = true, .cached = true },
};

/// What a scheduled fault run signs with: a serial runner and a seeded job
/// order keep hit numbering deterministic.
pub const FaultTarget = enum { uncached, cached };

/// Pool, schedule states and key cache: heap-held so the pool never moves.
const Runtime = struct {
    pool: Pool,
    serial: slhdsa.Serial,
    fresh: Fresh.State,
    cached: Cached.State,
    cache: Cached.Cache,
};

pub const LibrarySubject = struct {
    pub const checks_prehash_context = true;
    pub const fault_targets = std.enums.values(FaultTarget);

    runtime: *Runtime,

    pub fn init(gpa: std.mem.Allocator, io: std.Io) !LibrarySubject {
        const runtime = try gpa.create(Runtime);
        errdefer gpa.destroy(runtime);
        runtime.serial = .{};
        runtime.fresh = .init;
        runtime.cached = .init;
        runtime.cache.built = false;
        try runtime.pool.init(io, pool_workers);
        return .{ .runtime = runtime };
    }

    pub fn deinit(self: LibrarySubject, gpa: std.mem.Allocator) void {
        self.runtime.pool.deinit();
        self.runtime.cache.zeroize();
        gpa.destroy(self.runtime);
    }

    pub fn keygen(_: LibrarySubject, seeds: *const params.Seeds) !params.KeyPair {
        const key_pair = Scheme.keyGenInternal(&seeds.sk_seed, &seeds.sk_prf, &seeds.pk_seed);
        return .{ .secret_key = key_pair.secret_key, .public_key = key_pair.public_key };
    }

    /// The public (hardened) signing functions.
    pub fn sign(_: LibrarySubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.SignError!void {
        return signWith(request, .hardened, signature);
    }

    /// Signing without self-checks: what a fault does when nothing checks.
    pub fn signUnchecked(_: LibrarySubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        signWith(request, .unhardened, signature) catch |err| switch (err) {
            error.ContextTooLong => return error.ContextTooLong,
            error.FaultDetected => @panic("unhardened signing runs no check that could detect a fault"),
        };
    }

    /// Hardened signing; error.FaultDetected means nothing was released.
    pub fn signChecked(_: LibrarySubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.SignError!void {
        return signWith(request, .hardened, signature);
    }

    pub fn verify(_: LibrarySubject, request: *const params.VerifyRequest) !bool {
        switch (request.mode) {
            .pure => return Scheme.verify(request.public_key, request.message, request.context, request.signature),
            .prehash => return Scheme.verifyPrehash(request.public_key, request.message, request.context, libraryPreHash(request.pre_hash), request.signature),
            .internal => {
                assert(request.context.len == 0);
                if (request.signature.len != params.signature_bytes) return error.SignatureLength;
                return Scheme.verifyInternal(request.message, request.signature[0..params.signature_bytes], request.public_key);
            },
        }
    }

    pub fn variantCount(_: LibrarySubject) usize {
        return variants.len;
    }

    pub fn variantName(_: LibrarySubject, index: usize) []const u8 {
        assert(index < variants.len);
        return variants[index].name;
    }

    pub fn signVariant(self: LibrarySubject, index: usize, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        const variant = &variants[index];
        const order_seed = if (variant.permuted) orderSeed(request) else null;
        const runtime = self.runtime;
        switch (variant.mode) {
            inline else => |mode| switch (variant.runner) {
                .sequential => return signWith(request, mode, signature),
                .serial => {
                    assert(!variant.cached);
                    return signScheduled(Fresh, &runtime.serial, &runtime.fresh, {}, request, order_seed, mode, signature);
                },
                .pool => if (variant.cached) {
                    try self.ensureCache(request.secret_key);
                    return signScheduled(Cached, &runtime.pool, &runtime.cached, &runtime.cache, request, order_seed, mode, signature);
                } else {
                    return signScheduled(Fresh, &runtime.pool, &runtime.fresh, {}, request, order_seed, mode, signature);
                },
            },
        }
    }

    /// Job-decomposed signing on the serial runner for fault runs; the
    /// result is the library's typed verdict on a faulted signing.
    pub fn signScheduledFaultable(self: LibrarySubject, target: FaultTarget, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) slhdsa.ScheduledSignError!void {
        const runtime = self.runtime;
        const order_seed = orderSeed(request);
        switch (target) {
            .uncached => return signScheduled(Fresh, &runtime.serial, &runtime.fresh, {}, request, order_seed, .hardened, signature),
            .cached => {
                self.ensureCache(request.secret_key) catch @panic("the cache is built outside fault sessions, so it cannot fault");
                return signScheduled(Cached, &runtime.serial, &runtime.cached, &runtime.cache, request, order_seed, .hardened, signature);
            },
        }
    }

    /// Builds the key cache for the request's key when it holds another key.
    pub fn ensureCache(self: LibrarySubject, secret_key: *const [params.secret_key_bytes]u8) !void {
        const n = params.n;
        const cache = &self.runtime.cache;
        if (cache.matches(secret_key[2 * n .. 3 * n], secret_key[3 * n .. 4 * n])) return;
        try cache.build(&self.runtime.pool, secret_key);
        assert(cache.matches(secret_key[2 * n .. 3 * n], secret_key[3 * n .. 4 * n]));
    }
};

/// A job order that differs per case yet repeats for the same request.
fn orderSeed(request: *const params.SignRequest) u64 {
    var hasher = std.hash.Wyhash.init(@backingInt(request.mode));
    hasher.update(request.secret_key);
    hasher.update(request.message);
    hasher.update(request.context);
    return hasher.final();
}

fn signScheduled(
    comptime Scheduled: type,
    runner: anytype,
    state: *Scheduled.State,
    cache: Scheduled.CachePointer,
    request: *const params.SignRequest,
    order_seed: ?u64,
    comptime mode: Mode,
    signature: *[params.signature_bytes]u8,
) slhdsa.ScheduledSignError!void {
    state.order_seed = order_seed;
    const Sign = if (mode == .hardened) Scheduled else Scheduled.Unhardened;
    switch (request.mode) {
        .pure => return Sign.sign(runner, state, cache, request.secret_key, request.message, request.context, request.opt_rand, signature),
        .prehash => return Sign.signPrehash(runner, state, cache, request.secret_key, request.message, request.context, libraryPreHash(request.pre_hash), request.opt_rand, signature),
        .internal => {
            assert(request.context.len == 0);
            return Sign.signInternal(runner, state, cache, request.message, request.secret_key, request.opt_rand, signature);
        },
    }
}

fn libraryPreHash(pre_hash: params.PreHash) fastslhdsa.PreHash {
    return switch (pre_hash) {
        inline else => |tag| @field(fastslhdsa.PreHash, @tagName(tag)),
    };
}

fn signWith(request: *const params.SignRequest, comptime mode: Mode, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.SignError!void {
    const Sign = if (mode == .hardened) Scheme else Scheme.Unhardened;
    switch (request.mode) {
        .pure => return Sign.sign(request.secret_key, request.message, request.context, request.opt_rand, signature),
        .prehash => return Sign.signPrehash(request.secret_key, request.message, request.context, libraryPreHash(request.pre_hash), request.opt_rand, signature),
        .internal => {
            assert(request.context.len == 0);
            return Sign.signInternal(request.message, request.secret_key, request.opt_rand, signature);
        },
    }
}
