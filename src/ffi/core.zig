//! The core of the C ABI for one CPU variant: build.zig compiles this file
//! once per variant (src/ffi/variants.zig) with that variant's CPU features,
//! and each copy exports its function table under the variant's name. The
//! entry layer (src/ffi/root.zig) validates every argument before calling in.
//!
//! The table holds hardened signing (sign, signer_sign) and signing without
//! self-checks (sign_unhardened, signer_sign_unhardened), each mode fixed at
//! compile time. The signer cache is always built and checked hardened
//! (docs/HARDENING.md).

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const interface = @import("interface.zig");
const signer_body = @import("signer_body.zig");
const variant = @import("ffi_variant");

const slhdsa = fastslhdsa.slhdsa;
const params = slhdsa.params;
const PreHash = slhdsa.PreHash;
const Hardening = slhdsa.Hardening;
const Status = interface.Status;
const Param = interface.Param;

/// A library inside someone else's process: no per-thread signal stack (a
/// 256 KiB thread-local buffer every host thread would carry) and no
/// segfault handler of its own.
pub const std_options: std.Options = .{
    .signal_stack_size = null,
    .enable_segfault_handler = false,
};

/// Futex and clock for the signer's worker pool.
var io_threaded: std.Io.Threaded = .init_single_threaded;

const table: interface.Table = .{
    .signer_body_bytes = signerBodyBytes,
    .keygen = keygen,
    .check_secret_key = checkSecretKey,
    .sign = signHardened,
    .sign_unhardened = signUnhardened,
    .verify = verify,
    .signer_init = signerInit,
    .signer_sign = signerSignHardened,
    .signer_sign_unhardened = signerSignUnhardened,
    .signer_public_key = signerPublicKey,
    .signer_destroy = signerDestroy,
};

comptime {
    @export(&table, .{ .name = interface.tableSymbol(variant.name), .visibility = .hidden });
}

fn paramOf(param: u32) Param {
    assert(param >= 1);
    assert(param <= interface.param_count);
    return @fromBackingInt(@intCast(param));
}

fn preHashOf(prehash: u32) ?PreHash {
    if (prehash == interface.prehash_none) return null;
    assert(prehash >= interface.prehash_min);
    assert(prehash <= interface.prehash_max);
    return @fromBackingInt(@intCast(prehash));
}

fn signerBodyBytes(param: u32, cache_layers: u32) callconv(.c) usize {
    return signer_body.bodyBytes(paramOf(param), cache_layers);
}

fn keygen(param: u32, seed: [*]const u8, public_key: [*]u8, secret_key: [*]u8) callconv(.c) i32 {
    switch (paramOf(param)) {
        inline else => |tag| {
            const Scheme = slhdsa.SlhDsa(params.all[comptime tag.index()]);
            const n = Scheme.n;
            var key_pair = Scheme.keyGenInternal(seed[0..n], seed[n .. 2 * n], seed[2 * n .. 3 * n]);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair));
            public_key[0..Scheme.public_key_bytes].* = key_pair.public_key;
            secret_key[0..Scheme.secret_key_bytes].* = key_pair.secret_key;
            return Status.ok.code();
        },
    }
}

fn checkSecretKey(param: u32, secret_key: [*]const u8) callconv(.c) i32 {
    switch (paramOf(param)) {
        inline else => |tag| {
            const Scheme = slhdsa.SlhDsa(params.all[comptime tag.index()]);
            var imported = Scheme.secretKeyFromBytes(secret_key[0..Scheme.secret_key_bytes]) catch |err| switch (err) {
                error.KeyLength => unreachable,
                error.KeyInconsistent => return Status.key_inconsistent.code(),
            };
            std.crypto.secureZero(u8, &imported);
            return Status.ok.code();
        },
    }
}

fn signStatus(err: slhdsa.SignError) Status {
    return switch (err) {
        error.ContextTooLong => unreachable,
        error.FaultDetected => .fault_detected,
    };
}

fn signHardened(
    param: u32,
    prehash: u32,
    secret_key: [*]const u8,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32 {
    return sign(.hardened, param, prehash, secret_key, message[0..message_len], context[0..context_len], randomness, signature);
}

fn signUnhardened(
    param: u32,
    prehash: u32,
    secret_key: [*]const u8,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32 {
    return sign(.unhardened, param, prehash, secret_key, message[0..message_len], context[0..context_len], randomness, signature);
}

/// The signing functions of Scheme in mode: the same signatures either way.
fn SigningOf(comptime Scheme: type, comptime mode: Hardening) type {
    return switch (mode) {
        .hardened => Scheme,
        .unhardened => Scheme.Unhardened,
    };
}

fn sign(
    comptime mode: Hardening,
    param: u32,
    prehash: u32,
    secret_key: [*]const u8,
    message_bytes: []const u8,
    context_bytes: []const u8,
    randomness: ?[*]const u8,
    signature: [*]u8,
) i32 {
    assert(context_bytes.len <= slhdsa.context_bytes_max);
    switch (paramOf(param)) {
        inline else => |tag| {
            const Scheme = slhdsa.SlhDsa(params.all[comptime tag.index()]);
            const Signing = SigningOf(Scheme, mode);
            const key = secret_key[0..Scheme.secret_key_bytes];
            const out = signature[0..Scheme.signature_bytes];
            const opt_rand: ?*const Scheme.Seed = if (randomness) |bytes| bytes[0..Scheme.n] else null;
            const result = if (preHashOf(prehash)) |pre_hash|
                Signing.signPrehash(key, message_bytes, context_bytes, pre_hash, opt_rand, out)
            else
                Signing.sign(key, message_bytes, context_bytes, opt_rand, out);
            result catch |err| return signStatus(err).code();
            return Status.ok.code();
        },
    }
}

fn verify(
    param: u32,
    prehash: u32,
    public_key: [*]const u8,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    signature: [*]const u8,
) callconv(.c) i32 {
    assert(context_len <= slhdsa.context_bytes_max);
    switch (paramOf(param)) {
        inline else => |tag| {
            const Scheme = slhdsa.SlhDsa(params.all[comptime tag.index()]);
            const key = public_key[0..Scheme.public_key_bytes];
            const signature_bytes = signature[0..Scheme.signature_bytes];
            const message_bytes = message[0..message_len];
            const context_bytes = context[0..context_len];
            const result = if (preHashOf(prehash)) |pre_hash|
                Scheme.verifyPrehash(key, message_bytes, context_bytes, pre_hash, signature_bytes)
            else
                Scheme.verify(key, message_bytes, context_bytes, signature_bytes);
            const valid = result catch |err| switch (err) {
                error.ContextTooLong, error.SignatureLength => unreachable,
            };
            return if (valid) Status.ok.code() else Status.invalid_signature.code();
        },
    }
}

/// Calls function(Body, args...) with the signer body type of (param, cache_layers).
fn withBody(param: u32, cache_layers: u32, comptime function: anytype, args: anytype) i32 {
    assert(cache_layers <= interface.cache_layers_max);
    switch (paramOf(param)) {
        inline else => |tag| {
            const p = params.all[comptime tag.index()];
            switch (cache_layers) {
                inline 0...interface.cache_layers_max => |layers| {
                    return @call(.auto, function, .{signer_body.Body(p, layers)} ++ args);
                },
                else => unreachable,
            }
        },
    }
}

fn bodyOf(comptime Body: type, body: *anyopaque) *Body {
    assert(@intFromPtr(body) % @alignOf(Body) == 0);
    return @ptrCast(@alignCast(body));
}

fn signerInit(body: *anyopaque, body_len: usize, param: u32, cache_layers: u32, secret_key: [*]const u8, thread_count: u32) callconv(.c) i32 {
    assert(thread_count >= 1);
    assert(thread_count <= interface.threads_max);
    return withBody(param, cache_layers, initBody, .{ body, body_len, secret_key, thread_count });
}

fn initBody(comptime Body: type, memory: *anyopaque, memory_len: usize, secret_key: [*]const u8, thread_count: u32) i32 {
    assert(memory_len >= @sizeOf(Body));
    const body = bodyOf(Body, memory);
    const Scheme = Body.SlhDsa;
    body.secret_key = Scheme.secretKeyFromBytes(secret_key[0..Scheme.secret_key_bytes]) catch |err| switch (err) {
        error.KeyLength => unreachable,
        error.KeyInconsistent => return failInit(Body, body, .key_inconsistent),
    };
    body.thread_count = thread_count;
    if (signer_body.threaded) {
        body.runner.init(io_threaded.io(), thread_count - 1) catch return failInit(Body, body, .thread_start_failed);
    } else {
        assert(thread_count == 1);
        body.runner = .{};
    }
    body.state = .init;
    if (Body.layers > 0) {
        body.cache.build(&body.runner, &body.secret_key) catch |err| {
            stopRunner(Body, body);
            return failInit(Body, body, switch (err) {
                error.KeyInconsistent => .key_inconsistent,
                error.FaultDetected => .fault_detected,
            });
        };
    }
    assert(body.runner.threadCount() == thread_count);
    return Status.ok.code();
}

fn failInit(comptime Body: type, body: *Body, status: Status) i32 {
    assert(status != .ok);
    std.crypto.secureZero(u8, std.mem.asBytes(body));
    return status.code();
}

fn stopRunner(comptime Body: type, body: *Body) void {
    if (signer_body.threaded) body.runner.deinit();
}

fn signerSignHardened(
    body: *anyopaque,
    param: u32,
    cache_layers: u32,
    prehash: u32,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32 {
    assert(context_len <= slhdsa.context_bytes_max);
    return withBody(param, cache_layers, signWithBody, .{ Hardening.hardened, body, prehash, message[0..message_len], context[0..context_len], randomness, signature });
}

fn signerSignUnhardened(
    body: *anyopaque,
    param: u32,
    cache_layers: u32,
    prehash: u32,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32 {
    assert(context_len <= slhdsa.context_bytes_max);
    return withBody(param, cache_layers, signWithBody, .{ Hardening.unhardened, body, prehash, message[0..message_len], context[0..context_len], randomness, signature });
}

fn signWithBody(comptime Body: type, comptime mode: Hardening, memory: *anyopaque, prehash: u32, message: []const u8, context: []const u8, randomness: ?[*]const u8, signature: [*]u8) i32 {
    const body = bodyOf(Body, memory);
    const Scheme = Body.SlhDsa;
    const Signing = SigningOf(Body.Signing, mode);
    const cache = if (Body.layers > 0) &body.cache else {};
    const out = signature[0..Scheme.signature_bytes];
    const opt_rand: ?*const Scheme.Seed = if (randomness) |bytes| bytes[0..Scheme.n] else null;
    const result = if (preHashOf(prehash)) |pre_hash|
        Signing.signPrehash(&body.runner, &body.state, cache, &body.secret_key, message, context, pre_hash, opt_rand, out)
    else
        Signing.sign(&body.runner, &body.state, cache, &body.secret_key, message, context, opt_rand, out);
    result catch |err| return switch (err) {
        error.ContextTooLong => unreachable,
        error.FaultDetected => Status.fault_detected.code(),
        error.CacheMismatch, error.CacheKeyMismatch => Status.cache_mismatch.code(),
    };
    return Status.ok.code();
}

fn signerPublicKey(body: *anyopaque, param: u32, cache_layers: u32, public_key: [*]u8) callconv(.c) void {
    _ = withBody(param, cache_layers, publicKeyOfBody, .{ body, public_key });
}

fn publicKeyOfBody(comptime Body: type, memory: *anyopaque, public_key: [*]u8) i32 {
    const body = bodyOf(Body, memory);
    const Scheme = Body.SlhDsa;
    public_key[0..Scheme.public_key_bytes].* = Scheme.publicKeyFromSecretKey(&body.secret_key);
    return Status.ok.code();
}

fn signerDestroy(body: *anyopaque, param: u32, cache_layers: u32) callconv(.c) void {
    _ = withBody(param, cache_layers, destroyBody, .{body});
}

fn destroyBody(comptime Body: type, memory: *anyopaque) i32 {
    const body = bodyOf(Body, memory);
    stopRunner(Body, body);
    std.crypto.secureZero(u8, std.mem.asBytes(body));
    return Status.ok.code();
}
