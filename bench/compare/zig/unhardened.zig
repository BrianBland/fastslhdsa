//! bench/compare driver for fastslhdsa signing without its self-checks, a build-only
//! variant (zig build compare-unhardened -Doptimize=ReleaseFast
//! -Dunsafe_unhardened_bench=true) that the public API and the C ABI do not offer.
//! It exists so the comparison can show the cost of hardening like for like with
//! libraries that sign without a self-check. Prints the JSON line of
//! bench/compare/c/harness.c. Environment: KEYGEN_RUNS, SIGN_RUNS, VERIFY_RUNS;
//! MODE=oneshot, or MODE=signer with THREADS (Scheduled signing with two cached
//! layers, the cache built before timing).

const std = @import("std");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const Scheme = slhdsa.SlhDsaSha2_128s;
const cache_layers = 2;
const Cached = Scheme.Scheduled(cache_layers);
const workers_max = 15;
const BenchPool = slhdsa.Pool(workers_max);
const Io = std.Io;
const assert = std.debug.assert;

const message_bytes = 32;
const runs_max = 100_000;
const tamper_offset = 100;

comptime {
    if (!slhdsa.hardening.unhardened_available) @compileError("build with -Dunsafe_unhardened_bench=true");
}

const message: [message_bytes]u8 = blk: {
    var bytes: [message_bytes]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @truncate(index * 7 + 1);
    break :blk bytes;
};

const Mode = enum { oneshot, signer };

var pool: BenchPool = undefined;
var cache: Cached.Cache = undefined;
var state: Cached.State = .init;
var samples: [3][runs_max]f64 = undefined;

fn environmentInteger(map: *const std.process.Environ.Map, name: []const u8, low: u32, high: u32) !u32 {
    const text = map.get(name) orelse return error.MissingEnvironment;
    const value = try std.fmt.parseInt(u32, text, 10);
    if (value < low or value > high) return error.OutOfRange;
    return value;
}

fn milliseconds(io: Io, start: Io.Timestamp) f64 {
    const nanoseconds: f64 = @floatFromInt(start.durationTo(Io.Clock.awake.now(io)).nanoseconds);
    return nanoseconds / std.time.ns_per_ms;
}

fn keyPair(io: Io) !Scheme.KeyPair {
    var seeds: [3]Scheme.Seed = undefined;
    try io.randomSecure(std.mem.asBytes(&seeds));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&seeds));
    return Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
}

fn sign(io: Io, mode: Mode, secret_key: *const Scheme.SecretKey, signature: *Scheme.Signature) !void {
    var opt_rand: Scheme.Seed = undefined;
    try io.randomSecure(&opt_rand);
    switch (mode) {
        .oneshot => try Scheme.Unhardened.sign(secret_key, &message, "", &opt_rand, signature),
        .signer => try Cached.Unhardened.sign(&pool, &state, &cache, secret_key, &message, "", &opt_rand, signature),
    }
}

fn verify(public_key: *const Scheme.PublicKey, signature: *const Scheme.Signature) bool {
    return Scheme.verify(public_key, &message, "", signature) catch false;
}

fn printSamples(writer: *Io.Writer, name: []const u8, values: []const f64) !void {
    try writer.print("\"{s}\":[", .{name});
    for (values, 0..) |value, index| try writer.print("{s}{d:.6}", .{ if (index == 0) "" else ",", value });
    try writer.writeAll("],");
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const map = init.environ_map;
    const keygen_runs = try environmentInteger(map, "KEYGEN_RUNS", 1, runs_max);
    const sign_runs = try environmentInteger(map, "SIGN_RUNS", 1, runs_max);
    const verify_runs = try environmentInteger(map, "VERIFY_RUNS", 1, runs_max);
    const mode = std.meta.stringToEnum(Mode, map.get("MODE") orelse return error.MissingEnvironment) orelse return error.UnknownMode;

    var key_pair = try keyPair(io);
    for (samples[0][0..keygen_runs]) |*sample| {
        const start = Io.Clock.awake.now(io);
        key_pair = try keyPair(io);
        sample.* = milliseconds(io, start);
    }
    defer std.crypto.secureZero(u8, &key_pair.secret_key);
    if (mode == .signer) {
        const threads = try environmentInteger(map, "THREADS", 1, BenchPool.threads_max);
        try pool.init(io, threads - 1);
        try cache.build(&pool, &key_pair.secret_key);
    }
    defer if (mode == .signer) pool.deinit();

    var signature: Scheme.Signature = undefined;
    try sign(io, mode, &key_pair.secret_key, &signature);
    for (samples[1][0..sign_runs]) |*sample| {
        const start = Io.Clock.awake.now(io);
        try sign(io, mode, &key_pair.secret_key, &signature);
        sample.* = milliseconds(io, start);
    }
    var verify_ok = verify(&key_pair.public_key, &signature);
    for (samples[2][0..verify_runs]) |*sample| {
        const start = Io.Clock.awake.now(io);
        verify_ok = verify(&key_pair.public_key, &signature) and verify_ok;
        sample.* = milliseconds(io, start);
    }
    signature[tamper_offset] ^= 1;
    const tamper_rejected = !verify(&key_pair.public_key, &signature);

    var buffer: [1 << 16]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &buffer);
    const writer = &stdout_writer.interface;
    try writer.writeAll("{");
    try printSamples(writer, "keygen_ms", samples[0][0..keygen_runs]);
    try printSamples(writer, "sign_ms", samples[1][0..sign_runs]);
    try printSamples(writer, "verify_ms", samples[2][0..verify_runs]);
    try writer.print("\"verify_ok\":{},\"tamper_rejected\":{}}}\n", .{ verify_ok, tamper_rejected });
    try writer.flush();
    if (!verify_ok or !tamper_rejected) return error.SignatureCheckFailed;
}
