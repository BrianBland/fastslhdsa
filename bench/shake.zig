//! zig build bench-shake -Doptimize=ReleaseFast [-- --set 128s|128f|192s|192f|256s|256f|all
//! --op keygen|sign|scheduled|cached|verify|all --runs N --threads T --samples 0|1
//! --message-bytes B]:
//! SLH-DSA-SHAKE keygen, hardened signing on one thread, scheduled signing on T threads
//! with and without the 2-layer key cache, and verification. Per operation: median and
//! fastest wall time, TSC cycles, and the user-mode cycles and instructions of the calling
//! thread from the kernel's performance counters when they are readable (on one thread
//! these are the whole cost). Every signature is checked against the first one. --samples 1
//! also prints every run, so interleaved invocations of two builds can be pooled. With
//! -Dunsafe_unhardened_bench=true each signing operation also runs without its self-checks
//! (sign_unh, scheduled_unh, cached_unh). --message-bytes signs a B-byte message (at most
//! 1 MiB) instead of the short default, so H_msg and PRF_msg absorb B bytes each.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const params = slhdsa.params;
const linux = std.os.linux;
const Io = std.Io;

/// Every logical core of a two-socket server.
const workers_max = 191;
const unhardened_available = slhdsa.hardening.unhardened_available;
const BenchPool = slhdsa.Pool(workers_max);
const runs_max = 401;
const runs_default = 9;
const threads_default = 4;
const cached_layers = 2;
const verify_runs_per_run = 16;
const message_default = "bench-shake message";
const message_bytes_max = 1 << 20;
var message_buffer: [message_bytes_max]u8 = undefined;
var message: []const u8 = message_default;

const shake_sets = [_]params.Params{
    params.shake_128s, params.shake_128f, params.shake_192s,
    params.shake_192f, params.shake_256s, params.shake_256f,
};
const set_names = [_][]const u8{ "128s", "128f", "192s", "192f", "256s", "256f" };

const Operation = enum { keygen, sign, scheduled, cached, verify, sign_unh, scheduled_unh, cached_unh };

const Sample = struct { nanoseconds: u64, tsc: u64, cycles: u64, instructions: u64 };

fn rdtsc() u64 {
    if (builtin.cpu.arch != .x86_64) return 0;
    var low: u32 = undefined;
    var high: u32 = undefined;
    asm volatile ("rdtsc"
        : [low] "={eax}" (low),
          [high] "={edx}" (high),
    );
    return (@as(u64, high) << 32) | low;
}

/// User-mode cycles and instructions of the calling thread, or none when the
/// kernel refuses the counters (then both read as zero).
const Counters = struct {
    cycles_fd: ?i32,
    instructions_fd: ?i32,

    fn open() Counters {
        if (builtin.os.tag != .linux) return .{ .cycles_fd = null, .instructions_fd = null };
        return .{ .cycles_fd = openCounter(.CPU_CYCLES), .instructions_fd = openCounter(.INSTRUCTIONS) };
    }

    fn openCounter(config: linux.PERF.COUNT.HW) ?i32 {
        var attr: linux.perf_event_attr = .{ .type = .HARDWARE, .config = @backingInt(config) };
        attr.flags.exclude_kernel = true;
        attr.flags.exclude_hv = true;
        const result = linux.perf_event_open(&attr, 0, -1, -1, 0);
        if (linux.errno(result) != .SUCCESS) return null;
        return @intCast(result);
    }

    fn read(fd: ?i32) u64 {
        const handle = fd orelse return 0;
        var value: u64 = 0;
        const result = linux.read(handle, std.mem.asBytes(&value), @sizeOf(u64));
        if (linux.errno(result) != .SUCCESS) return 0;
        return value;
    }
};

const Timer = struct {
    io: Io,
    counters: *const Counters,
    start: Io.Timestamp,
    tsc: u64,
    cycles: u64,
    instructions: u64,

    fn begin(io: Io, counters: *const Counters) Timer {
        const cycles = Counters.read(counters.cycles_fd);
        const instructions = Counters.read(counters.instructions_fd);
        return .{ .io = io, .counters = counters, .start = Io.Clock.awake.now(io), .tsc = rdtsc(), .cycles = cycles, .instructions = instructions };
    }

    fn end(timer: Timer) Sample {
        const tsc = rdtsc() -% timer.tsc;
        const elapsed = timer.start.durationTo(Io.Clock.awake.now(timer.io));
        return .{
            .nanoseconds = @intCast(elapsed.nanoseconds),
            .tsc = tsc,
            .cycles = Counters.read(timer.counters.cycles_fd) -% timer.cycles,
            .instructions = Counters.read(timer.counters.instructions_fd) -% timer.instructions,
        };
    }
};

fn sortedField(samples: []const Sample, comptime field: []const u8, out: []u64) []u64 {
    for (samples, out[0..samples.len]) |sample, *value| value.* = @field(sample, field);
    std.mem.sort(u64, out[0..samples.len], {}, std.sort.asc(u64));
    return out[0..samples.len];
}

fn report(writer: *Io.Writer, set_name: []const u8, operation: Operation, threads: u32, samples: []const Sample, print_samples: bool) !void {
    if (print_samples) {
        for (samples) |sample| {
            try writer.print("sample SHAKE-{s} {s} threads {d} ms {d:.4} cycles_u {d}\n", .{ set_name, @tagName(operation), threads, milliseconds(sample.nanoseconds), sample.cycles });
        }
    }
    var scratch: [runs_max]u64 = undefined;
    const middle = samples.len / 2;
    const nanoseconds = sortedField(samples, "nanoseconds", &scratch);
    const median_ms = milliseconds(nanoseconds[middle]);
    const min_ms = milliseconds(nanoseconds[0]);
    const tsc = sortedField(samples, "tsc", &scratch)[middle];
    const cycles = sortedField(samples, "cycles", &scratch)[middle];
    const cycles_min = scratch[0];
    const instructions = sortedField(samples, "instructions", &scratch)[middle];
    try writer.print("SHAKE-{s:<4} {s:<9} threads {d} median_ms {d:.4} min_ms {d:.4} tsc {d} cycles_u {d} cycles_u_min {d} instructions_u {d} runs {d}\n", .{
        set_name, @tagName(operation), threads, median_ms, min_ms, tsc, cycles, cycles_min, instructions, samples.len,
    });
    try writer.flush();
}

fn milliseconds(nanoseconds: u64) f64 {
    return @as(f64, @floatFromInt(nanoseconds)) / std.time.ns_per_ms;
}

const Arguments = struct {
    set: ?usize = null,
    operation: ?Operation = null,
    runs: u32 = runs_default,
    threads: u32 = threads_default,
    print_samples: bool = false,
    message_bytes: ?usize = null,
};

fn parseArguments(args: std.process.Args) !Arguments {
    var arguments: Arguments = .{};
    var iterator = args.iterate();
    _ = iterator.skip();
    while (iterator.next()) |argument| {
        const value = iterator.next() orelse return error.MissingValue;
        if (std.mem.eql(u8, argument, "--set")) {
            if (std.mem.eql(u8, value, "all")) continue;
            arguments.set = for (set_names, 0..) |name, index| {
                if (std.mem.eql(u8, name, value)) break index;
            } else return error.UnknownSet;
        } else if (std.mem.eql(u8, argument, "--op")) {
            if (std.mem.eql(u8, value, "all")) continue;
            arguments.operation = std.meta.stringToEnum(Operation, value) orelse return error.UnknownOperation;
        } else if (std.mem.eql(u8, argument, "--runs")) {
            arguments.runs = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, argument, "--threads")) {
            arguments.threads = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, argument, "--samples")) {
            arguments.print_samples = (try std.fmt.parseInt(u1, value, 10)) == 1;
        } else if (std.mem.eql(u8, argument, "--message-bytes")) {
            const bytes = try std.fmt.parseInt(usize, value, 10);
            if (bytes > message_bytes_max) return error.MessageTooLong;
            arguments.message_bytes = bytes;
        } else return error.UnknownArgument;
    }
    if (arguments.runs == 0 or arguments.runs * verify_runs_per_run > runs_max * verify_runs_per_run) return error.RunsOutOfRange;
    if (arguments.threads == 0 or arguments.threads > BenchPool.threads_max) return error.ThreadsOutOfRange;
    return arguments;
}

/// The selected operation, or every operation but the cache (its build is long) by default.
fn wanted(arguments: *const Arguments, operation: Operation) bool {
    const selected = arguments.operation orelse return operation != .cached;
    return selected == operation;
}

fn benchSet(comptime p: params.Params, comptime set_name: []const u8, io: Io, writer: *Io.Writer, arguments: *const Arguments, pool: *BenchPool, counters: *const Counters) !void {
    const Scheme = slhdsa.SlhDsa(p);
    const runs = arguments.runs;
    var samples: [runs_max]Sample = undefined;
    var sk_seed: Scheme.Seed = @splat(0x01);
    const sk_prf: Scheme.Seed = @splat(0x02);
    const pk_seed: Scheme.Seed = @splat(0x03);
    if (wanted(arguments, .keygen)) {
        for (samples[0..runs], 0..) |*sample, run| {
            sk_seed[0] = @truncate(run);
            const timer = Timer.begin(io, counters);
            const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
            sample.* = timer.end();
            std.mem.doNotOptimizeAway(&key_pair);
        }
        try report(writer, set_name, .keygen, 1, samples[0..runs], arguments.print_samples);
    }
    sk_seed = @splat(0x01);
    const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, "", null, &expected);
    if (!try Scheme.verify(&key_pair.public_key, message, "", &expected)) return error.VerifyFailed;
    if (wanted(arguments, .sign)) {
        var signature: Scheme.Signature = undefined;
        for (samples[0..runs]) |*sample| {
            const timer = Timer.begin(io, counters);
            try Scheme.sign(&key_pair.secret_key, message, "", null, &signature);
            sample.* = timer.end();
            if (!std.mem.eql(u8, &signature, &expected)) return error.SignatureMismatch;
        }
        try report(writer, set_name, .sign, 1, samples[0..runs], arguments.print_samples);
        if (unhardened_available) {
            for (samples[0..runs]) |*sample| {
                const timer = Timer.begin(io, counters);
                try Scheme.Unhardened.sign(&key_pair.secret_key, message, "", null, &signature);
                sample.* = timer.end();
                if (!std.mem.eql(u8, &signature, &expected)) return error.SignatureMismatch;
            }
            try report(writer, set_name, .sign_unh, 1, samples[0..runs], arguments.print_samples);
        }
    }
    if (wanted(arguments, .scheduled)) try benchScheduled(p, set_name, io, writer, arguments, pool, counters, &key_pair.secret_key, &expected);
    if (wanted(arguments, .cached)) try benchCached(p, set_name, io, writer, arguments, pool, counters, &key_pair.secret_key, &expected);
    if (wanted(arguments, .verify)) {
        const verify_runs = runs * verify_runs_per_run;
        var verify_samples: [runs_max * verify_runs_per_run]Sample = undefined;
        for (verify_samples[0..verify_runs]) |*sample| {
            const timer = Timer.begin(io, counters);
            const valid = try Scheme.verify(&key_pair.public_key, message, "", &expected);
            sample.* = timer.end();
            if (!valid) return error.VerifyFailed;
        }
        try report(writer, set_name, .verify, 1, verify_samples[0..verify_runs], arguments.print_samples);
    }
}

fn benchScheduled(comptime p: params.Params, comptime set_name: []const u8, io: Io, writer: *Io.Writer, arguments: *const Arguments, pool: *BenchPool, counters: *const Counters, secret_key: *const slhdsa.SlhDsa(p).SecretKey, expected: *const slhdsa.SlhDsa(p).Signature) !void {
    const Uncached = slhdsa.SlhDsa(p).Scheduled(0);
    var samples: [runs_max]Sample = undefined;
    var signature: slhdsa.SlhDsa(p).Signature = undefined;
    var state: Uncached.State = .init;
    for (samples[0..arguments.runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        try Uncached.sign(pool, &state, {}, secret_key, message, "", null, &signature);
        sample.* = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
    }
    try report(writer, set_name, .scheduled, pool.threadCount(), samples[0..arguments.runs], arguments.print_samples);
    if (!unhardened_available) return;
    for (samples[0..arguments.runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        try Uncached.Unhardened.sign(pool, &state, {}, secret_key, message, "", null, &signature);
        sample.* = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
    }
    try report(writer, set_name, .scheduled_unh, pool.threadCount(), samples[0..arguments.runs], arguments.print_samples);
}

fn benchCached(comptime p: params.Params, comptime set_name: []const u8, io: Io, writer: *Io.Writer, arguments: *const Arguments, pool: *BenchPool, counters: *const Counters, secret_key: *const slhdsa.SlhDsa(p).SecretKey, expected: *const slhdsa.SlhDsa(p).Signature) !void {
    const Cached = slhdsa.SlhDsa(p).Scheduled(cached_layers);
    const cache = try std.heap.page_allocator.create(Cached.Cache);
    defer std.heap.page_allocator.destroy(cache);
    defer cache.zeroize();
    const build_timer = Timer.begin(io, counters);
    try cache.build(pool, secret_key);
    const build = build_timer.end();
    try writer.print("SHAKE-{s:<4} cache build {d} layers, {d} threads: {d:.3} ms\n", .{ set_name, cached_layers, pool.threadCount(), milliseconds(build.nanoseconds) });
    var samples: [runs_max]Sample = undefined;
    var signature: slhdsa.SlhDsa(p).Signature = undefined;
    var state: Cached.State = .init;
    for (samples[0..arguments.runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        try Cached.sign(pool, &state, cache, secret_key, message, "", null, &signature);
        sample.* = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
    }
    try report(writer, set_name, .cached, pool.threadCount(), samples[0..arguments.runs], arguments.print_samples);
    if (!unhardened_available) return;
    for (samples[0..arguments.runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        try Cached.Unhardened.sign(pool, &state, cache, secret_key, message, "", null, &signature);
        sample.* = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
    }
    try report(writer, set_name, .cached_unh, pool.threadCount(), samples[0..arguments.runs], arguments.print_samples);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arguments = try parseArguments(init.minimal.args);
    if (arguments.message_bytes) |bytes| {
        for (message_buffer[0..bytes], 0..) |*byte, index| byte.* = @truncate(index *% 0x9e37_79b9 >> 7);
        message = message_buffer[0..bytes];
    }
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    const counters = Counters.open();
    try writer.print("target {s} {s}, optimize {s}, counters {s}\n", .{
        @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode), if (counters.cycles_fd != null) "on" else "off",
    });
    try writer.flush();
    var pool: BenchPool = undefined;
    try pool.init(io, arguments.threads - 1);
    defer pool.deinit();
    inline for (shake_sets, set_names, 0..) |p, set_name, index| {
        if (arguments.set == null or arguments.set.? == index) {
            try benchSet(p, set_name, io, writer, &arguments, &pool, &counters);
        }
    }
}
