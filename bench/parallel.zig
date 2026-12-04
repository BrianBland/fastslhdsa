//! zig build bench-parallel -Doptimize=ReleaseFast [-- --runs N --threads-max T --cache-layers-3]:
//! SLH-DSA-SHA2-128s signing on 1..T threads with and without the key cache,
//! the redundant-root and verify-after-sign countermeasures, cache build time
//! and verify. Configurations are interleaved run by run; medians in ms and
//! TSC cycles. Every signature is checked byte for byte against sequential
//! signing.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const Scheme = slhdsa.SlhDsaSha2_128s;
const Uncached = Scheme.Scheduled(0);
const Cached = Scheme.Scheduled(2);
const CachedLarge = Scheme.Scheduled(3);
/// Every node of every cached tree stored (h' + 1 levels instead of h' - 4).
/// Whole XMSS and FORS trees as jobs: the cost of splitting on one thread.
const Coarse = Scheme.ScheduledShaped(0, .{ .xmss_subtree_height_max = Scheme.params.hp, .fors_subtree_height_max = Scheme.params.a });
const CachedFull = Scheme.ScheduledShaped(2, .{ .cache_lowest_height = 0 });
const Io = std.Io;

const workers_max = 7;
const BenchPool = slhdsa.Pool(workers_max);
const runs_default = 11;
const verify_runs = 201;
const runs_max = 201;
const threads_default = 5;
const message = "bench-parallel message";

/// Wall time, TSC cycles and CPU time of all threads of the process: on a
/// machine shared with other work the CPU time moves least.
const Sample = struct { nanoseconds: u64, cycles: u64, cpu_nanoseconds: u64 = 0 };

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

const Timer = struct {
    io: Io,
    start: Io.Timestamp,
    start_cycles: u64,
    start_cpu: Io.Timestamp,

    fn begin(io: Io) Timer {
        return .{ .io = io, .start = Io.Clock.awake.now(io), .start_cycles = rdtsc(), .start_cpu = Io.Clock.cpu_process.now(io) };
    }

    fn end(timer: Timer) Sample {
        const cycles = rdtsc() -% timer.start_cycles;
        const elapsed = timer.start.durationTo(Io.Clock.awake.now(timer.io));
        const cpu = timer.start_cpu.durationTo(Io.Clock.cpu_process.now(timer.io));
        return .{ .nanoseconds = @intCast(elapsed.nanoseconds), .cycles = cycles, .cpu_nanoseconds = @intCast(cpu.nanoseconds) };
    }
};

/// The fastest run: the least disturbed by other load on a shared machine.
fn minimumOf(samples: []const Sample) Sample {
    var minimum = samples[0];
    for (samples[1..]) |sample| {
        minimum.nanoseconds = @min(minimum.nanoseconds, sample.nanoseconds);
        minimum.cycles = @min(minimum.cycles, sample.cycles);
    }
    return minimum;
}

fn medianOf(samples: []const Sample) Sample {
    var nanoseconds: [runs_max]u64 = undefined;
    var cycles: [runs_max]u64 = undefined;
    var cpu_nanoseconds: [runs_max]u64 = undefined;
    for (samples, 0..) |sample, index| {
        nanoseconds[index] = sample.nanoseconds;
        cycles[index] = sample.cycles;
        cpu_nanoseconds[index] = sample.cpu_nanoseconds;
    }
    std.mem.sort(u64, nanoseconds[0..samples.len], {}, std.sort.asc(u64));
    std.mem.sort(u64, cycles[0..samples.len], {}, std.sort.asc(u64));
    std.mem.sort(u64, cpu_nanoseconds[0..samples.len], {}, std.sort.asc(u64));
    const middle = samples.len / 2;
    return .{ .nanoseconds = nanoseconds[middle], .cycles = cycles[middle], .cpu_nanoseconds = cpu_nanoseconds[middle] };
}

fn milliseconds(nanoseconds: u64) f64 {
    return @as(f64, @floatFromInt(nanoseconds)) / std.time.ns_per_ms;
}

const Mode = enum { sequential, sequential_verify_after_sign, uncached, cached, cached_unchecked, cached_full, coarse };

const Config = struct {
    name: []const u8,
    mode: Mode,
    threads: u32,
    options: slhdsa.ScheduledOptions = .{},
    samples: [runs_max]Sample = undefined,
};

const Bench = struct {
    io: Io,
    pools: []BenchPool,
    key_pair: *const Scheme.KeyPair,
    cache: *const Cached.Cache,
    cache_full: *const CachedFull.Cache,
    uncached_state: Uncached.State = .init,
    cached_state: Cached.State = .init,
    cached_full_state: CachedFull.State = .init,
    coarse_state: Coarse.State = .init,

    fn sign(self: *Bench, config: *const Config, signature: *Scheme.Signature) !void {
        const secret_key = &self.key_pair.secret_key;
        const pool = &self.pools[config.threads - 1];
        switch (config.mode) {
            .sequential => try Scheme.sign(secret_key, message, "", null, .{}, signature),
            .sequential_verify_after_sign => try Scheme.sign(secret_key, message, "", null, .{ .verify_after_sign = true }, signature),
            .uncached => try Uncached.sign(pool, &self.uncached_state, {}, secret_key, message, "", null, config.options, signature),
            .cached => try Cached.sign(pool, &self.cached_state, self.cache, secret_key, message, "", null, config.options, signature),
            .coarse => try Coarse.sign(pool, &self.coarse_state, {}, secret_key, message, "", null, config.options, signature),
            .cached_full => try CachedFull.sign(pool, &self.cached_full_state, self.cache_full, secret_key, message, "", null, config.options, signature),
            .cached_unchecked => {
                var options = config.options;
                options.check_cache = false;
                try Cached.sign(pool, &self.cached_state, self.cache, secret_key, message, "", null, options, signature);
            },
        }
    }
};

const Arguments = struct { runs: u32, threads_max: u32, cache_layers_3: bool };

fn parseArguments(args: std.process.Args) !Arguments {
    var arguments: Arguments = .{ .runs = runs_default, .threads_max = threads_default, .cache_layers_3 = false };
    var iterator = args.iterate();
    _ = iterator.skip();
    while (iterator.next()) |argument| {
        if (std.mem.eql(u8, argument, "--runs")) {
            arguments.runs = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--threads-max")) {
            arguments.threads_max = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--cache-layers-3")) {
            arguments.cache_layers_3 = true;
        } else return error.UnknownArgument;
    }
    if (arguments.runs == 0 or arguments.runs > runs_max) return error.RunsOutOfRange;
    if (arguments.threads_max == 0 or arguments.threads_max > BenchPool.threads_max) return error.ThreadsOutOfRange;
    return arguments;
}

fn buildConfigs(configs: []Config, threads_max: u32) []Config {
    var count: usize = 0;
    configs[count] = .{ .name = "sequential (core sign)", .mode = .sequential, .threads = 1 };
    count += 1;
    configs[count] = .{ .name = "sequential verify_after_sign", .mode = .sequential_verify_after_sign, .threads = 1 };
    count += 1;
    for (1..threads_max + 1) |threads| {
        configs[count] = .{ .name = "scheduled", .mode = .uncached, .threads = @intCast(threads) };
        count += 1;
    }
    for (1..threads_max + 1) |threads| {
        configs[count] = .{ .name = "cached 2 layers (checked)", .mode = .cached, .threads = @intCast(threads) };
        count += 1;
    }
    for ([_]u32{ 1, threads_max }) |threads| {
        configs[count] = .{ .name = "scheduled, whole trees as jobs", .mode = .coarse, .threads = threads };
        count += 1;
        configs[count] = .{ .name = "cached 2 layers, all nodes", .mode = .cached_full, .threads = threads };
        count += 1;
        configs[count] = .{ .name = "cached 2 layers unchecked", .mode = .cached_unchecked, .threads = threads };
        count += 1;
        configs[count] = .{ .name = "scheduled redundant_roots", .mode = .uncached, .threads = threads, .options = .{ .redundant_roots = true } };
        count += 1;
        configs[count] = .{ .name = "cached 2 layers redundant_roots", .mode = .cached, .threads = threads, .options = .{ .redundant_roots = true } };
        count += 1;
        configs[count] = .{ .name = "scheduled verify_after_sign", .mode = .uncached, .threads = threads, .options = .{ .verify_after_sign = true } };
        count += 1;
    }
    return configs[0..count];
}

fn timeCacheBuild(io: Io, writer: *Io.Writer, pool: *BenchPool, cache: anytype, secret_key: *const Scheme.SecretKey, redundant: bool) !void {
    const timer = Timer.begin(io);
    try cache.build(pool, secret_key, .{ .redundant = redundant });
    const sample = timer.end();
    const Cache = @typeInfo(@TypeOf(cache)).pointer.child;
    try writer.print("cache build 2 layers, nodes from height {d} ({d} B), {d} threads, redundant {}: {d:.1} ms, {d} cycles\n", .{
        Cache.lowest_stored_height, @sizeOf(Cache), pool.threadCount(), redundant, milliseconds(sample.nanoseconds), sample.cycles,
    });
    try writer.flush();
}

/// The third cache tier (all 2^18 layer-4 trees, nodes from height 5: about
/// 280 MB with the cached WOTS+ signatures): build time
/// with every thread and signing time on 1 and threads_max threads.
fn benchLargeCache(io: Io, writer: *Io.Writer, pools: []BenchPool, key_pair: *const Scheme.KeyPair, expected: *const Scheme.Signature, runs: u32) !void {
    const memory = try std.heap.page_allocator.create(CachedLarge.Cache);
    defer std.heap.page_allocator.destroy(memory);
    comptime std.debug.assert(CachedLarge.Cache.trees_inline);
    const pool = &pools[pools.len - 1];
    const timer = Timer.begin(io);
    try memory.build(pool, &key_pair.secret_key, .{ .redundant = false });
    const sample = timer.end();
    try writer.print("cache build 3 layers ({d} B), {d} threads, redundant false: {d:.1} s\n", .{
        @sizeOf(CachedLarge.Cache), pool.threadCount(), milliseconds(sample.nanoseconds) / std.time.ms_per_s,
    });
    try writer.flush();
    var state: CachedLarge.State = .init;
    var signature: Scheme.Signature = undefined;
    for ([_]usize{ 0, pools.len - 1 }) |pool_index| {
        var samples: [runs_max]Sample = undefined;
        for (samples[0..runs]) |*run_sample| {
            const sign_timer = Timer.begin(io);
            try CachedLarge.sign(&pools[pool_index], &state, memory, &key_pair.secret_key, message, "", null, .{}, &signature);
            run_sample.* = sign_timer.end();
            if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
        }
        const median = medianOf(samples[0..runs]);
        try writer.print("{s:<34} {d:>8} {d:>10.3} {d:>14} {d:>10.3}\n", .{
            "cached 3 layers (checked)", pools[pool_index].threadCount(), milliseconds(median.nanoseconds), median.cycles, milliseconds(minimumOf(samples[0..runs]).nanoseconds),
        });
    }
    memory.zeroize();
    try writer.flush();
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arguments = try parseArguments(init.minimal.args);
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    const cores = std.Thread.getCpuCount() catch 0;
    try writer.print("{s}; {d} logical cores; target {s} {s}, optimize {s}; runs {d} interleaved\n", .{
        Scheme.params.name, cores, @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode), arguments.runs,
    });
    try writer.flush();

    var pools: [BenchPool.threads_max]BenchPool = undefined;
    for (pools[0..arguments.threads_max], 0..) |*pool, index| try pool.init(io, @intCast(index));
    defer for (pools[0..arguments.threads_max]) |*pool| pool.deinit();

    const sk_seed: Scheme.Seed = @splat(0x01);
    const sk_prf: Scheme.Seed = @splat(0x02);
    const pk_seed: Scheme.Seed = @splat(0x03);
    const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, "", null, .{}, &expected);

    const cache = try std.heap.page_allocator.create(Cached.Cache);
    defer std.heap.page_allocator.destroy(cache);
    defer cache.zeroize();
    try timeCacheBuild(io, writer, &pools[0], cache, &key_pair.secret_key, false);
    try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache, &key_pair.secret_key, false);
    try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache, &key_pair.secret_key, true);
    const cache_full = try std.heap.page_allocator.create(CachedFull.Cache);
    defer std.heap.page_allocator.destroy(cache_full);
    defer cache_full.zeroize();
    try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache_full, &key_pair.secret_key, false);

    var config_storage: [32]Config = undefined;
    const configs = buildConfigs(&config_storage, arguments.threads_max);
    var bench: Bench = .{ .io = io, .pools = pools[0..arguments.threads_max], .key_pair = &key_pair, .cache = cache, .cache_full = cache_full };
    var signature: Scheme.Signature = undefined;
    for (0..arguments.runs) |run| {
        for (configs) |*config| {
            const timer = Timer.begin(io);
            try bench.sign(config, &signature);
            config.samples[run] = timer.end();
            if (!std.mem.eql(u8, &signature, &expected)) return error.SignatureMismatch;
        }
    }
    try writer.print("{s:<34} {s:>8} {s:>10} {s:>14} {s:>10} {s:>14}\n", .{ "sign", "threads", "median ms", "median cycles", "min ms", "median cpu ms" });
    for (configs) |*config| {
        const median = medianOf(config.samples[0..arguments.runs]);
        const minimum = minimumOf(config.samples[0..arguments.runs]);
        try writer.print("{s:<34} {d:>8} {d:>10.3} {d:>14} {d:>10.3} {d:>14.3}\n", .{
            config.name, config.threads, milliseconds(median.nanoseconds), median.cycles, milliseconds(minimum.nanoseconds), milliseconds(median.cpu_nanoseconds),
        });
    }
    try writer.flush();

    var verify_samples: [verify_runs]Sample = undefined;
    for (&verify_samples) |*sample| {
        const timer = Timer.begin(io);
        const valid = try Scheme.verify(&key_pair.public_key, message, "", &expected);
        sample.* = timer.end();
        if (!valid) return error.VerifyFailed;
    }
    const verify_median = medianOf(&verify_samples);
    try writer.print("{s:<34} {d:>8} {d:>10.3} {d:>14} {d:>10.3}\n", .{
        "verify", 1, milliseconds(verify_median.nanoseconds), verify_median.cycles, milliseconds(minimumOf(&verify_samples).nanoseconds),
    });
    try writer.flush();

    if (arguments.cache_layers_3) try benchLargeCache(io, writer, pools[0..arguments.threads_max], &key_pair, &expected, arguments.runs);
}
