//! zig build bench-parallel -Doptimize=ReleaseFast [-Dunsafe_unhardened_bench=true]
//! [-- --runs N --threads-max T --cache-layers-3 --scaling --trace N --trace-idle-ms M]:
//! SLH-DSA-SHA2-128s signing on 1..T threads with and without the key cache,
//! cache build time and verify; with -Dunsafe_unhardened_bench=true every
//! signing and cache build row also runs without its self-checks. Configurations are interleaved run by run; medians in ms and
//! TSC cycles. Every signature is checked byte for byte against sequential
//! signing. T independent sequential signatures at once give this machine's
//! floor for T-thread signing (shared cores, frequency). --scaling keeps the
//! thread-count rows only. --trace N instead times N signatures per
//! configuration phase by phase, from TSC stamps on every job, and the CPU
//! idle workers burn in the M ms (default 20) after each.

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
const unhardened_available = slhdsa.hardening.unhardened_available;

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

    /// The process CPU time from begin through a settle_ms sleep after the
    /// signature: workers' time reaches the process clock only at their
    /// next scheduler tick or sleep, and idle spinning is part of the cost.
    fn settledCpuNanoseconds(timer: Timer) !u64 {
        try timer.io.sleep(.fromMilliseconds(settle_ms), .awake);
        return @intCast(timer.start_cpu.durationTo(Io.Clock.cpu_process.now(timer.io)).nanoseconds);
    }
};

/// Longer than a scheduler tick (4 ms at 250 Hz) plus a worker's spin budget.
const settle_ms = 10;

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

const Mode = enum { sequential, sequential_unhardened, uncached, uncached_unhardened, cached, cached_unhardened, cached_full, coarse, independent };

const Config = struct {
    name: []const u8,
    mode: Mode,
    threads: u32,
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
            .sequential => try Scheme.sign(secret_key, message, "", null, signature),
            .sequential_unhardened => if (comptime unhardened_available) try Scheme.Unhardened.sign(secret_key, message, "", null, signature) else unreachable,
            .uncached => try Uncached.sign(pool, &self.uncached_state, {}, secret_key, message, "", null, signature),
            .uncached_unhardened => if (comptime unhardened_available) try Uncached.Unhardened.sign(pool, &self.uncached_state, {}, secret_key, message, "", null, signature) else unreachable,
            .cached => try Cached.sign(pool, &self.cached_state, self.cache, secret_key, message, "", null, signature),
            .cached_unhardened => if (comptime unhardened_available) try Cached.Unhardened.sign(pool, &self.cached_state, self.cache, secret_key, message, "", null, signature) else unreachable,
            .coarse => try Coarse.sign(pool, &self.coarse_state, {}, secret_key, message, "", null, signature),
            .cached_full => try CachedFull.sign(pool, &self.cached_full_state, self.cache_full, secret_key, message, "", null, signature),
            .independent => {
                var batch: Independent = .{ .secret_key = secret_key };
                pool.run(&batch, Independent.sign, config.threads);
                if (batch.failed.load(.acquire)) return error.SignFailed;
                signature.* = batch.signatures[0];
            },
        }
    }
};

/// One sequential signature per thread at once: wall time of the slowest,
/// the floor for one scheduled signature times the thread count on this
/// machine (shared cores, frequency and memory bandwidth included).
const Independent = struct {
    secret_key: *const Scheme.SecretKey,
    signatures: [BenchPool.threads_max]Scheme.Signature = undefined,
    failed: std.atomic.Value(bool) = .init(false),

    fn sign(self: *Independent, job_index: u32) void {
        Scheme.sign(self.secret_key, message, "", null, &self.signatures[job_index]) catch self.failed.store(true, .release);
    }
};

const Arguments = struct { runs: u32, threads_max: u32, cache_layers_3: bool, trace_runs: u32, trace_idle_ms: u32, scaling_only: bool, spin_nanoseconds: u64 };

fn parseArguments(args: std.process.Args) !Arguments {
    var arguments: Arguments = .{ .runs = runs_default, .threads_max = threads_default, .cache_layers_3 = false, .trace_runs = 0, .trace_idle_ms = trace_idle_ms_default, .scaling_only = false, .spin_nanoseconds = slhdsa.pool.spin_nanoseconds_default };
    var iterator = args.iterate();
    _ = iterator.skip();
    while (iterator.next()) |argument| {
        if (std.mem.eql(u8, argument, "--runs")) {
            arguments.runs = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--threads-max")) {
            arguments.threads_max = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--trace")) {
            arguments.trace_runs = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--trace-idle-ms")) {
            arguments.trace_idle_ms = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--spin-us")) {
            const microseconds = try std.fmt.parseInt(u64, iterator.next() orelse return error.MissingValue, 10);
            arguments.spin_nanoseconds = microseconds * std.time.ns_per_us;
        } else if (std.mem.eql(u8, argument, "--scaling")) {
            arguments.scaling_only = true;
        } else if (std.mem.eql(u8, argument, "--cache-layers-3")) {
            arguments.cache_layers_3 = true;
        } else return error.UnknownArgument;
    }
    if (arguments.runs == 0 or arguments.runs > runs_max) return error.RunsOutOfRange;
    if (arguments.trace_runs > runs_max) return error.RunsOutOfRange;
    if (arguments.threads_max == 0 or arguments.threads_max > BenchPool.threads_max) return error.ThreadsOutOfRange;
    return arguments;
}

fn buildConfigs(configs: []Config, threads_max: u32, scaling_only: bool) []Config {
    var count: usize = 0;
    configs[count] = .{ .name = "sequential (core sign)", .mode = .sequential, .threads = 1 };
    count += 1;
    if (unhardened_available) {
        configs[count] = .{ .name = "sequential unhardened", .mode = .sequential_unhardened, .threads = 1 };
        count += 1;
    }
    configs[count] = .{ .name = "independent sequential, wall", .mode = .independent, .threads = threads_max };
    count += 1;
    for (1..threads_max + 1) |threads| {
        configs[count] = .{ .name = "scheduled", .mode = .uncached, .threads = @intCast(threads) };
        count += 1;
        if (!unhardened_available) continue;
        configs[count] = .{ .name = "scheduled unhardened", .mode = .uncached_unhardened, .threads = @intCast(threads) };
        count += 1;
    }
    for (1..threads_max + 1) |threads| {
        configs[count] = .{ .name = "cached 2 layers", .mode = .cached, .threads = @intCast(threads) };
        count += 1;
        if (!unhardened_available) continue;
        configs[count] = .{ .name = "cached 2 layers unhardened", .mode = .cached_unhardened, .threads = @intCast(threads) };
        count += 1;
    }
    if (scaling_only) return configs[0..count];
    for ([_]u32{ 1, threads_max }) |threads| {
        configs[count] = .{ .name = "scheduled, whole trees as jobs", .mode = .coarse, .threads = threads };
        count += 1;
        configs[count] = .{ .name = "cached 2 layers, all nodes", .mode = .cached_full, .threads = threads };
        count += 1;
    }
    return configs[0..count];
}

fn timeCacheBuild(io: Io, writer: *Io.Writer, pool: *BenchPool, cache: anytype, secret_key: *const Scheme.SecretKey, comptime mode: slhdsa.hardening.Mode) !void {
    const timer = Timer.begin(io);
    try cache.buildMode(pool, secret_key, mode);
    const sample = timer.end();
    const Cache = @typeInfo(@TypeOf(cache)).pointer.child;
    try writer.print("cache build 2 layers, nodes from height {d} ({d} B), {d} threads, {s}: {d:.1} ms, {d} cycles\n", .{
        Cache.lowest_stored_height, @sizeOf(Cache), pool.threadCount(), @tagName(mode), milliseconds(sample.nanoseconds), sample.cycles,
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
    try memory.build(pool, &key_pair.secret_key);
    const sample = timer.end();
    try writer.print("cache build 3 layers ({d} B), {d} threads, hardened: {d:.1} s\n", .{
        @sizeOf(CachedLarge.Cache), pool.threadCount(), milliseconds(sample.nanoseconds) / std.time.ms_per_s,
    });
    try writer.flush();
    var state: CachedLarge.State = .init;
    var signature: Scheme.Signature = undefined;
    for ([_]usize{ 0, pools.len - 1 }) |pool_index| {
        var samples: [runs_max]Sample = undefined;
        for (samples[0..runs]) |*run_sample| {
            const sign_timer = Timer.begin(io);
            try CachedLarge.sign(&pools[pool_index], &state, memory, &key_pair.secret_key, message, "", null, &signature);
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
    for (pools[0..arguments.threads_max], 0..) |*pool, index| try pool.initOptions(io, @intCast(index), .{ .spin_nanoseconds = arguments.spin_nanoseconds });
    defer for (pools[0..arguments.threads_max]) |*pool| pool.deinit();

    const sk_seed: Scheme.Seed = @splat(0x01);
    const sk_prf: Scheme.Seed = @splat(0x02);
    const pk_seed: Scheme.Seed = @splat(0x03);
    const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, "", null, &expected);

    const cache = try std.heap.page_allocator.create(Cached.Cache);
    defer std.heap.page_allocator.destroy(cache);
    defer cache.zeroize();
    if (unhardened_available) {
        try timeCacheBuild(io, writer, &pools[0], cache, &key_pair.secret_key, .unhardened);
        try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache, &key_pair.secret_key, .unhardened);
    }
    try timeCacheBuild(io, writer, &pools[0], cache, &key_pair.secret_key, .hardened);
    try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache, &key_pair.secret_key, .hardened);
    const cache_full = try std.heap.page_allocator.create(CachedFull.Cache);
    defer std.heap.page_allocator.destroy(cache_full);
    defer cache_full.zeroize();
    try timeCacheBuild(io, writer, &pools[arguments.threads_max - 1], cache_full, &key_pair.secret_key, .hardened);

    var config_storage: [64]Config = undefined;
    const configs = buildConfigs(&config_storage, arguments.threads_max, arguments.scaling_only);
    var bench: Bench = .{ .io = io, .pools = pools[0..arguments.threads_max], .key_pair = &key_pair, .cache = cache, .cache_full = cache_full };
    if (arguments.trace_runs > 0) {
        for ([_]Mode{ .uncached, .cached }) |mode| {
            for ([_]u32{ 1, arguments.threads_max }) |threads| try traceSignatures(io, writer, &bench, mode, threads, &arguments, &expected);
        }
        return;
    }
    var signature: Scheme.Signature = undefined;
    for (0..arguments.runs) |run| {
        for (configs) |*config| {
            const timer = Timer.begin(io);
            try bench.sign(config, &signature);
            config.samples[run] = timer.end();
            config.samples[run].cpu_nanoseconds = try timer.settledCpuNanoseconds();
            if (!std.mem.eql(u8, &signature, &expected)) return error.SignatureMismatch;
        }
    }
    try writer.print("{s:<34} {s:>8} {s:>10} {s:>14} {s:>10} {s:>14}\n", .{ "sign", "threads", "median ms", "median cycles", "min ms", "cpu ms settled" });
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

/// --trace: one timeline per signature through a runner that wraps the
/// pool and stamps every job with the TSC and the thread that ran it.
const trace_jobs_max = 512;
/// Tree jobs, then WOTS+ jobs: the batches of one checked signature.
const trace_batches_max = 2;
/// Distinct threads a process may stamp: every worker of every bench pool and the caller.
const trace_thread_slots_max = 64;

const JobRecord = struct { thread: u32, start: u64, end: u64 };
const BatchRecord = struct { start: u64, end: u64, job_count: u32, jobs: [trace_jobs_max]JobRecord };

var trace_thread_next: std.atomic.Value(u32) = .init(0);
threadlocal var trace_thread_slot: ?u32 = null;

fn traceThreadSlot() u32 {
    if (trace_thread_slot) |slot| return slot;
    const slot = trace_thread_next.fetchAdd(1, .monotonic);
    std.debug.assert(slot < trace_thread_slots_max);
    trace_thread_slot = slot;
    return slot;
}

const TracingRunner = struct {
    pool: *BenchPool,
    batch_count: u32 = 0,
    batches: [trace_batches_max]BatchRecord = undefined,

    pub fn threadCount(self: *const TracingRunner) u32 {
        return self.pool.threadCount();
    }

    pub fn run(self: *TracingRunner, context: anytype, comptime function: fn (@TypeOf(context), u32) void, job_count: u32) void {
        std.debug.assert(self.batch_count < trace_batches_max);
        std.debug.assert(job_count <= trace_jobs_max);
        const Wrapped = struct {
            inner: @TypeOf(context),
            batch: *BatchRecord,
            fn call(wrapped: *const @This(), job_index: u32) void {
                const start = rdtsc();
                function(wrapped.inner, job_index);
                wrapped.batch.jobs[job_index] = .{ .thread = traceThreadSlot(), .start = start, .end = rdtsc() };
            }
        };
        const batch = &self.batches[self.batch_count];
        self.batch_count += 1;
        batch.job_count = job_count;
        const wrapped: Wrapped = .{ .inner = context, .batch = batch };
        batch.start = rdtsc();
        self.pool.run(&wrapped, Wrapped.call, job_count);
        batch.end = rdtsc();
    }
};

/// Per batch, in TSC cycles: wall, the summed job time, the latest first
/// job start (worker wake-up), the spread of the threads' last job ends
/// (imbalance), and the time from the last job end to the batch's return.
const BatchStats = struct { wall: u64, busy: u64, wake_max: u64, imbalance: u64, tail: u64, threads: u64 };

fn batchStats(batch: *const BatchRecord) BatchStats {
    var first_start: [trace_thread_slots_max]u64 = @splat(std.math.maxInt(u64));
    var last_end: [trace_thread_slots_max]u64 = @splat(0);
    var busy: u64 = 0;
    var threads_seen: u64 = 0;
    for (batch.jobs[0..batch.job_count]) |job| {
        busy += job.end - job.start;
        if (last_end[job.thread] == 0) threads_seen += 1;
        first_start[job.thread] = @min(first_start[job.thread], job.start);
        last_end[job.thread] = @max(last_end[job.thread], job.end);
    }
    var wake_max: u64 = 0;
    var end_min: u64 = std.math.maxInt(u64);
    var end_max: u64 = 0;
    for (first_start, last_end) |start, end| {
        if (end == 0) continue;
        wake_max = @max(wake_max, start - batch.start);
        end_min = @min(end_min, end);
        end_max = @max(end_max, end);
    }
    return .{ .wall = batch.end - batch.start, .busy = busy, .wake_max = wake_max, .imbalance = end_max - end_min, .tail = batch.end - end_max, .threads = threads_seen };
}

const trace_fields = [_][]const u8{ "total", "before trees", "trees wall", "trees busy/threads", "trees wake max", "trees imbalance", "trees tail", "combine", "wots wall", "wots busy", "after wots", "cpu ns", "idle cpu ns", "cpu with idle ns" };
/// Pause after each traced signature: idle workers' CPU in it is spin waste,
/// and the next signature starts with workers as a sporadic caller finds them.
const trace_idle_ms_default = 20;

/// Process CPU time while the caller sleeps idle_ms: what idle workers burn.
fn idleCpuNanoseconds(io: Io, idle_ms: u32) !u64 {
    if (idle_ms == 0) return 0;
    const cpu_start = Io.Clock.cpu_process.now(io);
    try io.sleep(.fromMilliseconds(idle_ms), .awake);
    return @intCast(cpu_start.durationTo(Io.Clock.cpu_process.now(io)).nanoseconds);
}

fn traceSignatures(io: Io, writer: *Io.Writer, bench: *Bench, mode: Mode, threads: u32, arguments: *const Arguments, expected: *const Scheme.Signature) !void {
    const runs = arguments.trace_runs;
    var values: [trace_fields.len][runs_max]u64 = undefined;
    var signature: Scheme.Signature = undefined;
    for (0..runs) |run| {
        var runner: TracingRunner = .{ .pool = &bench.pools[threads - 1] };
        const timer = Timer.begin(io);
        switch (mode) {
            .uncached => try Uncached.sign(&runner, &bench.uncached_state, {}, &bench.key_pair.secret_key, message, "", null, &signature),
            .cached => try Cached.sign(&runner, &bench.cached_state, bench.cache, &bench.key_pair.secret_key, message, "", null, &signature),
            else => unreachable,
        }
        const sample = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
        std.debug.assert(runner.batch_count == trace_batches_max);
        const trees = batchStats(&runner.batches[0]);
        const wots = batchStats(&runner.batches[1]);
        const idle_cpu = try idleCpuNanoseconds(io, arguments.trace_idle_ms);
        const fields = [trace_fields.len]u64{
            sample.cycles,                                                  runner.batches[0].start -% timer.start_cycles,
            trees.wall,                                                     trees.busy / threads,
            trees.wake_max,                                                 trees.imbalance,
            trees.tail,                                                     runner.batches[1].start - runner.batches[0].end,
            wots.wall,                                                      wots.busy,
            (timer.start_cycles +% sample.cycles) -% runner.batches[1].end, sample.cpu_nanoseconds,
            idle_cpu,                                                       sample.cpu_nanoseconds + idle_cpu,
        };
        for (&values, fields) |*column, value| column[run] = value;
    }
    try writer.print("trace {s}, {d} threads, {d} runs, {d} ms idle after each (TSC cycles): median / min / max\n", .{ @tagName(mode), threads, runs, arguments.trace_idle_ms });
    for (trace_fields, &values) |name, *column| {
        std.mem.sort(u64, column[0..runs], {}, std.sort.asc(u64));
        try writer.print("  {s:<20} {d:>10} {d:>10} {d:>10}\n", .{ name, column[runs / 2], column[0], column[runs - 1] });
    }
    try writer.flush();
}
