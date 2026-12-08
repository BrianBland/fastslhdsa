//! zig build bench-ops -Doptimize=ReleaseFast [-- --runs N --raw --only NAME]: SLH-DSA-SHA2-128s
//! keygen, signing on one thread (sequential, scheduled uncached and scheduled with the
//! two-layer key cache), each hardened and unhardened (_unh), verify and the XMSS leaf kernel, with wall time and the user-mode
//! cycles and instructions of the calling thread from the performance counters. Counters move
//! far less than wall time when other work shares the machine, so A/B comparisons should read
//! both. --raw prints one line per sample (name, nanoseconds, cycles, instructions) for scripts
//! that interleave two binaries run by run.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const Scheme = slhdsa.SlhDsaSha2_128s;
const Uncached = Scheme.Scheduled(0);
const Cached = Scheme.Scheduled(2);
const Address = slhdsa.address.Address;
const sign_params = Scheme.params;
const Io = std.Io;
const linux = std.os.linux;

const runs_default = 9;
const runs_max = 401;
/// Verifications per sample, so a sample spans enough time for the counter reads not to matter.
const verify_batch = 16;
const leaves_batch = 16;
/// The leaves row reports per this many lane-compressions, so the fractions show.
const leaves_scale = 100;
const BenchPool = slhdsa.Pool(1);
const message = "bench-ops message";

const Kernels = if (slhdsa.kernels.enabled(sign_params)) slhdsa.kernels.TreesOf(sign_params) else void;
const kernel_lanes = if (Kernels == void) 1 else Kernels.lanes;
const kernel_lanes_log2 = std.math.log2_int(usize, kernel_lanes);
const block_bytes = 64;
const compressed_address_bytes = 22;
const padding_bytes_min = 9;
/// Compressions per XMSS leaf: len chains of PRF and w - 1 F, then T_len over len n-byte ends.
const xmss_leaf_compressions = sign_params.len() * sign_params.w() + t_len_blocks;
const t_len_blocks = (compressed_address_bytes + sign_params.len() * sign_params.n + padding_bytes_min + block_bytes - 1) / block_bytes;

/// One hardware counter of the calling thread, user mode only; fd < 0 when unavailable.
const Counter = struct {
    fd: i32,

    fn open(config: linux.PERF.COUNT.HW) Counter {
        var attributes: linux.perf_event_attr = .{
            .type = .HARDWARE,
            .config = @backingInt(config),
            .flags = .{ .exclude_kernel = true, .exclude_hv = true },
        };
        const result = linux.perf_event_open(&attributes, 0, -1, -1, 0);
        if (linux.errno(result) != .SUCCESS) return .{ .fd = -1 };
        return .{ .fd = @intCast(result) };
    }

    fn read(counter: Counter) u64 {
        if (counter.fd < 0) return 0;
        var value: u64 = 0;
        const result = linux.read(counter.fd, std.mem.asBytes(&value), @sizeOf(u64));
        if (linux.errno(result) != .SUCCESS) return 0;
        return value;
    }
};

const Sample = struct { nanoseconds: u64, cycles: u64, instructions: u64 };

const Meter = struct {
    io: Io,
    cycles: Counter,
    instructions: Counter,

    const Start = struct { time: Io.Timestamp, cycles: u64, instructions: u64 };

    fn begin(meter: *const Meter) Start {
        const instructions = meter.instructions.read();
        const cycles = meter.cycles.read();
        return .{ .time = Io.Clock.awake.now(meter.io), .cycles = cycles, .instructions = instructions };
    }

    /// The sample since start, per one of divisor repetitions.
    fn end(meter: *const Meter, start: Start, divisor: u64) Sample {
        return meter.endScaled(start, 1, divisor);
    }

    /// The sample since start times scale, per one of divisor repetitions.
    fn endScaled(meter: *const Meter, start: Start, scale: u64, divisor: u64) Sample {
        const elapsed = start.time.durationTo(Io.Clock.awake.now(meter.io));
        const cycles = meter.cycles.read() -% start.cycles;
        const instructions = meter.instructions.read() -% start.instructions;
        return .{
            .nanoseconds = @as(u64, @intCast(elapsed.nanoseconds)) * scale / divisor,
            .cycles = cycles * scale / divisor,
            .instructions = instructions * scale / divisor,
        };
    }
};

const Op = enum { keygen, sign, sign_unh, sign_scheduled, sign_scheduled_unh, sign_cached, sign_cached_unh, verify, leaves };

const Arguments = struct { runs: u32, raw: bool, only: ?Op };

fn parseArguments(args: std.process.Args) !Arguments {
    var arguments: Arguments = .{ .runs = runs_default, .raw = false, .only = null };
    var iterator = args.iterate();
    _ = iterator.skip();
    while (iterator.next()) |argument| {
        if (std.mem.eql(u8, argument, "--runs")) {
            arguments.runs = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--raw")) {
            arguments.raw = true;
        } else if (std.mem.eql(u8, argument, "--only")) {
            arguments.only = std.meta.stringToEnum(Op, iterator.next() orelse return error.MissingValue) orelse return error.UnknownOp;
        } else return error.UnknownArgument;
    }
    if (arguments.runs == 0 or arguments.runs > runs_max) return error.RunsOutOfRange;
    return arguments;
}

const Bench = struct {
    meter: *const Meter,
    pool: *BenchPool,
    key_pair: *const Scheme.KeyPair,
    cache: *const Cached.Cache,
    expected: *const Scheme.Signature,
    uncached_state: Uncached.State = .init,
    cached_state: Cached.State = .init,
    run: u32 = 0,

    fn measure(bench: *Bench, op: Op) !Sample {
        switch (op) {
            .keygen => return bench.keygen(),
            .sign, .sign_unh, .sign_scheduled, .sign_scheduled_unh, .sign_cached, .sign_cached_unh => return bench.sign(op),
            .verify => return bench.verify(),
            .leaves => return bench.leaves(),
        }
    }

    fn keygen(bench: *Bench) Sample {
        const seed: Scheme.Seed = @splat(@truncate(bench.run));
        const start = bench.meter.begin();
        const key_pair = Scheme.keyGenInternal(&seed, &seed, &seed);
        const sample = bench.meter.end(start, 1);
        std.mem.doNotOptimizeAway(&key_pair);
        return sample;
    }

    fn sign(bench: *Bench, op: Op) !Sample {
        var signature: Scheme.Signature = undefined;
        const secret_key = &bench.key_pair.secret_key;
        const start = bench.meter.begin();
        switch (op) {
            .sign => try Scheme.sign(secret_key, message, "", null, &signature),
            .sign_scheduled => try Uncached.sign(bench.pool, &bench.uncached_state, {}, secret_key, message, "", null, &signature),
            .sign_cached => try Cached.sign(bench.pool, &bench.cached_state, bench.cache, secret_key, message, "", null, &signature),
            .sign_unh => try Scheme.Unhardened.sign(secret_key, message, "", null, &signature),
            .sign_scheduled_unh => try Uncached.Unhardened.sign(bench.pool, &bench.uncached_state, {}, secret_key, message, "", null, &signature),
            .sign_cached_unh => try Cached.Unhardened.sign(bench.pool, &bench.cached_state, bench.cache, secret_key, message, "", null, &signature),
            .keygen, .verify, .leaves => unreachable,
        }
        const sample = bench.meter.end(start, 1);
        if (!std.mem.eql(u8, &signature, bench.expected)) return error.SignatureMismatch;
        return sample;
    }

    fn verify(bench: *Bench) !Sample {
        const start = bench.meter.begin();
        var valid = true;
        for (0..verify_batch) |_| {
            const one = try Scheme.verify(&bench.key_pair.public_key, message, "", bench.expected);
            valid = valid and one;
        }
        const sample = bench.meter.end(start, verify_batch);
        if (!valid) return error.VerifyFailed;
        return sample;
    }

    /// Cost per leaves_scale lane-compressions of the XMSS leaf kernel (lanes leaves and
    /// their subtree).
    fn leaves(bench: *Bench) Sample {
        if (Kernels == void) return .{ .nanoseconds = 0, .cycles = 0, .instructions = 0 };
        const n = sign_params.n;
        const secret_key = &bench.key_pair.secret_key;
        const context = Scheme.Hash.init(secret_key[2 * n .. 3 * n]);
        const kernel_context = Kernels.Context.init(&context, secret_key[0..n]);
        var tree_address: Address = .{};
        tree_address.setLayerAddress(1);
        tree_address.setTreeAddress(3);
        var root: [n]u8 = undefined;
        var auth: [kernel_lanes_log2][n]u8 = undefined;
        const start = bench.meter.begin();
        for (0..leaves_batch) |repetition| {
            Kernels.subtree(.xmss, kernel_lanes_log2, &kernel_context, &tree_address, @intCast(repetition % 8), null, &auth, null, &root);
            std.mem.doNotOptimizeAway(&root);
        }
        return bench.meter.endScaled(start, leaves_scale, leaves_batch * kernel_lanes * xmss_leaf_compressions);
    }
};

fn medianOf(samples: []const Sample, comptime field: []const u8) u64 {
    var values: [runs_max]u64 = undefined;
    for (samples, 0..) |sample, index| values[index] = @field(sample, field);
    std.mem.sort(u64, values[0..samples.len], {}, std.sort.asc(u64));
    return values[samples.len / 2];
}

fn minimumOf(samples: []const Sample, comptime field: []const u8) u64 {
    var minimum: u64 = std.math.maxInt(u64);
    for (samples) |sample| minimum = @min(minimum, @field(sample, field));
    return minimum;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arguments = try parseArguments(init.minimal.args);
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    const meter: Meter = .{ .io = io, .cycles = .open(.CPU_CYCLES), .instructions = .open(.INSTRUCTIONS) };
    if (!arguments.raw) {
        const counters = if (meter.cycles.fd >= 0) "user-mode" else "unavailable";
        try writer.print("{s}; target {s} {s}, optimize {s}; counters {s}; runs {d}\n", .{
            sign_params.name, @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode), counters, arguments.runs,
        });
        try writer.flush();
    }
    var pool: BenchPool = undefined;
    try pool.init(io, 0);
    defer pool.deinit();
    const sk_seed: Scheme.Seed = @splat(0x01);
    const sk_prf: Scheme.Seed = @splat(0x02);
    const pk_seed: Scheme.Seed = @splat(0x03);
    const key_pair = Scheme.keyGenInternal(&sk_seed, &sk_prf, &pk_seed);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, "", null, &expected);
    const cache = try std.heap.page_allocator.create(Cached.Cache);
    defer std.heap.page_allocator.destroy(cache);
    defer cache.zeroize();
    const wants_cache = arguments.only == null or arguments.only.? == .sign_cached or arguments.only.? == .sign_cached_unh;
    if (wants_cache) try cache.build(&pool, &key_pair.secret_key);
    var bench: Bench = .{ .meter = &meter, .pool = &pool, .key_pair = &key_pair, .cache = cache, .expected = &expected };
    const ops = comptime std.enums.values(Op);
    var samples: [ops.len][runs_max]Sample = undefined;
    for (0..arguments.runs) |run| {
        bench.run = @intCast(run);
        for (ops, 0..) |op, index| {
            if (arguments.only) |only| if (only != op) continue;
            samples[index][run] = try bench.measure(op);
        }
    }
    for (ops, 0..) |op, index| {
        if (arguments.only) |only| if (only != op) continue;
        const taken = samples[index][0..arguments.runs];
        if (arguments.raw) {
            for (taken) |sample| try writer.print("{s} {d} {d} {d}\n", .{ @tagName(op), sample.nanoseconds, sample.cycles, sample.instructions });
            continue;
        }
        try writer.print("{s:<18} median {d:>11} ns {d:>11} cycles {d:>11} instr   min {d:>11} ns {d:>11} cycles\n", .{
            @tagName(op),                    medianOf(taken, "nanoseconds"),  medianOf(taken, "cycles"),
            medianOf(taken, "instructions"), minimumOf(taken, "nanoseconds"), minimumOf(taken, "cycles"),
        });
    }
    try writer.flush();
}
