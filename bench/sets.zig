//! zig build bench-sets -Doptimize=ReleaseFast [-Dunsafe_unhardened_bench=true] [-- --set NAME
//! --runs N --phases --threads T --cached --verify-only --verify-phases]: keygen, sign and verify of every
//! SLH-DSA-SHA2 parameter set on one thread; with --threads T also scheduled signing on a pool
//! of T threads ("sched"), and with --cached on the 2-layer key cache ("cached", after its
//! build); with -Dunsafe_unhardened_bench=true each signing row also runs without its
//! self-checks ("-unh"); --verify-only times verification alone, --verify-phases its phases. Each operation reports the
//! median and fastest wall time and TSC cycles, and the median user-mode cycles and
//! instructions of the calling thread from the kernel's performance counters when the system
//! grants them.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const linux = std.os.linux;
const Io = std.Io;

const sets = .{
    slhdsa.SlhDsaSha2_128s, slhdsa.SlhDsaSha2_128f, slhdsa.SlhDsaSha2_192s,
    slhdsa.SlhDsaSha2_192f, slhdsa.SlhDsaSha2_256s, slhdsa.SlhDsaSha2_256f,
};
/// Every logical core of a two-socket server.
const workers_max = 191;
const BenchPool = slhdsa.Pool(workers_max);
const cached_layers = 2;
const unhardened_available = slhdsa.hardening.unhardened_available;
const runs_default = 9;
const runs_max = 401;
const verify_runs_factor = 10;
const message_bytes = 32;

const Sample = struct { nanoseconds: u64, cycles: u64, user_cycles: u64, user_instructions: u64 };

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

/// A user-mode hardware counter of this thread, or none when perf events are unavailable.
const Counter = struct {
    fd: ?linux.fd_t,

    fn open(config: linux.PERF.COUNT.HW) Counter {
        if (builtin.os.tag != .linux) return .{ .fd = null };
        var attr: linux.perf_event_attr = .{ .type = .HARDWARE, .config = @backingInt(config) };
        attr.flags.exclude_kernel = true;
        attr.flags.exclude_hv = true;
        const result = linux.perf_event_open(&attr, 0, -1, -1, 0);
        if (linux.errno(result) != .SUCCESS) return .{ .fd = null };
        return .{ .fd = @intCast(result) };
    }

    fn read(counter: Counter) u64 {
        const fd = counter.fd orelse return 0;
        var value: u64 = 0;
        const result = linux.read(fd, std.mem.asBytes(&value), @sizeOf(u64));
        if (linux.errno(result) != .SUCCESS) return 0;
        return value;
    }
};

const Counters = struct { cycles: Counter, instructions: Counter };

const Timer = struct {
    io: Io,
    counters: *const Counters,
    start: Io.Timestamp,
    start_tsc: u64,
    start_cycles: u64,
    start_instructions: u64,

    fn begin(io: Io, counters: *const Counters) Timer {
        return .{
            .io = io,
            .counters = counters,
            .start_cycles = counters.cycles.read(),
            .start_instructions = counters.instructions.read(),
            .start = Io.Clock.awake.now(io),
            .start_tsc = rdtsc(),
        };
    }

    fn end(timer: Timer) Sample {
        const tsc = rdtsc() -% timer.start_tsc;
        const elapsed = timer.start.durationTo(Io.Clock.awake.now(timer.io));
        return .{
            .nanoseconds = @intCast(elapsed.nanoseconds),
            .cycles = tsc,
            .user_cycles = timer.counters.cycles.read() -% timer.start_cycles,
            .user_instructions = timer.counters.instructions.read() -% timer.start_instructions,
        };
    }
};

fn lessNanoseconds(_: void, left: Sample, right: Sample) bool {
    return left.nanoseconds < right.nanoseconds;
}

fn lessUserCycles(_: void, left: Sample, right: Sample) bool {
    return left.user_cycles < right.user_cycles;
}

fn report(writer: *Io.Writer, set_name: []const u8, operation: []const u8, samples: []Sample) !void {
    std.mem.sort(Sample, samples, {}, lessUserCycles);
    const user_median = samples[samples.len / 2];
    std.mem.sort(Sample, samples, {}, lessNanoseconds);
    const median = samples[samples.len / 2];
    const fastest = samples[0];
    const ns_per_ms: f64 = std.time.ns_per_ms;
    try writer.print("{s:<18} {s:<7} median {d:>9.4} ms {d:>11} tsc  min {d:>9.4} ms {d:>11} tsc  user median {d:>11} cycles {d:>11} instr  (runs {d})\n", .{
        set_name,
        operation,
        @as(f64, @floatFromInt(median.nanoseconds)) / ns_per_ms,
        median.cycles,
        @as(f64, @floatFromInt(fastest.nanoseconds)) / ns_per_ms,
        fastest.cycles,
        user_median.user_cycles,
        user_median.user_instructions,
        samples.len,
    });
}

fn benchSet(comptime Scheme: type, io: Io, writer: *Io.Writer, counters: *const Counters, arguments: *const Arguments, pool: ?*BenchPool) !void {
    if (arguments.verify_phases) try benchVerifyPhases(Scheme, io, writer, counters, arguments.runs);
    if (arguments.verify_only) return benchVerify(Scheme, io, writer, counters, arguments.runs);
    const runs = arguments.runs;
    const phases = arguments.phases;
    const name = Scheme.params.name;
    var samples: [runs_max]Sample = undefined;
    var seeds: [3]Scheme.Seed = undefined;
    for (std.mem.asBytes(&seeds), 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 3);
    var key_pair: Scheme.KeyPair = undefined;
    for (samples[0..runs], 0..) |*sample, run| {
        seeds[0][0] = @truncate(run);
        const timer = Timer.begin(io, counters);
        key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
        sample.* = timer.end();
        std.mem.doNotOptimizeAway(&key_pair);
    }
    try report(writer, name, "keygen", samples[0..runs]);
    var message: [message_bytes]u8 = @splat(0x42);
    var signature: Scheme.Signature = undefined;
    for (samples[0..runs], 0..) |*sample, run| {
        message[0] = @truncate(run);
        const timer = Timer.begin(io, counters);
        try Scheme.sign(&key_pair.secret_key, &message, "", null, &signature);
        sample.* = timer.end();
        std.mem.doNotOptimizeAway(&signature);
    }
    try report(writer, name, "sign", samples[0..runs]);
    if (unhardened_available) {
        var unhardened: Scheme.Signature = undefined;
        for (samples[0..runs], 0..) |*sample, run| {
            message[0] = @truncate(run);
            const timer = Timer.begin(io, counters);
            try Scheme.Unhardened.sign(&key_pair.secret_key, &message, "", null, &unhardened);
            sample.* = timer.end();
            std.mem.doNotOptimizeAway(&unhardened);
        }
        try report(writer, name, "sign-unh", samples[0..runs]);
    }
    if (pool) |runner| try benchScheduled(Scheme, io, writer, counters, arguments, runner, &key_pair.secret_key);
    const verify_runs = @min(runs_max, runs * verify_runs_factor);
    for (samples[0..verify_runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        const valid = try Scheme.verify(&key_pair.public_key, &message, "", &signature);
        sample.* = timer.end();
        if (!valid) return error.VerifyFailed;
    }
    try report(writer, name, "verify", samples[0..verify_runs]);
    try writer.flush();
    if (phases) try benchPhases(Scheme, io, writer, counters, runs, &key_pair.secret_key);
    if (phases) try benchKernels(Scheme, io, writer, &key_pair.secret_key);
}

/// Verification alone: one key pair and signature, then runs * verify_runs_factor verifications.
fn benchVerify(comptime Scheme: type, io: Io, writer: *Io.Writer, counters: *const Counters, runs: u32) !void {
    var seeds: [3]Scheme.Seed = undefined;
    for (std.mem.asBytes(&seeds), 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 3);
    const key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
    const message: [message_bytes]u8 = @splat(0x42);
    var signature: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, &message, "", null, &signature);
    var samples: [runs_max]Sample = undefined;
    const verify_runs = @min(runs_max, runs * verify_runs_factor);
    for (samples[0..verify_runs]) |*sample| {
        const timer = Timer.begin(io, counters);
        const valid = try Scheme.verify(&key_pair.public_key, &message, "", &signature);
        sample.* = timer.end();
        if (!valid) return error.VerifyFailed;
    }
    try report(writer, Scheme.params.name, "verify", samples[0..verify_runs]);
    try writer.flush();
}

/// Verification by phase, in median user-mode cycles over runs * verify_runs_factor repetitions
/// on the signature of benchVerify's key: H_msg, FORS public key recovery, then over all d
/// layers the WOTS+ chains (wots_pkFromSig without T_len), T_len, and the authentication-path
/// climbs; the phases sum to about one verification.
fn benchVerifyPhases(comptime Scheme: type, io: Io, writer: *Io.Writer, counters: *const Counters, runs: u32) !void {
    const p = Scheme.params;
    const n = p.n;
    const X = Scheme.Hypertree.Xmss;
    const W = X.Wots;
    var seeds: [3]Scheme.Seed = undefined;
    for (std.mem.asBytes(&seeds), 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 3);
    const key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
    const message: [message_bytes]u8 = @splat(0x42);
    var signature: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, &message, "", null, &signature);
    const layout: *const Scheme.SignatureLayout = @ptrCast(&signature);
    const pk_seed = key_pair.public_key[0..n];
    const pk_root = key_pair.public_key[n .. 2 * n];
    const context = Scheme.Hash.init(pk_seed);
    const parts = fastslhdsa.slhdsa.hash.Message.init(&.{ &[_]u8{ 0, 0 }, &message });
    var digest: [p.m]u8 = undefined;
    Scheme.Hash.hashMessage(&layout.randomizer, pk_seed, pk_root, &parts, &digest);
    const indices = Scheme.splitDigest(&digest);
    var fors_address: slhdsa.address.Address = .{};
    fors_address.setTreeAddress(indices.tree_index);
    fors_address.setTypeAndClear(.fors_tree);
    fors_address.setKeyPairAddress(indices.leaf_index);
    var fors_key: [n]u8 = undefined;
    Scheme.Fors.publicKeyFromSignature(&context, &layout.fors, &indices.md, &fors_address, &fors_key);
    // Each layer's message, address and leaf from one honest walk up the hypertree.
    var messages: [p.d][n]u8 = undefined;
    var addresses: [p.d]slhdsa.address.Address = undefined;
    var leaves: [p.d]u32 = undefined;
    var ends: [p.d]W.Signature = undefined;
    var wots_keys: [p.d][n]u8 = undefined;
    var node = fors_key;
    var layer_tree = indices.tree_index;
    var layer_leaf = indices.leaf_index;
    for (0..p.d) |layer| {
        messages[layer] = node;
        leaves[layer] = layer_leaf;
        var address: slhdsa.address.Address = .{};
        address.setLayerAddress(@intCast(layer));
        address.setTreeAddress(layer_tree);
        addresses[layer] = address;
        X.publicKeyFromSignature(&context, layer_leaf, &layout.hypertree[layer], &node, &address, &node);
        layer_leaf = @intCast(layer_tree & (X.leaf_count - 1));
        layer_tree >>= @intCast(p.hp);
    }
    if (!std.mem.eql(u8, &node, pk_root)) return error.VerifyFailed;
    const repetitions = @min(runs_max, runs * verify_runs_factor);
    const phase_names = [_][]const u8{ "v-h_msg", "v-fors", "v-chains", "v-t_len", "v-climb" };
    const Phase = struct {
        const h_msg = 0;
        const fors = 1;
        const chains = 2;
        const t_len = 3;
        const climb = 4;
    };
    var samples: [phase_names.len][runs_max]Sample = undefined;
    for (0..repetitions) |run| {
        var timer = Timer.begin(io, counters);
        Scheme.Hash.hashMessage(&layout.randomizer, pk_seed, pk_root, &parts, &digest);
        samples[Phase.h_msg][run] = timer.end();
        timer = Timer.begin(io, counters);
        Scheme.Fors.publicKeyFromSignature(&context, &layout.fors, &indices.md, &fors_address, &fors_key);
        samples[Phase.fors][run] = timer.end();
        timer = Timer.begin(io, counters);
        for (0..p.d) |layer| {
            var address = addresses[layer];
            address.setTypeAndClear(.wots_hash);
            address.setKeyPairAddress(leaves[layer]);
            var lengths: [W.len]u32 = undefined;
            W.chainLengths(&messages[layer], &lengths);
            ends[layer] = layout.hypertree[layer].wots;
            slhdsa.kernels.WotsOf(p).ends(&context, &lengths, &address, &ends[layer]);
        }
        samples[Phase.chains][run] = timer.end();
        timer = Timer.begin(io, counters);
        for (0..p.d) |layer| {
            var address = addresses[layer];
            address.setTypeAndClear(.wots_pk);
            address.setKeyPairAddress(leaves[layer]);
            context.t(&address, std.mem.asBytes(&ends[layer]), &wots_keys[layer]);
        }
        samples[Phase.t_len][run] = timer.end();
        timer = Timer.begin(io, counters);
        for (0..p.d) |layer| {
            var address = addresses[layer];
            address.setTypeAndClear(.tree);
            var root: [n]u8 = undefined;
            X.Tree.rootFromAuth(&context, &wots_keys[layer], 0, leaves[layer], &layout.hypertree[layer].auth, &address, &root);
            std.mem.doNotOptimizeAway(&root);
        }
        samples[Phase.climb][run] = timer.end();
    }
    for (phase_names, 0..) |phase_name, phase| try report(writer, p.name, phase_name, samples[phase][0..repetitions]);
    try writer.flush();
}

const Arguments = struct { set: ?[]const u8, runs: u32, phases: bool, threads: u32, cached: bool, verify_only: bool, verify_phases: bool };

fn parseArguments(args: std.process.Args) !Arguments {
    var arguments: Arguments = .{ .set = null, .runs = runs_default, .phases = false, .threads = 0, .cached = false, .verify_only = false, .verify_phases = false };
    var iterator = args.iterate();
    _ = iterator.skip();
    while (iterator.next()) |argument| {
        if (std.mem.eql(u8, argument, "--set")) {
            arguments.set = iterator.next() orelse return error.MissingValue;
        } else if (std.mem.eql(u8, argument, "--runs")) {
            arguments.runs = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--phases")) {
            arguments.phases = true;
        } else if (std.mem.eql(u8, argument, "--threads")) {
            arguments.threads = try std.fmt.parseInt(u32, iterator.next() orelse return error.MissingValue, 10);
        } else if (std.mem.eql(u8, argument, "--cached")) {
            arguments.cached = true;
        } else if (std.mem.eql(u8, argument, "--verify-only")) {
            arguments.verify_only = true;
        } else if (std.mem.eql(u8, argument, "--verify-phases")) {
            arguments.verify_phases = true;
        } else return error.UnknownArgument;
    }
    if (arguments.runs == 0 or arguments.runs > runs_max) return error.RunsOutOfRange;
    if (arguments.threads > BenchPool.threads_max) return error.ThreadsOutOfRange;
    if (arguments.cached and arguments.threads == 0) return error.CachedNeedsThreads;
    return arguments;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arguments = try parseArguments(init.minimal.args);
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    const counters: Counters = .{ .cycles = .open(.CPU_CYCLES), .instructions = .open(.INSTRUCTIONS) };
    try writer.print("target {s} {s}, optimize {s}, kernels {s}, user counters {}\n", .{
        @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode), @tagName(slhdsa.kernels.backend.selected), counters.cycles.fd != null,
    });
    var pool_storage: BenchPool = undefined;
    const pool: ?*BenchPool = if (arguments.threads > 0) &pool_storage else null;
    if (pool) |runner| try runner.init(io, arguments.threads - 1);
    defer if (pool) |runner| runner.deinit();
    var matched = false;
    inline for (sets) |Scheme| {
        const selected = if (arguments.set) |wanted| std.mem.eql(u8, wanted, Scheme.params.name) else true;
        if (selected) {
            matched = true;
            try benchSet(Scheme, io, writer, &counters, &arguments, pool);
        }
    }
    if (!matched) return error.UnknownSet;
    try writer.flush();
}

/// Scheduled signing on the pool ("sched"), and with --cached on the 2-layer key cache
/// after timing its build ("cached"); every signature equals the sequential one.
fn benchScheduled(comptime Scheme: type, io: Io, writer: *Io.Writer, counters: *const Counters, arguments: *const Arguments, pool: *BenchPool, secret_key: *const Scheme.SecretKey) !void {
    const name = Scheme.params.name;
    const runs = arguments.runs;
    const message: [message_bytes]u8 = @splat(0x24);
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(secret_key, &message, "", null, &expected);
    var samples: [runs_max]Sample = undefined;
    const Uncached = Scheme.Scheduled(0);
    var state: Uncached.State = .init;
    try timeScheduled(Uncached, .hardened, io, counters, pool, &state, {}, secret_key, &message, &expected, samples[0..runs]);
    try report(writer, name, "sched", samples[0..runs]);
    if (unhardened_available) {
        try timeScheduled(Uncached, .unhardened, io, counters, pool, &state, {}, secret_key, &message, &expected, samples[0..runs]);
        try report(writer, name, "sched-unh", samples[0..runs]);
    }
    if (arguments.cached) {
        const Cached = Scheme.Scheduled(cached_layers);
        const cache = try std.heap.page_allocator.create(Cached.Cache);
        defer std.heap.page_allocator.destroy(cache);
        defer cache.zeroize();
        const build_timer = Timer.begin(io, counters);
        try cache.build(pool, secret_key);
        samples[0] = build_timer.end();
        try report(writer, name, "cache", samples[0..1]);
        var cached_state: Cached.State = .init;
        try timeScheduled(Cached, .hardened, io, counters, pool, &cached_state, cache, secret_key, &message, &expected, samples[0..runs]);
        try report(writer, name, "cached", samples[0..runs]);
        if (unhardened_available) {
            try timeScheduled(Cached, .unhardened, io, counters, pool, &cached_state, cache, secret_key, &message, &expected, samples[0..runs]);
            try report(writer, name, "cached-unh", samples[0..runs]);
        }
    }
    try writer.flush();
}

fn timeScheduled(
    comptime Signer: type,
    comptime mode: slhdsa.hardening.Mode,
    io: Io,
    counters: *const Counters,
    pool: *BenchPool,
    state: *Signer.State,
    cache: Signer.CachePointer,
    secret_key: anytype,
    message: []const u8,
    expected: anytype,
    samples: []Sample,
) !void {
    var signature: @TypeOf(expected.*) = undefined;
    for (samples) |*sample| {
        const timer = Timer.begin(io, counters);
        switch (mode) {
            .hardened => try Signer.sign(pool, state, cache, secret_key, message, "", null, &signature),
            .unhardened => if (comptime unhardened_available) try Signer.Unhardened.sign(pool, state, cache, secret_key, message, "", null, &signature) else unreachable,
        }
        sample.* = timer.end();
        if (!std.mem.eql(u8, &signature, expected)) return error.SignatureMismatch;
    }
}

/// Times one FORS signature, one FORS public key and one XMSS layer signature of the key
/// (the units hardened signing repeats), on the same inputs as the signing loop.
fn benchPhases(comptime Scheme: type, io: Io, writer: *Io.Writer, counters: *const Counters, runs: u32, secret_key: *const Scheme.SecretKey) !void {
    const name = Scheme.params.name;
    const n = Scheme.params.n;
    const sk_seed = secret_key[0..n];
    const context = Scheme.Hash.init(secret_key[2 * n .. 3 * n]);
    var samples: [3][runs_max]Sample = undefined;
    for (0..runs) |run| {
        var md: [Scheme.Fors.message_bytes]u8 = @splat(@truncate(run *% 29 +% 1));
        md[0] = @truncate(run);
        var fors_address: slhdsa.address.Address = .{};
        fors_address.setTreeAddress(run *% 977);
        fors_address.setTypeAndClear(.fors_tree);
        fors_address.setKeyPairAddress(@intCast(run % Scheme.Hypertree.Xmss.leaf_count));
        var fors_signature: Scheme.Fors.Signature = undefined;
        var fors_key: [n]u8 = undefined;
        var timer = Timer.begin(io, counters);
        Scheme.Fors.sign(&context, &md, sk_seed, &fors_address, &fors_signature, &fors_key);
        samples[0][run] = timer.end();
        timer = Timer.begin(io, counters);
        Scheme.Fors.publicKey(&context, sk_seed, &fors_address, &fors_key);
        samples[1][run] = timer.end();
        std.mem.doNotOptimizeAway(&fors_key);
        var address: slhdsa.address.Address = .{};
        address.setTreeAddress(run *% 31);
        var layer_signature: Scheme.Hypertree.Xmss.Signature = undefined;
        var layer_root: [n]u8 = undefined;
        timer = Timer.begin(io, counters);
        Scheme.Hypertree.Xmss.sign(&context, &fors_key, sk_seed, @intCast(run % Scheme.Hypertree.Xmss.leaf_count), &address, &layer_signature, &layer_root);
        samples[2][run] = timer.end();
        std.mem.doNotOptimizeAway(&layer_root);
    }
    try report(writer, name, "fors", samples[0][0..runs]);
    try report(writer, name, "fors pk", samples[1][0..runs]);
    try report(writer, name, "layer", samples[2][0..runs]);
    try writer.flush();
}

const kernel_repetitions = 200;
const kernel_fors_height = 9;
const kernel_xmss_height = 5;

/// Fastest of many short kernel runs in TSC cycles per leaf: a FORS subtree of height 9
/// (PRF, F and H per leaf) and an XMSS subtree of height 5 (WOTS+ chains, T_len and H).
fn benchKernels(comptime Scheme: type, io: Io, writer: *Io.Writer, secret_key: *const Scheme.SecretKey) !void {
    const p = Scheme.params;
    if (!slhdsa.kernels.enabled(p)) return;
    _ = io;
    const Kernels = slhdsa.kernels.TreesOf(p);
    const n = p.n;
    const context = Scheme.Hash.init(secret_key[2 * n .. 3 * n]);
    const kernel_context = Kernels.Context.init(&context, secret_key[0..n]);
    var tree_address: slhdsa.address.Address = .{};
    tree_address.setLayerAddress(1);
    tree_address.setTreeAddress(3);
    var fors_address: slhdsa.address.Address = .{};
    fors_address.setTreeAddress(3);
    fors_address.setTypeAndClear(.fors_tree);
    fors_address.setKeyPairAddress(5);
    var fors_fastest: u64 = std.math.maxInt(u64);
    var xmss_fastest: u64 = std.math.maxInt(u64);
    for (0..kernel_repetitions) |repetition| {
        var root: [n]u8 = undefined;
        var fors_auth: [kernel_fors_height][n]u8 = undefined;
        var start = rdtsc();
        Kernels.subtree(.fors, kernel_fors_height, &kernel_context, &fors_address, @intCast(repetition % 4), null, &fors_auth, null, &root);
        fors_fastest = @min(fors_fastest, rdtsc() -% start);
        std.mem.doNotOptimizeAway(&root);
        var xmss_auth: [kernel_xmss_height][n]u8 = undefined;
        start = rdtsc();
        Kernels.subtree(.xmss, kernel_xmss_height, &kernel_context, &tree_address, @intCast(repetition % 4), null, &xmss_auth, null, &root);
        xmss_fastest = @min(xmss_fastest, rdtsc() -% start);
        std.mem.doNotOptimizeAway(&root);
    }
    const fors_leaves: f64 = @floatFromInt(@as(u32, 1) << kernel_fors_height);
    const xmss_leaves: f64 = @floatFromInt(@as(u32, 1) << kernel_xmss_height);
    try writer.print("{s:<18} kernels fors {d:>8.1} tsc/leaf  xmss {d:>9.1} tsc/leaf ({s})\n", .{
        p.name,
        @as(f64, @floatFromInt(fors_fastest)) / fors_leaves,
        @as(f64, @floatFromInt(xmss_fastest)) / xmss_leaves,
        Kernels.Engine.name,
    });
    try writer.flush();
}
