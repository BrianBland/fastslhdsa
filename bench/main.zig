//! zig build bench -Doptimize=ReleaseFast [-Dsha256_backend=...] [-Dunsafe_unhardened_bench=true]:
//! SLH-DSA-SHA2-128s keygen, sign and verify medians in nanoseconds and TSC cycles on one
//! thread, then the signing breakdown: PRF_msg + H_msg, FORS, and each hypertree layer. With
//! -Dunsafe_unhardened_bench=true it also times signing without its self-checks, interleaved
//! run by run with the hardened signing.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const Scheme = slhdsa.SlhDsaSha2_128s;
const Address = slhdsa.address.Address;
const sign_params = Scheme.params;
/// PRF_msg with H_msg, FORS, then one phase per hypertree layer.
const phases_count = 2 + sign_params.d;
const Io = std.Io;

const keygen_runs = 31;
const sign_runs = 15;
const verify_runs = 201;
const breakdown_runs = 15;
const cpuinfo_bytes_max = 1 << 16;

const Sample = struct { nanoseconds: u64, cycles: u64 };
const unhardened_available = slhdsa.hardening.unhardened_available;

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

fn median(values: []u64) u64 {
    std.mem.sort(u64, values, {}, std.sort.asc(u64));
    return values[values.len / 2];
}

const Timer = struct {
    io: Io,
    start: Io.Timestamp,
    start_cycles: u64,

    fn begin(io: Io) Timer {
        return .{ .io = io, .start = Io.Clock.awake.now(io), .start_cycles = rdtsc() };
    }

    fn end(timer: Timer) Sample {
        const cycles = rdtsc() -% timer.start_cycles;
        const elapsed = timer.start.durationTo(Io.Clock.awake.now(timer.io));
        return .{ .nanoseconds = @intCast(elapsed.nanoseconds), .cycles = cycles };
    }
};

fn report(writer: *Io.Writer, name: []const u8, samples: []const Sample) !void {
    var nanoseconds: [verify_runs]u64 = undefined;
    var cycles: [verify_runs]u64 = undefined;
    for (samples, 0..) |sample, index| {
        nanoseconds[index] = sample.nanoseconds;
        cycles[index] = sample.cycles;
    }
    const median_nanoseconds = median(nanoseconds[0..samples.len]);
    const median_cycles = median(cycles[0..samples.len]);
    const fastest_nanoseconds = nanoseconds[0];
    const fastest_cycles = cycles[0];
    try writer.print("{s:<10} median {d:>8.3} ms {d:>11} cycles  fastest {d:>8.3} ms {d:>11} cycles  (runs {d})\n", .{
        name,
        @as(f64, @floatFromInt(median_nanoseconds)) / std.time.ns_per_ms,
        median_cycles,
        @as(f64, @floatFromInt(fastest_nanoseconds)) / std.time.ns_per_ms,
        fastest_cycles,
        samples.len,
    });
}

fn printCpu(io: Io, writer: *Io.Writer) !void {
    var buffer: [cpuinfo_bytes_max]u8 = undefined;
    const model = blk: {
        const text = Io.Dir.cwd().readFile(io, "/proc/cpuinfo", &buffer) catch break :blk "unknown";
        const key = "model name";
        const start = std.mem.indexOf(u8, text, key) orelse break :blk "unknown";
        const line_end = std.mem.indexOfScalarPos(u8, text, start, '\n') orelse text.len;
        const colon = std.mem.indexOfScalarPos(u8, text, start, ':') orelse break :blk "unknown";
        break :blk std.mem.trim(u8, text[colon + 1 .. line_end], " \t");
    };
    const cores = std.Thread.getCpuCount() catch 0;
    try writer.print("cpu: {s}, {d} logical cores; target {s} {s}, optimize {s}\n", .{
        model, cores, @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode),
    });
    if (builtin.cpu.arch == .x86_64) {
        const has = std.Target.x86.featureSetHas;
        const features = builtin.cpu.features;
        try writer.print("features: sha {} avx2 {} avx512f {}\n", .{
            has(features, .sha), has(features, .avx2), has(features, .avx512f),
        });
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    try printCpu(io, writer);
    try writer.print("{s}: sig {d} B, pk {d} B, sk {d} B\n", .{
        Scheme.params.name, Scheme.signature_bytes, Scheme.public_key_bytes, Scheme.secret_key_bytes,
    });
    try writer.flush();

    var seeds: [3]Scheme.Seed = undefined;
    for (std.mem.asBytes(&seeds), 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 3);
    var samples: [verify_runs]Sample = undefined;
    var key_pair: Scheme.KeyPair = undefined;
    for (samples[0..keygen_runs], 0..) |*sample, run| {
        seeds[0][0] = @truncate(run);
        const timer = Timer.begin(io);
        key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
        sample.* = timer.end();
        std.mem.doNotOptimizeAway(&key_pair);
    }
    try report(writer, "keygen", samples[0..keygen_runs]);
    try writer.flush();

    var message: [32]u8 = @splat(0x42);
    var signature: Scheme.Signature = undefined;
    var unhardened_samples: [sign_runs]Sample = undefined;
    for (samples[0..sign_runs], &unhardened_samples, 0..) |*sample, *unhardened_sample, run| {
        message[0] = @truncate(run);
        const timer = Timer.begin(io);
        try Scheme.sign(&key_pair.secret_key, &message, "", null, &signature);
        sample.* = timer.end();
        std.mem.doNotOptimizeAway(&signature);
        if (comptime unhardened_available) {
            var unhardened: Scheme.Signature = undefined;
            const unhardened_timer = Timer.begin(io);
            try Scheme.Unhardened.sign(&key_pair.secret_key, &message, "", null, &unhardened);
            unhardened_sample.* = unhardened_timer.end();
            if (!std.mem.eql(u8, &signature, &unhardened)) return error.SignatureMismatch;
        }
    }
    try report(writer, "sign", samples[0..sign_runs]);
    if (comptime unhardened_available) try report(writer, "sign unhardened", &unhardened_samples);
    try writer.flush();

    try breakdown(io, writer, &key_pair.secret_key);
    try kernelBench(io, writer, &key_pair.secret_key);
    try verifyBreakdown(io, writer, &key_pair.public_key, &message, &signature);

    for (samples[0..verify_runs]) |*sample| {
        const timer = Timer.begin(io);
        const valid = try Scheme.verify(&key_pair.public_key, &message, "", &signature);
        sample.* = timer.end();
        if (!valid) return error.VerifyFailed;
    }
    try report(writer, "verify", samples[0..verify_runs]);
    try writer.flush();
}

/// Times the steps of slh_sign_internal (algorithm 19) one by one on the same inputs.
fn breakdown(io: Io, writer: *Io.Writer, secret_key: *const Scheme.SecretKey) !void {
    const n = sign_params.n;
    const sk_seed = secret_key[0..n];
    const sk_prf = secret_key[n .. 2 * n];
    const pk_seed = secret_key[2 * n .. 3 * n];
    const pk_root = secret_key[3 * n .. 4 * n];
    var samples: [phases_count][breakdown_runs]Sample = undefined;
    var message: [32]u8 = @splat(0x24);
    for (0..breakdown_runs) |run| {
        message[0] = @truncate(run);
        const parts = slhdsa.hash.Message.init(&.{&message});
        var randomizer: [n]u8 = undefined;
        var digest: [sign_params.m]u8 = undefined;
        const message_timer = Timer.begin(io);
        Scheme.Hash.prfMessage(sk_prf, pk_seed, &parts, &randomizer);
        Scheme.Hash.hashMessage(&randomizer, pk_seed, pk_root, &parts, &digest);
        samples[0][run] = message_timer.end();
        const indices = Scheme.splitDigest(&digest);
        const context = Scheme.Hash.init(pk_seed);
        var fors_address: Address = .{};
        fors_address.setTreeAddress(indices.tree_index);
        fors_address.setTypeAndClear(.fors_tree);
        fors_address.setKeyPairAddress(indices.leaf_index);
        var fors_signature: Scheme.Fors.Signature = undefined;
        var root: [n]u8 = undefined;
        const fors_timer = Timer.begin(io);
        Scheme.Fors.sign(&context, &indices.md, sk_seed, &fors_address, &fors_signature, &root);
        samples[1][run] = fors_timer.end();
        std.mem.doNotOptimizeAway(&fors_signature);
        var tree = indices.tree_index;
        var leaf = indices.leaf_index;
        for (0..sign_params.d) |layer| {
            var address: Address = .{};
            address.setLayerAddress(@intCast(layer));
            address.setTreeAddress(tree);
            var layer_signature: Scheme.Hypertree.Xmss.Signature = undefined;
            var layer_root: [n]u8 = undefined;
            const layer_timer = Timer.begin(io);
            Scheme.Hypertree.Xmss.sign(&context, &root, sk_seed, leaf, &address, &layer_signature, &layer_root);
            samples[2 + layer][run] = layer_timer.end();
            std.mem.doNotOptimizeAway(&layer_signature);
            root = layer_root;
            leaf = @intCast(tree & (Scheme.Hypertree.Xmss.leaf_count - 1));
            tree >>= sign_params.hp;
        }
        if (!std.mem.eql(u8, &root, pk_root)) return error.HypertreeRootMismatch;
    }
    try report(writer, "msg hash", &samples[0]);
    try report(writer, "fors", &samples[1]);
    for (0..sign_params.d) |layer| {
        var name_buffer: [16]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buffer, "layer {d}", .{layer});
        try report(writer, name, &samples[2 + layer]);
    }
    try writer.flush();
}

const kernel_repetitions = 300;
const Kernels = if (slhdsa.kernels.enabled(sign_params)) slhdsa.kernels.TreesOf(sign_params) else void;
const kernel_lanes_log2 = if (Kernels == void) 0 else std.math.log2_int(usize, Kernels.lanes);
/// Compressions per leaf of an XMSS tree: len chains of PRF and w - 1 F, then T_len.
const xmss_leaf_compressions = sign_params.len() * sign_params.w() + 10;
/// Compressions per FORS leaf: PRF and F, plus the H above it.
const fors_leaf_compressions = 3;
const fors_bench_height = 9;

/// Fastest of many short kernel runs, per lane-compression: preemption on a shared machine
/// hits long runs, so the minimum of short ones is the kernel's own cost.
fn kernelBench(io: Io, writer: *Io.Writer, secret_key: *const Scheme.SecretKey) !void {
    if (Kernels == void) return;
    const n = sign_params.n;
    const context = Scheme.Hash.init(secret_key[2 * n .. 3 * n]);
    const kernel_context = Kernels.Context.init(&context, secret_key[0..n]);
    var tree_address: Address = .{};
    tree_address.setLayerAddress(1);
    tree_address.setTreeAddress(3);
    var fors_address: Address = .{};
    fors_address.setTreeAddress(3);
    fors_address.setTypeAndClear(.fors_tree);
    fors_address.setKeyPairAddress(5);
    var xmss_fastest: Sample = .{ .nanoseconds = std.math.maxInt(u64), .cycles = std.math.maxInt(u64) };
    var fors_fastest = xmss_fastest;
    for (0..kernel_repetitions) |repetition| {
        var root: [n]u8 = undefined;
        var auth: [kernel_lanes_log2][n]u8 = undefined;
        const xmss_timer = Timer.begin(io);
        Kernels.subtree(.xmss, kernel_lanes_log2, &kernel_context, &tree_address, @intCast(repetition % 8), null, &auth, null, &root);
        xmss_fastest = fastest(xmss_fastest, xmss_timer.end());
        std.mem.doNotOptimizeAway(&root);
        if (repetition % 8 != 0) continue;
        var fors_auth: [fors_bench_height][n]u8 = undefined;
        const fors_timer = Timer.begin(io);
        Kernels.subtree(.fors, fors_bench_height, &kernel_context, &fors_address, @intCast(repetition % 16), null, &fors_auth, null, &root);
        fors_fastest = fastest(fors_fastest, fors_timer.end());
        std.mem.doNotOptimizeAway(&root);
    }
    try reportPerCompression(writer, "xmss leaves", xmss_fastest, Kernels.lanes * xmss_leaf_compressions);
    try reportPerCompression(writer, "fors 2^9", fors_fastest, (1 << fors_bench_height) * fors_leaf_compressions);
    try writer.flush();
}

fn fastest(a: Sample, b: Sample) Sample {
    return .{ .nanoseconds = @min(a.nanoseconds, b.nanoseconds), .cycles = @min(a.cycles, b.cycles) };
}

fn reportPerCompression(writer: *Io.Writer, name: []const u8, sample: Sample, compressions: u64) !void {
    const count: f64 = @floatFromInt(compressions);
    try writer.print("{s:<12} fastest {d:>6.2} ns {d:>6.2} TSC cycles per compression ({d} compressions)\n", .{
        name,
        @as(f64, @floatFromInt(sample.nanoseconds)) / count,
        @as(f64, @floatFromInt(sample.cycles)) / count,
        compressions,
    });
}

const verify_breakdown_runs = 201;

/// Times the steps of slh_verify_internal (algorithm 20) one by one: H_msg, FORS public key
/// recovery, then the d layers' XMSS public key recovery; fastest of the runs.
fn verifyBreakdown(io: Io, writer: *Io.Writer, public_key: *const Scheme.PublicKey, message: []const u8, signature: *const Scheme.Signature) !void {
    const n = sign_params.n;
    const layout: *const Scheme.SignatureLayout = @ptrCast(signature);
    const pk_seed = public_key[0..n];
    const pk_root = public_key[n .. 2 * n];
    const prefix = [2]u8{ 0, 0 };
    const parts = slhdsa.hash.Message.init(&.{ &prefix, "", message });
    var fastest_samples: [phases_count]Sample = @splat(.{ .nanoseconds = std.math.maxInt(u64), .cycles = std.math.maxInt(u64) });
    for (0..verify_breakdown_runs) |_| {
        var digest: [sign_params.m]u8 = undefined;
        const message_timer = Timer.begin(io);
        Scheme.Hash.hashMessage(&layout.randomizer, pk_seed, pk_root, &parts, &digest);
        fastest_samples[0] = fastest(fastest_samples[0], message_timer.end());
        const indices = Scheme.splitDigest(&digest);
        const context = Scheme.Hash.init(pk_seed);
        var fors_address: Address = .{};
        fors_address.setTreeAddress(indices.tree_index);
        fors_address.setTypeAndClear(.fors_tree);
        fors_address.setKeyPairAddress(indices.leaf_index);
        var node: [n]u8 = undefined;
        const fors_timer = Timer.begin(io);
        Scheme.Fors.publicKeyFromSignature(&context, &layout.fors, &indices.md, &fors_address, &node);
        fastest_samples[1] = fastest(fastest_samples[1], fors_timer.end());
        var tree = indices.tree_index;
        var leaf = indices.leaf_index;
        for (0..sign_params.d) |layer| {
            var address: Address = .{};
            address.setLayerAddress(@intCast(layer));
            address.setTreeAddress(tree);
            var layer_root: [n]u8 = undefined;
            const layer_timer = Timer.begin(io);
            Scheme.Hypertree.Xmss.publicKeyFromSignature(&context, leaf, &layout.hypertree[layer], &node, &address, &layer_root);
            fastest_samples[2 + layer] = fastest(fastest_samples[2 + layer], layer_timer.end());
            node = layer_root;
            leaf = @intCast(tree & (Scheme.Hypertree.Xmss.leaf_count - 1));
            tree >>= sign_params.hp;
        }
        if (!std.mem.eql(u8, &node, pk_root)) return error.VerifyBreakdownMismatch;
    }
    const names = [_][]const u8{ "v msg hash", "v fors" };
    for (fastest_samples, 0..) |sample, phase| {
        var name_buffer: [16]u8 = undefined;
        const name = if (phase < names.len) names[phase] else try std.fmt.bufPrint(&name_buffer, "v layer {d}", .{phase - names.len});
        try writer.print("{s:<12} fastest {d:>8.3} us {d:>9} cycles\n", .{
            name, @as(f64, @floatFromInt(sample.nanoseconds)) / std.time.ns_per_us, sample.cycles,
        });
    }
    try writer.flush();
}
