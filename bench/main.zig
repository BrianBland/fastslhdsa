//! zig build bench -Doptimize=ReleaseFast [-Dsha256_backend=...]: SLH-DSA-SHA2-128s keygen,
//! sign and verify medians in nanoseconds and TSC cycles on one thread, then the signing
//! breakdown: PRF_msg + H_msg, FORS, and each hypertree layer.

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
    for (samples[0..sign_runs], 0..) |*sample, run| {
        message[0] = @truncate(run);
        const timer = Timer.begin(io);
        try Scheme.sign(&key_pair.secret_key, &message, "", null, .{}, &signature);
        sample.* = timer.end();
        std.mem.doNotOptimizeAway(&signature);
    }
    try report(writer, "sign", samples[0..sign_runs]);
    try writer.flush();

    try breakdown(io, writer, &key_pair.secret_key);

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
