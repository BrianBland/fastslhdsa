//! zig build bench -Doptimize=ReleaseFast: SLH-DSA-SHA2-128s keygen, sign and
//! verify medians in nanoseconds and TSC cycles on one thread.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const Scheme = fastslhdsa.slhdsa.SlhDsaSha2_128s;
const Io = std.Io;

const keygen_runs = 31;
const sign_runs = 15;
const verify_runs = 201;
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

fn report(writer: *Io.Writer, name: []const u8, samples: []Sample) !void {
    var nanoseconds: [verify_runs]u64 = undefined;
    var cycles: [verify_runs]u64 = undefined;
    for (samples, 0..) |sample, index| {
        nanoseconds[index] = sample.nanoseconds;
        cycles[index] = sample.cycles;
    }
    const median_nanoseconds = median(nanoseconds[0..samples.len]);
    const median_cycles = median(cycles[0..samples.len]);
    try writer.print("{s:<8} median {d:>10.3} ms  {d:>12} cycles  (runs {d})\n", .{
        name,
        @as(f64, @floatFromInt(median_nanoseconds)) / std.time.ns_per_ms,
        median_cycles,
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

    for (samples[0..verify_runs]) |*sample| {
        const timer = Timer.begin(io);
        const valid = try Scheme.verify(&key_pair.public_key, &message, "", &signature);
        sample.* = timer.end();
        if (!valid) return error.VerifyFailed;
    }
    try report(writer, "verify", samples[0..verify_runs]);
    try writer.flush();
}
