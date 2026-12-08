//! zig build bench-keccak -Doptimize=ReleaseFast: cycles per Keccak-f[1600] permutation per
//! state of the scalar permutation (and std's, for reference) and of each multi-state width,
//! as the fastest of several timed batches in nanoseconds, TSC cycles and, when readable,
//! user-mode core cycles of this thread.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");
const keccak = fastslhdsa.keccak;
const linux = std.os.linux;
const Io = std.Io;

const batches = 15;
const permutations_per_batch = 20_000;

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

fn openCycles() ?i32 {
    if (builtin.os.tag != .linux) return null;
    var attr: linux.perf_event_attr = .{ .type = .HARDWARE, .config = @backingInt(linux.PERF.COUNT.HW.CPU_CYCLES) };
    attr.flags.exclude_kernel = true;
    attr.flags.exclude_hv = true;
    const result = linux.perf_event_open(&attr, 0, -1, -1, 0);
    if (linux.errno(result) != .SUCCESS) return null;
    return @intCast(result);
}

fn readCycles(fd: ?i32) u64 {
    const handle = fd orelse return 0;
    var value: u64 = 0;
    const result = linux.read(handle, std.mem.asBytes(&value), @sizeOf(u64));
    if (linux.errno(result) != .SUCCESS) return 0;
    return value;
}

const Best = struct { ns: u64 = std.math.maxInt(u64), tsc: u64 = std.math.maxInt(u64), cycles: u64 = std.math.maxInt(u64) };

fn measure(io: Io, comptime State: type, comptime permute: fn (*State) void, comptime states_per_call: usize, name: []const u8, writer: *Io.Writer, cycles_fd: ?i32) !void {
    var state: State = std.mem.zeroes(State);
    var best: Best = .{};
    for (0..batches) |_| {
        const cycles_start = readCycles(cycles_fd);
        const start = Io.Clock.awake.now(io);
        const tsc_start = rdtsc();
        for (0..permutations_per_batch) |_| permute(&state);
        const tsc = rdtsc() -% tsc_start;
        const elapsed = start.durationTo(Io.Clock.awake.now(io));
        const cycles = readCycles(cycles_fd) -% cycles_start;
        best.ns = @min(best.ns, @as(u64, @intCast(elapsed.nanoseconds)));
        best.tsc = @min(best.tsc, tsc);
        best.cycles = @min(best.cycles, cycles);
    }
    std.mem.doNotOptimizeAway(&state);
    const per = @as(f64, @floatFromInt(permutations_per_batch * states_per_call));
    try writer.print("{s:<28} states {d}  ns/permutation/state {d:>7.1}  tsc {d:>8.1}  cycles_u {d:>8.1}\n", .{
        name, states_per_call, @as(f64, @floatFromInt(best.ns)) / per, @as(f64, @floatFromInt(best.tsc)) / per, @as(f64, @floatFromInt(best.cycles)) / per,
    });
    try writer.flush();
}

fn stdPermute(state: *keccak.State) void {
    var wrapped: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state.* };
    wrapped.permute();
    state.* = wrapped.st;
}

fn complementedPermute(state: *keccak.State) void {
    keccak.Rounds(u64).permuteLanesComplemented(state);
}

fn plainPermute(state: *keccak.State) void {
    keccak.Rounds(u64).permuteLanes(state);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    const cycles_fd = openCycles();
    try writer.print("target {s} {s}, optimize {s}, selected backend {s}, counters {s}\n", .{
        @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode), @tagName(keccak.backend.selected), if (cycles_fd != null) "on" else "off",
    });
    try measure(io, keccak.State, stdPermute, 1, "std KeccakF(1600)", writer, cycles_fd);
    try measure(io, keccak.State, keccak.permute, 1, "permute (selected)", writer, cycles_fd);
    try measure(io, keccak.State, plainPermute, 1, "scalar and-not", writer, cycles_fd);
    try measure(io, keccak.State, complementedPermute, 1, "scalar lane-complementing", writer, cycles_fd);
    if (keccak.rows.supported) try measure(io, keccak.State, keccak.rows.permute, 1, "rows (AVX-512)", writer, cycles_fd);
    inline for (.{ 2, 4, 8 }) |lanes| {
        const M = keccak.Multi(lanes);
        try measure(io, M.States, M.permute, lanes, std.fmt.comptimePrint("multi {d} states", .{lanes}), writer, cycles_fd);
    }
}
