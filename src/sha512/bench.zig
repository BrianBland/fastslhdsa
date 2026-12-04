//! zig build bench-sha512 -Doptimize=ReleaseFast: TSC cycles per lane-compression of the
//! SHA-512 multi-buffer at each lane count, the portable single-block compression and
//! std's, fastest of many short runs.

const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");

const sha512 = fastslhdsa.sha512;
const multi = sha512.multi;
const Io = std.Io;

const repetitions = 2000;
const compressions_per_run = 64;
const lane_counts = [_]usize{ 4, 8, 16, 32 };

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

fn benchLanes(comptime lane_count: usize, writer: *Io.Writer) !void {
    const L = multi.Lanes(lane_count);
    var words: L.BlockWords = undefined;
    for (&words, 0..) |*word, index| word.* = @splat(@as(u64, index) *% 0x9e3779b97f4a7c15);
    var states = L.splat(&sha512.iv);
    var fastest: u64 = std.math.maxInt(u64);
    for (0..repetitions) |_| {
        const start = rdtsc();
        for (0..compressions_per_run) |_| {
            L.compress(&states, &words);
            std.mem.doNotOptimizeAway(&states);
        }
        fastest = @min(fastest, rdtsc() -% start);
    }
    const per_lane = @as(f64, @floatFromInt(fastest)) / (compressions_per_run * lane_count);
    try writer.print("multi-buffer {d:>2} lanes: {d:>7.1} tsc cycles per lane-compression\n", .{ lane_count, per_lane });
}

fn benchSingle(comptime name: []const u8, comptime compress: anytype, writer: *Io.Writer) !void {
    var block: [sha512.block_bytes]u8 = undefined;
    for (&block, 0..) |*byte, index| byte.* = @truncate(index *% 37);
    var state = sha512.iv;
    var fastest: u64 = std.math.maxInt(u64);
    for (0..repetitions) |_| {
        const start = rdtsc();
        for (0..compressions_per_run) |_| {
            compress(&state, &block);
            std.mem.doNotOptimizeAway(&state);
        }
        fastest = @min(fastest, rdtsc() -% start);
    }
    const per_block = @as(f64, @floatFromInt(fastest)) / compressions_per_run;
    try writer.print("{s}: {d:>7.1} tsc cycles per compression\n", .{ name, per_block });
}

fn stdCompress(state: *sha512.State, block: *const [sha512.block_bytes]u8) void {
    var hasher = std.crypto.hash.sha2.Sha512.init(.{});
    hasher.s = state.*;
    hasher.update(block);
    state.* = hasher.s;
}

pub fn main(init: std.process.Init) !void {
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), init.io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    try writer.print("target {s} {s}, optimize {s}\n", .{ @tagName(builtin.cpu.arch), builtin.cpu.model.name, @tagName(builtin.mode) });
    inline for (lane_counts) |lane_count| try benchLanes(lane_count, writer);
    try benchSingle("portable single block", sha512.compressPortable, writer);
    try benchSingle("std single block     ", stdCompress, writer);
    try writer.flush();
}
