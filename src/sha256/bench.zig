//! SHA-256 backend microbenchmark: nanoseconds and core cycles per compression per lane.
//! Every stream or lane runs a dependent chain: each output feeds the next message words,
//! as in WOTS+ and Merkle chains, so no part of the message schedule is loop-invariant. Configurations run round-robin per repetition so
//! background load spreads evenly; both the median and the fastest repetition are reported.
const std = @import("std");
const builtin = @import("builtin");
const fastslhdsa = @import("fastslhdsa");
const sha256 = fastslhdsa.sha256;
const x86 = sha256.x86;
const multi = sha256.multi;

const repetitions_count = 15;
const lane_compressions_per_run = 1 << 16;
const calibration_adds_per_iteration = 16;
const calibration_iterations = 1 << 24;

const Config = struct {
    name: []const u8,
    lanes: usize,
    run: *const fn (iterations: usize) u32,
};

fn testBlock() [sha256.block_bytes]u8 {
    var block: [sha256.block_bytes]u8 = undefined;
    for (&block, 0..) |*byte, index| byte.* = @truncate(index *% 37 +% 11);
    return block;
}

fn runPortable(iterations: usize) u32 {
    const block = testBlock();
    var block_mutable = block;
    var state = sha256.iv;
    for (0..iterations) |_| {
        sha256.compressPortable(&state, &block_mutable);
        block_mutable[0] = @truncate(state[7]);
    }
    return state[0];
}

fn runStdUpdate(iterations: usize) u32 {
    var data: [sha256.block_bytes * 64]u8 = undefined;
    for (&data, 0..) |*byte, index| byte.* = @truncate(index);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (0..iterations / 64) |_| hasher.update(&data);
    var digest: [sha256.digest_bytes]u8 = undefined;
    hasher.final(&digest);
    return digest[0];
}

fn ShaNiStreams(comptime stream_count: usize) type {
    return struct {
        fn run(iterations: usize) u32 {
            const block = testBlock();
            var states: [stream_count]x86.Packed = undefined;
            var words: [stream_count]x86.BlockWords = undefined;
            for (0..stream_count) |stream| {
                var state = sha256.iv;
                state[0] +%= @intCast(stream);
                states[stream] = x86.pack(&state);
                words[stream] = x86.loadBlock(&block);
            }
            for (0..iterations) |_| {
                x86.compressStreams(stream_count, &states, &words);
                for (0..stream_count) |stream| words[stream][0] ^= states[stream].cdgh;
            }
            var sum: u32 = 0;
            for (states) |packed_state| sum +%= packed_state.abef[0];
            return sum;
        }
    };
}

fn MultiLanes(comptime lane_count: usize) type {
    const L = multi.Lanes(lane_count);
    return struct {
        fn initStates() L.States {
            var states = L.splat(&sha256.iv);
            states[0] +%= std.simd.iota(u32, lane_count);
            return states;
        }

        /// Each block's words derive from the previous output, as a Merkle parent does.
        fn run(iterations: usize) u32 {
            var states = initStates();
            for (0..iterations) |_| {
                var words: L.BlockWords = undefined;
                inline for (0..multi.block_words) |index| {
                    words[index] = states[index % multi.state_words] +% @as(L.Word, @splat(index));
                }
                L.compress(&states, &words);
            }
            return @reduce(.Add, states[0]);
        }

        fn runFinal(comptime final_block: multi.FinalBlock) fn (usize) u32 {
            return struct {
                fn run(iterations: usize) u32 {
                    var data_words: [final_block.dataWordsCount()]L.Word = @splat(@splat(0x01020304));
                    data_words[data_words.len - 1] = @splat(0);
                    var states = initStates();
                    for (0..iterations) |_| {
                        L.compressFinal(final_block, &states, &data_words);
                        data_words[0] ^= states[7];
                    }
                    return @reduce(.Add, states[0]);
                }
            }.run;
        }

        /// runChainF with the first rounds_done rounds (uniform ADRS words) run once up front.
        fn runChainFAfterPrefix(comptime rounds_done: usize) fn (usize) u32 {
            return struct {
                fn run(iterations: usize) u32 {
                    const shape = multi.slh_dsa_sha2_n16;
                    const words_count = comptime shape.f.dataWordsCount();
                    var midstate = sha256.iv;
                    sha256.compressPortable(&midstate, &testBlock());
                    const uniform: [rounds_done]u32 = @splat(0x0a0b0c0d);
                    const prefix = multi.RoundsPrefix.init(&midstate, &uniform);
                    var data_words: [words_count]L.Word = @splat(@splat(0x0a0b0c0d));
                    var states = L.splat(&midstate);
                    const half: L.Word = @splat(16);
                    const high_mask: L.Word = @splat(0xffff_0000);
                    for (0..iterations) |_| {
                        data_words[5] = (data_words[5] & high_mask) | (states[0] >> half);
                        inline for (6..9) |index| {
                            data_words[index] = (states[index - 6] << half) | (states[index - 5] >> half);
                        }
                        data_words[9] = states[3] << half;
                        L.compressFinalAfterPrefix(shape.f, rounds_done, &prefix, &data_words, &states);
                    }
                    return @reduce(.Add, states[0]);
                }
            }.run;
        }

        /// A WOTS+-style F chain: every step restarts from the midstate and hashes the
        /// previous n-byte output placed after the compressed ADRS.
        fn runChainF(iterations: usize) u32 {
            const shape = multi.slh_dsa_sha2_n16;
            const words_count = comptime shape.f.dataWordsCount();
            var midstate = sha256.iv;
            sha256.compressPortable(&midstate, &testBlock());
            const midstates = L.splat(&midstate);
            var data_words: [words_count]L.Word = @splat(@splat(0x0a0b0c0d));
            var states = midstates;
            const half: L.Word = @splat(16);
            const high_mask: L.Word = @splat(0xffff_0000);
            for (0..iterations) |_| {
                data_words[5] = (data_words[5] & high_mask) | (states[0] >> half);
                inline for (6..9) |index| {
                    data_words[index] = (states[index - 6] << half) | (states[index - 5] >> half);
                }
                data_words[9] = states[3] << half;
                states = midstates;
                L.compressFinal(shape.f, &states, &data_words);
            }
            return @reduce(.Add, states[0]);
        }
    };
}

fn Hybrid(comptime lane_count: usize, comptime stream_count: usize) type {
    const L = multi.Lanes(lane_count);
    return struct {
        fn run(iterations: usize) u32 {
            var lane_states = MultiLanes(lane_count).initStates();
            var blocks: [lane_count][sha256.block_bytes]u8 = @splat(testBlock());
            var lane_words = L.loadBlocks(&blocks);
            var stream_states: [stream_count]x86.Packed = undefined;
            var stream_words: [stream_count]x86.BlockWords = undefined;
            for (0..stream_count) |stream| {
                stream_states[stream] = x86.pack(&sha256.iv);
                stream_words[stream] = x86.loadBlock(&blocks[0]);
            }
            for (0..iterations) |_| {
                L.compress(&lane_states, &lane_words);
                x86.compressStreams(stream_count, &stream_states, &stream_words);
                lane_words[0] ^= lane_states[7];
                for (0..stream_count) |stream| stream_words[stream][0] ^= stream_states[stream].cdgh;
            }
            return @reduce(.Add, lane_states[0]) +% stream_states[0].abef[0];
        }
    };
}

const configs = blk: {
    var list: []const Config = &.{
        .{ .name = "portable", .lanes = 1, .run = runPortable },
        .{ .name = "std.crypto Sha256.update", .lanes = 1, .run = runStdUpdate },
    };
    if (x86.enabled_comptime) {
        for ([_]usize{ 1, 2, 3, 4, 5, 6, 8 }) |stream_count| {
            list = list ++ [_]Config{.{
                .name = std.fmt.comptimePrint("sha-ni {d} stream(s)", .{stream_count}),
                .lanes = stream_count,
                .run = ShaNiStreams(stream_count).run,
            }};
        }
    }
    if (x86.enabled_comptime) {
        for ([_][2]usize{ .{ 16, 1 }, .{ 16, 2 }, .{ 16, 3 }, .{ 32, 2 } }) |shape| {
            list = list ++ [_]Config{.{
                .name = std.fmt.comptimePrint("hybrid {d} lanes + {d} sha-ni", .{ shape[0], shape[1] }),
                .lanes = shape[0] + shape[1],
                .run = Hybrid(shape[0], shape[1]).run,
            }};
        }
    }
    for ([_]usize{ 4, 8, 16, 32, 64 }) |lane_count| {
        list = list ++ [_]Config{.{
            .name = std.fmt.comptimePrint("multi {d} lanes compress", .{lane_count}),
            .lanes = lane_count,
            .run = MultiLanes(lane_count).run,
        }};
    }
    for ([_]usize{ 8, 16, 32 }) |lane_count| {
        const lanes = MultiLanes(lane_count);
        list = list ++ [_]Config{
            .{
                .name = std.fmt.comptimePrint("multi {d} lanes final F (38 B)", .{lane_count}),
                .lanes = lane_count,
                .run = lanes.runFinal(multi.slh_dsa_sha2_n16.f),
            },
            .{
                .name = std.fmt.comptimePrint("multi {d} lanes final H (54 B)", .{lane_count}),
                .lanes = lane_count,
                .run = lanes.runFinal(multi.slh_dsa_sha2_n16.h),
            },
            .{
                .name = std.fmt.comptimePrint("multi {d} lanes F chain", .{lane_count}),
                .lanes = lane_count,
                .run = lanes.runChainF,
            },
            .{
                .name = std.fmt.comptimePrint("multi {d} lanes F chain, 3-round prefix", .{lane_count}),
                .lanes = lane_count,
                .run = lanes.runChainFAfterPrefix(3),
            },
            .{
                .name = std.fmt.comptimePrint("multi {d} lanes F chain, 5-round prefix", .{lane_count}),
                .lanes = lane_count,
                .run = lanes.runChainFAfterPrefix(5),
            },
        };
    }
    break :blk list;
};

fn nowNanoseconds() u64 {
    var timespec: std.os.linux.timespec = undefined;
    const result = std.os.linux.clock_gettime(.MONOTONIC, &timespec);
    std.debug.assert(result == 0);
    return @as(u64, @intCast(timespec.sec)) * std.time.ns_per_s + @as(u64, @intCast(timespec.nsec));
}

/// Core clock in GHz from a chain of dependent one-cycle adds.
fn coreGigahertz() f64 {
    const start = nowNanoseconds();
    var counter: u64 = calibration_iterations;
    var accumulator: u64 = 0;
    if (builtin.cpu.arch == .x86_64) {
        asm volatile (
            \\1:
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ add $1, %[accumulator]
            \\ dec %[counter]
            \\ jnz 1b
            : [accumulator] "+r" (accumulator),
              [counter] "+r" (counter),
            :
            : .{ .cc = true });
    } else return 0;
    const elapsed = nowNanoseconds() - start;
    std.mem.doNotOptimizeAway(accumulator);
    const adds: f64 = @floatFromInt(calibration_iterations * calibration_adds_per_iteration);
    return adds / @as(f64, @floatFromInt(elapsed));
}

fn lessThan(_: void, left: f64, right: f64) bool {
    return left < right;
}

pub fn main(init: std.process.Init) !void {
    var buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &stdout_writer.interface;

    var samples: [configs.len][repetitions_count]f64 = undefined;
    var gigahertz_samples: [repetitions_count]f64 = undefined;
    for (0..repetitions_count) |repetition| {
        gigahertz_samples[repetition] = coreGigahertz();
        inline for (configs, 0..) |config, index| {
            const iterations = lane_compressions_per_run / config.lanes;
            const start = nowNanoseconds();
            const checksum = config.run(iterations);
            const elapsed = nowNanoseconds() - start;
            std.mem.doNotOptimizeAway(checksum);
            const lane_compressions: f64 = @floatFromInt(iterations * config.lanes);
            samples[index][repetition] = @as(f64, @floatFromInt(elapsed)) / lane_compressions;
        }
    }
    std.mem.sort(f64, &gigahertz_samples, {}, lessThan);
    const gigahertz = gigahertz_samples[repetitions_count / 2];
    try out.print("cpu {s}, core clock {d:.2} GHz (median of {d}), {d} repetitions\n", .{
        builtin.cpu.model.name, gigahertz, repetitions_count, repetitions_count,
    });
    try out.print("{s:<34} {s:>5} {s:>10} {s:>10} {s:>12} {s:>10}\n", .{
        "backend", "lanes", "ns/lane", "min ns", "cycles/lane", "Mcomp/s",
    });
    inline for (configs, 0..) |config, index| {
        std.mem.sort(f64, &samples[index], {}, lessThan);
        const median = samples[index][repetitions_count / 2];
        const fastest = samples[index][0];
        try out.print("{s:<34} {d:>5} {d:>10.2} {d:>10.2} {d:>12.1} {d:>10.1}\n", .{
            config.name, config.lanes, median, fastest, median * gigahertz, 1000.0 / median,
        });
    }
    try out.flush();
}
