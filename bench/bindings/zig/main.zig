//! Native Zig API timings in the JSON Lines format every harness under bench/bindings
//! prints (bench/bindings/README.md). Scenarios: keygen, sign (one-shot, hedged),
//! signer_T (Scheduled signing with a T-thread pool and the top two layers cached,
//! the cache built before timing; T any count up to threads_max, or signer_all for
//! FASTSLHDSA_BENCH_THREADS_ALL) and verify. Every timed signature is hardened.

const std = @import("std");
const fastslhdsa = @import("fastslhdsa");

const slhdsa = fastslhdsa.slhdsa;
const Io = std.Io;
const assert = std.debug.assert;

const sets = .{
    slhdsa.SlhDsaSha2_128s,  slhdsa.SlhDsaSha2_128f,  slhdsa.SlhDsaSha2_192s,
    slhdsa.SlhDsaSha2_192f,  slhdsa.SlhDsaSha2_256s,  slhdsa.SlhDsaSha2_256f,
    slhdsa.SlhDsaShake_128s, slhdsa.SlhDsaShake_128f, slhdsa.SlhDsaShake_192s,
    slhdsa.SlhDsaShake_192f, slhdsa.SlhDsaShake_256s, slhdsa.SlhDsaShake_256f,
};
const threads_max = 192;
const BenchPool = slhdsa.Pool(threads_max - 1);
const cache_layers = 2;
const runs_max = 2000;
const verify_runs_factor = 10;
const warmup_runs = 3;
const message_bytes = 32;
const scenarios_max = 32;
const runs_default = "15";
const scenarios_default = "keygen,sign,signer_1,signer_4,verify";
const set_default = "SLH-DSA-SHA2-128s";
const signer_prefix = "signer_";

const message: [message_bytes]u8 = blk: {
    var bytes: [message_bytes]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = index;
    break :blk bytes;
};

const Scenario = union(enum) { keygen, sign, signer: u32, verify };

const Labels = struct { platform: []const u8, cpu: []const u8, cores: []const u8, commit: []const u8 };

const Config = struct {
    runs: u32,
    threads_all: u32,
    sets: []const u8,
    scenario_names: [scenarios_max][]const u8,
    scenarios: [scenarios_max]Scenario,
    scenario_count: u32,
    labels: Labels,
};

/// The worker pool of the running signer scenario: one at a time, started per scenario.
var pool: BenchPool = undefined;

fn environment(map: *const std.process.Environ.Map, name: []const u8, default: []const u8) []const u8 {
    const value = map.get(name) orelse return default;
    if (value.len == 0) return default;
    return value;
}

fn parseScenario(name: []const u8, threads_all: u32) !Scenario {
    if (std.mem.eql(u8, name, "keygen")) return .keygen;
    if (std.mem.eql(u8, name, "sign")) return .sign;
    if (std.mem.eql(u8, name, "verify")) return .verify;
    if (!std.mem.startsWith(u8, name, signer_prefix)) return error.UnknownScenario;
    const count = name[signer_prefix.len..];
    const threads = if (std.mem.eql(u8, count, "all")) threads_all else try std.fmt.parseInt(u32, count, 10);
    if (threads == 0 or threads > threads_max) return error.ThreadsOutOfRange;
    return .{ .signer = threads };
}

fn parseConfig(map: *const std.process.Environ.Map) !Config {
    var config: Config = undefined;
    config.runs = try std.fmt.parseInt(u32, environment(map, "FASTSLHDSA_BENCH_RUNS", runs_default), 10);
    if (config.runs == 0 or config.runs * verify_runs_factor > runs_max) return error.RunsOutOfRange;
    config.threads_all = try std.fmt.parseInt(u32, environment(map, "FASTSLHDSA_BENCH_THREADS_ALL", "0"), 10);
    config.sets = environment(map, "FASTSLHDSA_BENCH_SETS", set_default);
    config.labels = .{
        .platform = environment(map, "FASTSLHDSA_BENCH_PLATFORM", "unknown"),
        .cpu = environment(map, "FASTSLHDSA_BENCH_CPU", "unknown"),
        .cores = environment(map, "FASTSLHDSA_BENCH_CORES", "0"),
        .commit = environment(map, "FASTSLHDSA_BENCH_COMMIT", "unknown"),
    };
    _ = try std.fmt.parseInt(u32, config.labels.cores, 10);
    config.scenario_count = 0;
    var names = std.mem.splitScalar(u8, environment(map, "FASTSLHDSA_BENCH_SCENARIOS", scenarios_default), ',');
    while (names.next()) |name| {
        if (config.scenario_count == scenarios_max) return error.TooManyScenarios;
        config.scenarios[config.scenario_count] = try parseScenario(name, config.threads_all);
        config.scenario_names[config.scenario_count] = name;
        config.scenario_count += 1;
    }
    assert(config.scenario_count >= 1);
    return config;
}

fn elapsedNanoseconds(io: Io, start: Io.Timestamp) u64 {
    return @intCast(start.durationTo(Io.Clock.awake.now(io)).nanoseconds);
}

fn report(writer: *Io.Writer, config: *const Config, set_name: []const u8, scenario_name: []const u8, samples: []u64) !void {
    assert(samples.len >= 1);
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const median_ms = @as(f64, @floatFromInt(samples[samples.len / 2])) / std.time.ns_per_ms;
    const min_ms = @as(f64, @floatFromInt(samples[0])) / std.time.ns_per_ms;
    assert(min_ms <= median_ms);
    try writer.print(
        "{{\"language\":\"Zig\",\"platform\":{f},\"cpu\":{f},\"cores\":{s},\"library_commit\":{f},\"parameter_set\":\"{s}\",\"scenario\":\"{s}\",\"runs\":{d},\"median_ms\":{d:.6},\"min_ms\":{d:.6}}}\n",
        .{ std.json.fmt(config.labels.platform, .{}), std.json.fmt(config.labels.cpu, .{}), config.labels.cores, std.json.fmt(config.labels.commit, .{}), set_name, scenario_name, samples.len, median_ms, min_ms },
    );
    try writer.flush();
}

fn SetBench(comptime Scheme: type) type {
    return struct {
        const Cached = Scheme.Scheduled(cache_layers);
        var cache: Cached.Cache = undefined;
        var state: Cached.State = .init;

        fn keyPair(io: Io) !Scheme.KeyPair {
            var seeds: [3]Scheme.Seed = undefined;
            try io.randomSecure(std.mem.asBytes(&seeds));
            defer std.crypto.secureZero(u8, std.mem.asBytes(&seeds));
            return Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
        }

        fn signOnce(io: Io, scenario: Scenario, secret_key: *const Scheme.SecretKey, signature: *Scheme.Signature) !void {
            var opt_rand: Scheme.Seed = undefined;
            try io.randomSecure(&opt_rand);
            switch (scenario) {
                .sign => try Scheme.sign(secret_key, &message, "", &opt_rand, signature),
                .signer => try Cached.sign(&pool, &state, &cache, secret_key, &message, "", &opt_rand, signature),
                .keygen, .verify => unreachable,
            }
        }

        fn timeKeygen(io: Io, samples: []u64) !void {
            for (0..warmup_runs) |_| _ = try keyPair(io);
            for (samples) |*sample| {
                const start = Io.Clock.awake.now(io);
                var key_pair = try keyPair(io);
                sample.* = elapsedNanoseconds(io, start);
                assert(std.mem.eql(u8, key_pair.secret_key[2 * Scheme.n ..], &key_pair.public_key));
                std.crypto.secureZero(u8, &key_pair.secret_key);
            }
        }

        fn timeSign(io: Io, scenario: Scenario, key_pair: *const Scheme.KeyPair, samples: []u64) !void {
            var signature: Scheme.Signature = undefined;
            for (0..warmup_runs) |_| try signOnce(io, scenario, &key_pair.secret_key, &signature);
            for (samples) |*sample| {
                const start = Io.Clock.awake.now(io);
                try signOnce(io, scenario, &key_pair.secret_key, &signature);
                sample.* = elapsedNanoseconds(io, start);
            }
            assert(try Scheme.verify(&key_pair.public_key, &message, "", &signature));
        }

        fn timeVerify(io: Io, key_pair: *const Scheme.KeyPair, samples: []u64) !void {
            var signature: Scheme.Signature = undefined;
            try signOnce(io, .sign, &key_pair.secret_key, &signature);
            for (0..warmup_runs) |_| assert(try Scheme.verify(&key_pair.public_key, &message, "", &signature));
            for (samples) |*sample| {
                const start = Io.Clock.awake.now(io);
                const valid = try Scheme.verify(&key_pair.public_key, &message, "", &signature);
                sample.* = elapsedNanoseconds(io, start);
                assert(valid);
            }
        }

        fn timeSigner(io: Io, threads: u32, key_pair: *const Scheme.KeyPair, samples: []u64) !void {
            assert(threads >= 1);
            assert(threads <= threads_max);
            try pool.init(io, threads - 1);
            defer pool.deinit();
            assert(pool.threadCount() == threads);
            try cache.build(&pool, &key_pair.secret_key);
            defer cache.zeroize();
            try timeSign(io, .{ .signer = threads }, key_pair, samples);
        }

        fn run(io: Io, writer: *Io.Writer, config: *const Config) !void {
            var samples: [runs_max]u64 = undefined;
            var key_pair = try keyPair(io);
            defer std.crypto.secureZero(u8, &key_pair.secret_key);
            for (config.scenarios[0..config.scenario_count], config.scenario_names[0..config.scenario_count]) |scenario, name| {
                const runs = if (scenario == .verify) config.runs * verify_runs_factor else config.runs;
                const timed = samples[0..runs];
                switch (scenario) {
                    .keygen => try timeKeygen(io, timed),
                    .sign => try timeSign(io, .sign, &key_pair, timed),
                    .signer => |threads| try timeSigner(io, threads, &key_pair, timed),
                    .verify => try timeVerify(io, &key_pair, timed),
                }
                try report(writer, config, Scheme.params.name, name, timed);
            }
        }
    };
}

fn wanted(list: []const u8, name: []const u8) bool {
    if (std.mem.eql(u8, list, "all")) return true;
    var names = std.mem.splitScalar(u8, list, ',');
    while (names.next()) |entry| {
        if (std.mem.eql(u8, entry, name)) return true;
    }
    return false;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const config = try parseConfig(init.environ_map);
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const writer = &stdout_writer.interface;
    var matched: u32 = 0;
    inline for (sets) |Scheme| {
        if (wanted(config.sets, Scheme.params.name)) {
            matched += 1;
            try SetBench(Scheme).run(io, writer, &config);
        }
    }
    if (matched == 0) return error.UnknownSet;
}
