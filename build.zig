const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const module = b.addModule("fastslhdsa", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", false);
    module.addOptions("fault_options", fault_options);
    const test_options = addTestOptions(b, target);
    module.addOptions("test_options", test_options);
    const sha256_options = sha256BackendOptions(b);
    module.addOptions("sha256_options", sha256_options);
    module.addOptions("hardening_options", hardeningOptions(b, false));

    const library = b.addLibrary(.{
        .name = "fastslhdsa",
        .root_module = module,
        .linkage = .static,
    });
    b.installArtifact(library);

    const tests = b.addTest(.{ .root_module = module });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit tests and KATs");
    test_step.dependOn(&run_tests.step);

    addKnownAnswerTests(b, module, target, optimize, test_step);
    const bench_library = benchLibrary(b, module, target, optimize, test_options, sha256_options);
    addBench(b, bench_library, target, optimize);
    addParallelBench(b, bench_library, target, optimize);
    addSimulation(b, target, test_step, test_options, sha256_options);
    addSha256Bench(b, target, optimize, module);
}

/// Whether the library instance carries signing without its self-checks
/// (hardening.Mode.unhardened). Off in the exported module; on only in the
/// simulation's instance and, with -Dunsafe_unhardened_bench=true, the
/// benchmarks' instance, which then time both.
fn hardeningOptions(b: *std.Build, unhardened: bool) *std.Build.Step.Options {
    const options = b.addOptions();
    options.addOption(bool, "unsafe_unhardened_bench", unhardened);
    return options;
}

/// The library the benchmarks link: the exported module, or with
/// -Dunsafe_unhardened_bench=true a private instance that also signs unchecked.
fn benchLibrary(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_options: *std.Build.Step.Options,
    sha256_options: *std.Build.Step.Options,
) *std.Build.Module {
    const unhardened = b.option(bool, "unsafe_unhardened_bench", "Benchmarks also time signing without its self-checks (never in the exported module)") orelse false;
    if (!unhardened) return module;
    const library = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", false);
    library.addOptions("fault_options", fault_options);
    library.addOptions("test_options", test_options);
    library.addOptions("sha256_options", sha256_options);
    library.addOptions("hardening_options", hardeningOptions(b, true));
    return library;
}

/// SHA-256 backend of the SLH-DSA hash kernels. auto picks from the target CPU features
/// (AVX-512 lanes, then SHA-NI streams, then AVX2 lanes, then aarch64 SHA2 streams, then
/// portable); any other value forces that backend and is a compile error when the target
/// lacks its features, so tests, benchmarks and the simulation can pin each backend.
pub const Sha256Backend = enum { auto, portable, sha_ni, avx2, avx512, aarch64 };

fn sha256BackendOptions(b: *std.Build) *std.Build.Step.Options {
    const backend = b.option(Sha256Backend, "sha256_backend", "SHA-256 backend for SLH-DSA: auto (default), portable, sha_ni, avx2, avx512, aarch64") orelse .auto;
    const options = b.addOptions();
    options.addOption(Sha256Backend, "backend", backend);
    return options;
}

/// zig build bench-sha256 -Doptimize=ReleaseFast: per-lane cost of every SHA-256 backend.
fn addSha256Bench(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    module: *std.Build.Module,
) void {
    const bench_sha256 = b.addExecutable(.{
        .name = "bench-sha256",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/sha256/bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "fastslhdsa", .module = module }},
        }),
    });
    const run_bench_sha256 = b.addRunArtifact(bench_sha256);
    const bench_sha256_step = b.step("bench-sha256", "Benchmark SHA-256 backends (use -Doptimize=ReleaseFast)");
    bench_sha256_step.dependOn(&run_bench_sha256.step);
}

/// zig build dst -- --seed N [--cases K]: the deterministic simulation in
/// dst/, against a library instance with fault injection compiled in.
fn addSimulation(b: *std.Build, target: std.Build.ResolvedTarget, test_step: *std.Build.Step, test_options: *std.Build.Step.Options, sha256_options: *std.Build.Step.Options) void {
    const optimize = b.option(std.builtin.Optimize, "dst-optimize", "Optimize mode for the simulation (default safe)") orelse .safe;
    const coverage = b.option(bool, "dst-coverage", "Count code edges of the library in the simulation (campaign feedback)") orelse false;
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", true);
    const dst_options = b.addOptions();
    dst_options.addOption(bool, "coverage", coverage);
    const library = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .fuzz = if (coverage) true else null,
    });
    library.addOptions("fault_options", fault_options);
    library.addOptions("test_options", test_options);
    library.addOptions("sha256_options", sha256_options);
    library.addOptions("hardening_options", hardeningOptions(b, true));
    const module = b.createModule(.{
        .root_source_file = b.path("dst/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    module.addOptions("dst_options", dst_options);
    if (coverage) {
        // The instrumentation's callbacks live in their own object so their
        // exports do not clash with the instrumented compilation unit.
        const callbacks = b.addObject(.{ .name = "sancov", .root_module = b.createModule(.{
            .root_source_file = b.path("dst/sancov.zig"),
            .target = target,
            .optimize = optimize,
        }) });
        module.addObject(callbacks);
    }
    const executable = b.addExecutable(.{ .name = "dst", .root_module = module });
    const run = b.addRunArtifact(executable);
    run.setCwd(b.path("."));
    run.addPassthruArgs();
    const step = b.step("dst", "Run the deterministic simulation (pass -- --seed N)");
    step.dependOn(&run.step);

    const install = b.addInstallArtifact(executable, .{});
    const install_step = b.step("dst-install", "Install the simulation binary to zig-out/bin/dst");
    install_step.dependOn(&install.step);

    const library_tests = b.addTest(.{ .root_module = library });
    const simulation_tests = b.addTest(.{ .root_module = module });
    test_step.dependOn(&b.addRunArtifact(library_tests).step);
    test_step.dependOn(&b.addRunArtifact(simulation_tests).step);
}

/// Unit-test breadth: equality tests of every small (s) parameter set run
/// natively; emulated targets (qemu) run the fast (f) sets and SHA2-128s.
fn addTestOptions(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Step.Options {
    const native = target.result.cpu.arch == b.graph.host.result.cpu.arch;
    const small_sets = b.option(bool, "test-small-sets", "Unit-test every small (s) parameter set (default: on native targets)") orelse native;
    const options = b.addOptions();
    options.addOption(bool, "small_sets", small_sets);
    return options;
}

const KatMode = enum { quick, default, full };

const acvp_parameter_sets = [_][]const u8{
    "SLH-DSA-SHA2-128s",  "SLH-DSA-SHA2-128f",  "SLH-DSA-SHA2-192s",  "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",  "SLH-DSA-SHA2-256f",  "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
};

/// Default KATs: every keyGen case, every SHA2-128s case, and signature
/// cases of fast sets covering SHAKE and the SHA-512 based H_msg and PRF_msg.
const kat_default_sig_gen = [_][]const u8{ "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f" };
const kat_default_sig_ver = [_][]const u8{
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128f",
};
/// Quick KATs, the default for emulated (foreign architecture) targets.
const kat_quick_key_gen = [_][]const u8{ "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f" };
const kat_quick_sig_gen = [_][]const u8{"SLH-DSA-SHA2-128f"};
const kat_quick_sig_ver = [_][]const u8{ "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f" };

/// zig build test [-Dkat=full]: NIST ACVP vectors from vectors/acvp.
fn addKnownAnswerTests(
    b: *std.Build,
    library: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    test_step: *std.Build.Step,
) void {
    const native = target.result.cpu.arch == b.graph.host.result.cpu.arch;
    const mode = b.option(KatMode, "kat", "ACVP vectors: quick, default (all SHA2-128s and a subset; quick on foreign targets) or full") orelse
        if (native) KatMode.default else KatMode.quick;
    const key_gen: []const []const u8 = switch (mode) {
        .quick => &kat_quick_key_gen,
        .default, .full => &acvp_parameter_sets,
    };
    const sig_gen: []const []const u8 = switch (mode) {
        .quick => &kat_quick_sig_gen,
        .default => &kat_default_sig_gen,
        .full => &acvp_parameter_sets,
    };
    const sig_ver: []const []const u8 = switch (mode) {
        .quick => &kat_quick_sig_ver,
        .default => &kat_default_sig_ver,
        .full => &acvp_parameter_sets,
    };
    const options = b.addOptions();
    options.addOption([]const []const u8, "key_gen", key_gen);
    options.addOption([]const []const u8, "sig_gen", sig_gen);
    options.addOption([]const []const u8, "sig_ver", sig_ver);
    const module = b.createModule(.{
        .root_source_file = b.path("src/slhdsa/kat.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    module.addOptions("kat_options", options);
    const selections = [_]struct { []const u8, []const []const u8 }{
        .{ "keyGen", key_gen },
        .{ "sigGen", sig_gen },
        .{ "sigVer", sig_ver },
    };
    for (selections) |selection| {
        for (selection[1]) |name| {
            module.addAnonymousImport(b.fmt("{s}/{s}", .{ selection[0], name }), .{
                .root_source_file = b.path(b.fmt("vectors/acvp/{s}/{s}.json", .{ selection[0], name })),
            });
        }
    }
    const tests = b.addTest(.{ .name = "kat", .root_module = module });
    test_step.dependOn(&b.addRunArtifact(tests).step);
}

/// zig build bench-parallel -Doptimize=ReleaseFast [-- --runs N --threads-max T --cache-layers-3]:
/// multi-thread and cached SLH-DSA-SHA2-128s signing.
fn addParallelBench(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/parallel.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "bench-parallel", .root_module = module });
    b.getInstallStep().dependOn(&b.addInstallArtifact(executable, .{}).step);
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    const step = b.step("bench-parallel", "Benchmark multi-thread and cached SLH-DSA-SHA2-128s signing (use -Doptimize=ReleaseFast)");
    step.dependOn(&run.step);
}

/// zig build bench -Doptimize=ReleaseFast: SLH-DSA-SHA2-128s timings.
fn addBench(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "bench", .root_module = module });
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    const step = b.step("bench", "Benchmark SLH-DSA-SHA2-128s keygen, sign and verify");
    step.dependOn(&run.step);
}
