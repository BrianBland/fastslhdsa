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
    addSetsBench(b, bench_library, target, optimize);
    addCompareUnhardened(b, bench_library, target, optimize);
    addParallelBench(b, bench_library, target, optimize);
    addOpsBench(b, bench_library, target, optimize);
    addSimulation(b, target, test_step, test_options, sha256_options);
    addSha256Bench(b, target, optimize, module);
    addFfi(b, target);
    addShakeBench(b, bench_library, target, optimize);
    addKeccakBench(b, target, optimize, module);
    addSha512Bench(b, target, optimize, module);
}

/// zig build bench-keccak -Doptimize=ReleaseFast: cycles per Keccak-f[1600] permutation per state.
fn addKeccakBench(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, module: *std.Build.Module) void {
    const executable = b.addExecutable(.{
        .name = "bench-keccak",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/keccak/bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "fastslhdsa", .module = module }},
        }),
    });
    const run = b.addRunArtifact(executable);
    const step = b.step("bench-keccak", "Benchmark Keccak-f[1600] permutations (use -Doptimize=ReleaseFast)");
    step.dependOn(&run.step);
}

/// zig build bench-shake -Doptimize=ReleaseFast [-- --set S --op O --runs N --threads T]:
/// SLH-DSA-SHAKE timings of every set; installed as zig-out/bin/bench-shake.
fn addShakeBench(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/shake.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "bench-shake", .root_module = module });
    b.getInstallStep().dependOn(&b.addInstallArtifact(executable, .{}).step);
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    const step = b.step("bench-shake", "Benchmark every SLH-DSA-SHAKE set (use -Doptimize=ReleaseFast)");
    step.dependOn(&run.step);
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
    b.getInstallStep().dependOn(&b.addInstallArtifact(bench_sha256, .{}).step);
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

/// zig build bench-ops -Doptimize=ReleaseFast [-- --runs N --raw --only OP]: one-thread
/// SLH-DSA-SHA2-128s operations with user-mode cycle and instruction counts.
fn addOpsBench(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/ops.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "bench-ops", .root_module = module });
    b.getInstallStep().dependOn(&b.addInstallArtifact(executable, .{}).step);
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    const step = b.step("bench-ops", "Benchmark one-thread SLH-DSA-SHA2-128s operations with cycle and instruction counts (use -Doptimize=ReleaseFast)");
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

// ---------------------------------------------------------------- C ABI

const ffi_variants = @import("src/ffi/variants.zig");

/// Targets of zig build dist: directory name and target query.
const dist_targets = [_]struct { []const u8, []const u8 }{
    .{ "x86_64-linux-gnu", "x86_64-linux-gnu.2.17" },
    .{ "x86_64-linux-musl", "x86_64-linux-musl" },
    .{ "aarch64-linux-gnu", "aarch64-linux-gnu.2.17" },
    .{ "aarch64-linux-musl", "aarch64-linux-musl" },
    .{ "x86_64-macos", "x86_64-macos.11.0" },
    .{ "aarch64-macos", "aarch64-macos.11.0" },
    .{ "x86_64-windows-gnu", "x86_64-windows-gnu" },
    .{ "aarch64-windows-gnu", "aarch64-windows-gnu" },
    .{ "aarch64-ios", "aarch64-ios.13.0" },
    .{ "aarch64-ios-simulator", "aarch64-ios.13.0-simulator" },
    .{ "x86_64-ios-simulator", "x86_64-ios.13.0-simulator" },
    .{ "wasm32-freestanding", "wasm32-freestanding" },
};

/// Stack of the wasm32 module: signing the largest parameter set keeps a
/// few hundred KiB of state on the stack.
const wasm_stack_bytes = 8 * 1024 * 1024;

const FfiConfig = struct {
    optimize: std.builtin.Optimize,
    /// Pick the core variant at run time (a portable library) or build one
    /// core for the target's CPU.
    dispatch: bool,
    /// Build only this variant (tests run each variant on one host).
    forced_variant: ?[]const u8,
};

const FfiArtifacts = struct {
    static: ?*std.Build.Step.Compile,
    shared: ?*std.Build.Step.Compile,
    wasm: ?*std.Build.Step.Compile,
};

/// The library module of src/root.zig for one target, without fault injection.
fn ffiLibraryModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.Optimize) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .pic = true,
        .single_threaded = if (target.result.cpu.arch.isWasm()) true else null,
    });
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", false);
    module.addOptions("fault_options", fault_options);
    const test_options = b.addOptions();
    test_options.addOption(bool, "small_sets", false);
    module.addOptions("test_options", test_options);
    const sha256_options = b.addOptions();
    sha256_options.addOption(Sha256Backend, "backend", .auto);
    module.addOptions("sha256_options", sha256_options);
    module.addOptions("hardening_options", hardeningOptions(b, false));
    return module;
}

/// Whether the build picks a core variant at run time by default: unless -Dcpu named
/// a CPU. (-Dcpu=native on the native target is indistinguishable from no -Dcpu: use
/// -Dlib-dispatch=false for a library fixed to this machine's CPU.)
fn ffiDispatches(target: std.Build.ResolvedTarget) bool {
    const query = target.query;
    return query.cpu_model == .determined_by_arch_os and
        query.cpu_features_add.isEmpty() and
        query.cpu_features_sub.isEmpty();
}

/// The target with its baseline CPU: what a dispatched library assumes of every CPU.
fn ffiBaselineTarget(b: *std.Build, target: std.Build.ResolvedTarget) std.Build.ResolvedTarget {
    var query = target.query;
    query.cpu_model = .baseline;
    query.cpu_features_add = .empty;
    query.cpu_features_sub = .empty;
    return b.resolveTargetQuery(query);
}

/// The entry layer plus one core object per variant, linked as one module.
fn ffiEntryModule(b: *std.Build, requested: std.Build.ResolvedTarget, config: FfiConfig) *std.Build.Module {
    const dispatch = config.dispatch;
    const target = if (dispatch) ffiBaselineTarget(b, requested) else requested;
    const arch = target.result.cpu.arch;
    const os = target.result.os.tag;
    var names: [ffi_variants.variants_max][]const u8 = undefined;
    var count: usize = 0;
    var cpus: [ffi_variants.variants_max]std.Target.Cpu = undefined;
    if (!dispatch) {
        names[0] = "target";
        cpus[0] = target.result.cpu;
        count = 1;
    } else if (config.forced_variant) |forced| {
        const definition = ffi_variants.find(arch, forced) orelse std.debug.panic("unknown -Dlib-variant {s} for {s}", .{ forced, @tagName(arch) });
        names[0] = definition.name;
        cpus[0] = ffi_variants.cpuFor(definition, target.result.cpu);
        count = 1;
    } else {
        const list = ffi_variants.forBaseline(target.result.cpu);
        for (list.slice()) |definition| {
            names[count] = definition.name;
            cpus[count] = ffi_variants.cpuFor(definition, target.result.cpu);
            count += 1;
        }
    }
    const ffi_options = b.addOptions();
    ffi_options.addOption([]const []const u8, "variants", names[0..count]);
    ffi_options.addOption(bool, "dispatch", dispatch);
    ffi_options.addOption(bool, "forced", config.forced_variant != null);
    const strip = config.optimize == .fast or config.optimize == .small;
    const entry = b.createModule(.{
        .root_source_file = b.path("src/ffi/root.zig"),
        .target = target,
        .optimize = config.optimize,
        .strip = strip,
        .pic = true,
        .link_libc = if (arch.isWasm()) null else true,
        .single_threaded = if (arch.isWasm()) true else null,
        .imports = &.{.{ .name = "fastslhdsa", .module = ffiLibraryModule(b, target, config.optimize) }},
    });
    entry.addOptions("ffi_options", ffi_options);
    // bcrypt ships with every Windows SDK and MinGW; never ask pkg-config, which on the
    // GitHub Windows images is a Strawberry Perl shim that fails instead of reporting absence.
    if (os == .windows) entry.linkSystemLibrary("bcrypt", .{ .use_pkg_config = .no });
    for (names[0..count], cpus[0..count]) |name, cpu| {
        const variant_target = b.resolveTargetQuery(.{
            .cpu_arch = arch,
            .os_tag = os,
            .abi = target.result.abi,
            .os_version_min = target.query.os_version_min,
            .os_version_max = target.query.os_version_max,
            .glibc_version = target.query.glibc_version,
            .cpu_model = .{ .explicit = cpu.model },
            .cpu_features_add = cpu.features,
        });
        const variant_options = b.addOptions();
        variant_options.addOption([]const u8, "name", name);
        const core = b.createModule(.{
            .root_source_file = b.path("src/ffi/core.zig"),
            .target = variant_target,
            .optimize = config.optimize,
            .strip = strip,
            .pic = true,
            .link_libc = if (arch.isWasm()) null else true,
            .single_threaded = if (arch.isWasm()) true else null,
            .imports = &.{.{ .name = "fastslhdsa", .module = ffiLibraryModule(b, variant_target, config.optimize) }},
        });
        core.addOptions("ffi_variant", variant_options);
        entry.addObject(b.addObject(.{ .name = b.fmt("fastslhdsa-core-{s}", .{name}), .root_module = core }));
    }
    return entry;
}

fn addFfiArtifacts(b: *std.Build, target: std.Build.ResolvedTarget, config: FfiConfig) FfiArtifacts {
    if (target.result.cpu.arch.isWasm()) {
        const wasm = b.addExecutable(.{ .name = "fastslhdsa", .root_module = ffiEntryModule(b, target, config) });
        wasm.entry = .disabled;
        wasm.rdynamic = true;
        wasm.stack_size = wasm_stack_bytes;
        return .{ .static = null, .shared = null, .wasm = wasm };
    }
    const static = b.addLibrary(.{ .name = "fastslhdsa", .root_module = ffiEntryModule(b, target, config), .linkage = .static });
    // compiler_rt built for the baseline CPU would bring its memcpy and memset
    // (byte loops for SSE2) into the host binary ahead of libc, three times
    // slower signing; hosts link their own builtins and libc. Windows keeps
    // them for toolchains without __divti3 and friends, except for MSVC, whose link.exe
    // rejects Zig's compiler_rt object (LNK1143); there the C runtime and the host
    // language's builtins (Rust's compiler_builtins) provide them.
    static.bundle_compiler_rt = target.result.os.tag == .windows and target.result.abi != .msvc;
    // iOS apps link static libraries (an XCFramework); a dylib would need the SDK's
    // libSystem stubs, which a cross build does not have.
    const os = target.result.os.tag;
    if (os.isDarwin() and os != .macos) return .{ .static = static, .shared = null, .wasm = null };
    const shared = b.addLibrary(.{ .name = "fastslhdsa", .root_module = ffiEntryModule(b, target, config), .linkage = .dynamic });
    return .{ .static = static, .shared = shared, .wasm = null };
}

/// Installs the libraries under directory/lib (zig-out/lib by default) and the header;
/// with a manifest run step, also lists each installed file for its sha256 sum.
fn installFfi(b: *std.Build, step: *std.Build.Step, artifacts: FfiArtifacts, directory: ?[]const u8, manifest: ?*std.Build.Step.Run) void {
    const lib_dir = if (directory) |dir| b.fmt("{s}/lib", .{dir}) else "lib";
    const header_dir = if (directory) |dir| b.fmt("{s}/include", .{dir}) else "include";
    const dest_dir: std.Build.Step.InstallArtifact.Options.Dir = .{ .override = .{ .custom = lib_dir } };
    for ([_]?*std.Build.Step.Compile{ artifacts.static, artifacts.shared, artifacts.wasm }) |maybe| {
        const artifact = maybe orelse continue;
        const windows = artifact.rootModuleTarget().os.tag == .windows;
        const is_windows_dll = windows and artifact.isDynamicLibrary();
        // On Windows the static library and the DLL's import library would both be
        // fastslhdsa.lib: the static one is fastslhdsa_static.lib.
        const file_name = if (windows and !artifact.isDynamicLibrary() and artifact.kind == .lib) "fastslhdsa_static.lib" else artifact.out_filename;
        const install = b.addInstallArtifact(artifact, .{
            .dest_dir = dest_dir,
            .dest_sub_path = file_name,
            .implib_dir = if (is_windows_dll) dest_dir else .disabled,
            .pdb_dir = .disabled,
            .h_dir = .disabled,
        });
        step.dependOn(&install.step);
        if (manifest) |run| {
            run.addArg(b.fmt("{s}/{s}", .{ lib_dir, file_name }));
            run.addFileArg(artifact.getEmittedBin());
            if (is_windows_dll) {
                run.addArg(b.fmt("{s}/fastslhdsa.lib", .{lib_dir}));
                run.addFileArg(artifact.getEmittedImplib());
            }
        }
    }
    const header = b.addInstallFileWithDir(b.path("include/fastslhdsa.h"), .{ .custom = header_dir }, "fastslhdsa.h");
    step.dependOn(&header.step);
    if (manifest) |run| {
        run.addArg(b.fmt("{s}/fastslhdsa.h", .{header_dir}));
        run.addFileArg(b.path("include/fastslhdsa.h"));
    }
}

/// zig build lib [-Dtarget=..] [-Dlib-optimize=..] [-Dlib-variant=..]: static and shared
/// library (or the wasm32 module) and the header under zig-out. zig build dist: every
/// target of dist_targets under zig-out/dist/<target>/ with a manifest of sha256 sums.
/// zig build test-ffi: the C tests against both libraries (wasm32: under node).
fn addFfi(b: *std.Build, target: std.Build.ResolvedTarget) void {
    const optimize = b.option(std.builtin.Optimize, "lib-optimize", "Optimize mode of the C ABI libraries (default ReleaseFast)") orelse .fast;
    const forced_variant = b.option([]const u8, "lib-variant", "Build only this core variant (testing; the library fails closed on CPUs without it)");
    const quick = b.option(bool, "ffi-quick", "C ABI tests: round-trip only the fast sets and SHA2-128s (default: on emulated targets and for the shared library)") orelse false;
    const dispatch = b.option(bool, "lib-dispatch", "C ABI library picks its core variant at run time (default: unless -Dcpu names a CPU)") orelse ffiDispatches(target);
    const config: FfiConfig = .{ .optimize = optimize, .dispatch = dispatch, .forced_variant = forced_variant };

    const lib_step = b.step("lib", "Build the C ABI static and shared libraries and install the header");
    const test_step = b.step("test-ffi", "Run the C ABI tests against the static and shared libraries");
    const dist_step = b.step("dist", "Cross-build the C ABI libraries of every release target into zig-out/dist");
    addFfiDist(b, dist_step, optimize);
    if (ffi_variants.definitions(target.result.cpu.arch).len == 0) {
        const unsupported = b.addFail(b.fmt("the C ABI library has no build for {s}", .{@tagName(target.result.cpu.arch)}));
        lib_step.dependOn(&unsupported.step);
        test_step.dependOn(&unsupported.step);
        return;
    }
    const artifacts = addFfiArtifacts(b, target, config);
    installFfi(b, lib_step, artifacts, null, null);
    addFfiTests(b, target, artifacts, test_step, quick, config);
    if (artifacts.static) |static| {
        if (target.result.os.tag == b.graph.host.result.os.tag) addFfiBench(b, target, static);
    }
}

fn addFfiDist(b: *std.Build, dist_step: *std.Build.Step, optimize: std.builtin.Optimize) void {
    const manifest_tool = b.addExecutable(.{ .name = "ffi-manifest", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/ffi/manifest.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    const manifest = b.addRunArtifact(manifest_tool);
    const manifest_file = manifest.addOutputFileArg("SHA256SUMS");
    for (dist_targets) |entry| {
        const query = std.Target.Query.parse(.{ .arch_os_abi = entry[1] }) catch @panic("bad dist target");
        const target = b.resolveTargetQuery(query);
        const directory = b.fmt("dist/{s}", .{entry[0]});
        const target_step = b.step(b.fmt("dist-{s}", .{entry[0]}), b.fmt("Build the C ABI libraries for {s}", .{entry[0]}));
        installFfi(b, target_step, addFfiArtifacts(b, target, .{ .optimize = optimize, .dispatch = true, .forced_variant = null }), directory, manifest);
        dist_step.dependOn(target_step);
    }
    dist_step.dependOn(&b.addInstallFileWithDir(manifest_file, .{ .custom = "dist" }, "SHA256SUMS").step);
}

fn addFfiTests(b: *std.Build, target: std.Build.ResolvedTarget, artifacts: FfiArtifacts, test_step: *std.Build.Step, quick: bool, config: FfiConfig) void {
    const kat_tool = b.addExecutable(.{ .name = "ffi-katgen", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/ffi/katgen.zig"),
        .target = b.graph.host,
        .optimize = .safe,
    }) });
    const katgen = b.addRunArtifact(kat_tool);
    katgen.addDirectoryArg(b.path("vectors/acvp"));
    const kat_file = katgen.addOutputFileArg("ffi-kat.txt");

    if (!target.result.cpu.arch.isWasm()) {
        const unit_tests = b.addTest(.{ .name = "ffi-unit", .root_module = ffiEntryModule(b, target, .{ .optimize = .safe, .dispatch = config.dispatch, .forced_variant = null }) });
        test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    }

    for ([_][]const u8{ "c99", "c++17" }) |standard| {
        const is_cpp = std.mem.eql(u8, standard, "c++17");
        const header_check = b.addObject(.{ .name = b.fmt("header-{s}", .{standard}), .root_module = b.createModule(.{
            .target = target,
            .optimize = .debug,
            .link_libc = if (target.result.cpu.arch.isWasm()) null else true,
            .link_libcpp = if (is_cpp and !target.result.cpu.arch.isWasm()) true else null,
        }) });
        header_check.root_module.addIncludePath(b.path("include"));
        header_check.root_module.addCSourceFile(.{
            .file = b.path(if (is_cpp) "tests/ffi/header_check.cpp" else "tests/ffi/header_check.c"),
            .flags = &.{ b.fmt("-std={s}", .{standard}), "-Wall", "-Wextra", "-Werror", "-pedantic" },
        });
        test_step.dependOn(&header_check.step);
    }

    if (artifacts.wasm) |wasm| {
        const node = b.addSystemCommand(&.{ "node", "tests/ffi/wasm_test.mjs" });
        node.addArtifactArg(wasm);
        node.addFileArg(kat_file);
        node.setCwd(b.path("."));
        test_step.dependOn(&node.step);
        return;
    }
    const host = b.graph.host.result;
    const emulated = target.result.cpu.arch != host.cpu.arch;
    // A foreign architecture, OS or libc (x86_64-linux-musl on a glibc host) has no
    // dynamic loader here for the shared-library test binary.
    const foreign_loader = emulated or target.result.os.tag != host.os.tag or target.result.abi != host.abi;
    for ([_]?*std.Build.Step.Compile{ artifacts.static, artifacts.shared }) |maybe| {
        const library = maybe orelse continue;
        if (foreign_loader and library.linkage == .dynamic) continue;
        const linkage = if (library.linkage == .static) "static" else "shared";
        const exe = b.addExecutable(.{ .name = b.fmt("test-ffi-{s}", .{linkage}), .root_module = b.createModule(.{
            .target = target,
            .optimize = .safe,
            .link_libc = true,
        }) });
        exe.root_module.addIncludePath(b.path("include"));
        // The header declares the functions dllimport on Windows unless the static library is meant.
        if (library.linkage == .static) exe.root_module.addCMacro("FASTSLHDSA_STATIC", "1");
        exe.root_module.addCSourceFile(.{ .file = b.path("tests/ffi/test_ffi.c"), .flags = &.{ "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic" } });
        exe.root_module.linkLibrary(library);
        const run = b.addRunArtifact(exe);
        run.addFileArg(kat_file);
        // The shared build proves the dynamic linkage; the full suite runs on the static one.
        run.addArg(if (quick or library.linkage == .dynamic or emulated) "quick" else "full");
        if (config.forced_variant) |name| run.addArg(b.fmt("variant={s}", .{name}));
        run.expectExitCode(0);
        test_step.dependOn(&run.step);
    }
    if (target.result.os.tag == .linux) {
        const symbols_tool = b.addExecutable(.{ .name = "ffi-symbols", .root_module = b.createModule(.{
            .root_source_file = b.path("tools/ffi/symbols.zig"),
            .target = b.graph.host,
            .optimize = .safe,
        }) });
        const symbols = b.addRunArtifact(symbols_tool);
        symbols.addArtifactArg(artifacts.shared orelse return);
        symbols.addFileArg(b.path("tests/ffi/symbols.txt"));
        symbols.addFileArg(b.path("include/fastslhdsa.h"));
        test_step.dependOn(&symbols.step);
    }
}

/// zig build bench-ffi [-- param sign_runs verify_runs threads cache_layers]: timings
/// through the C ABI (static library); installs zig-out/bin/bench-ffi.
fn addFfiBench(b: *std.Build, target: std.Build.ResolvedTarget, static: *std.Build.Step.Compile) void {
    const exe = b.addExecutable(.{ .name = "bench-ffi", .root_module = b.createModule(.{
        .target = target,
        .optimize = .fast,
        .link_libc = true,
    }) });
    exe.root_module.addIncludePath(b.path("include"));
    exe.root_module.addCSourceFile(.{ .file = b.path("tests/ffi/bench_ffi.c"), .flags = &.{ "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror" } });
    exe.root_module.linkLibrary(static);
    const install = b.addInstallArtifact(exe, .{});
    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    run.step.dependOn(&install.step);
    const step = b.step("bench-ffi", "Benchmark signing and verification through the C ABI");
    step.dependOn(&run.step);
}

/// zig build compare-unhardened -Doptimize=ReleaseFast -Dunsafe_unhardened_bench=true: the
/// bench/compare driver of signing without self-checks, installed as zig-out/bin/compare-unhardened.
fn addCompareUnhardened(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/compare/zig/unhardened.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "compare-unhardened", .root_module = module });
    const step = b.step("compare-unhardened", "Build the bench/compare driver of unhardened signing (needs -Dunsafe_unhardened_bench=true)");
    step.dependOn(&b.addInstallArtifact(executable, .{}).step);
}

/// zig build bench-sets -Doptimize=ReleaseFast [-- --set NAME --runs N]: keygen, sign and
/// verify of every SLH-DSA-SHA2 parameter set; installs zig-out/bin/bench-sets.
fn addSetsBench(b: *std.Build, library: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = b.createModule(.{
        .root_source_file = b.path("bench/sets.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
    const executable = b.addExecutable(.{ .name = "bench-sets", .root_module = module });
    const install = b.addInstallArtifact(executable, .{});
    const install_step = b.step("bench-sets-install", "Install the parameter-set benchmark to zig-out/bin/bench-sets");
    install_step.dependOn(&install.step);
    const run = b.addRunArtifact(executable);
    run.addPassthruArgs();
    const step = b.step("bench-sets", "Benchmark keygen, sign and verify of every SLH-DSA-SHA2 set (use -Doptimize=ReleaseFast)");
    step.dependOn(&run.step);
}

/// zig build bench-sha512 -Doptimize=ReleaseFast: per-lane cost of the SHA-512 multi-buffer.
fn addSha512Bench(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, module: *std.Build.Module) void {
    const executable = b.addExecutable(.{
        .name = "bench-sha512",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/sha512/bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "fastslhdsa", .module = module }},
        }),
    });
    const install = b.addInstallArtifact(executable, .{});
    const run = b.addRunArtifact(executable);
    run.step.dependOn(&install.step);
    const step = b.step("bench-sha512", "Benchmark the SHA-512 multi-buffer lane counts (use -Doptimize=ReleaseFast)");
    step.dependOn(&run.step);
}
