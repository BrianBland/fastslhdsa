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

    addSimulation(b, target, test_step);
}

/// zig build dst -- --seed N [--cases K]: the deterministic simulation in
/// dst/, against a library instance with fault injection compiled in.
fn addSimulation(b: *std.Build, target: std.Build.ResolvedTarget, test_step: *std.Build.Step) void {
    const optimize = b.option(std.builtin.Optimize, "dst-optimize", "Optimize mode for the simulation (default safe)") orelse .safe;
    const fault_options = b.addOptions();
    fault_options.addOption(bool, "enabled", true);
    const library = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    library.addOptions("fault_options", fault_options);
    const module = b.createModule(.{
        .root_source_file = b.path("dst/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = library }},
    });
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
