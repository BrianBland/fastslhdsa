//! Builds the native Zig API harness against this checkout as a package dependency,
//! the way an application imports fastslhdsa.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dependency = b.dependency("fastslhdsa", .{ .target = target, .optimize = optimize });
    const module = b.createModule(.{
        .root_source_file = b.path("main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fastslhdsa", .module = dependency.module("fastslhdsa") }},
    });
    b.installArtifact(b.addExecutable(.{ .name = "bench-zig", .root_module = module }));
}
