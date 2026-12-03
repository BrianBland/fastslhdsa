//! Deterministic simulation of fastslhdsa: zig build dst -- --seed N [--cases K]

const std = @import("std");
const assert = std.debug.assert;
const reference_mod = @import("reference.zig");
const simulation = @import("simulation.zig");
const subjects = @import("subjects.zig");

const usage =
    \\usage: dst --seed N [--cases K] [--case C] [--ref PATH] [--require-ref | --no-ref]
    \\           [--subject library|reference] [--subject-ref PATH]
    \\  --seed N        root seed; every case derives from (N, case index)
    \\  --cases K       number of cases (default 4)
    \\  --case C        run only case C of seed N (reproduce a violation)
    \\  --ref PATH      reference driver (default output/ref/bin/slhdsa-ref)
    \\  --require-ref   fail when the reference driver is missing
    \\  --no-ref        do not run the differential check
    \\  --subject S     library (default) or reference (harness self-test)
    \\  --subject-ref P driver used as the reference subject (default --ref)
    \\
;

const cases_default = 4;

const SubjectKind = enum { library, reference };

const Options = struct {
    seed: ?u64 = null,
    cases: u64 = cases_default,
    only_case: ?u64 = null,
    reference_path: []const u8 = reference_mod.default_path,
    require_reference: bool = false,
    no_reference: bool = false,
    subject: SubjectKind = .library,
    subject_reference_path: ?[]const u8 = null,
};

const UsageError = error{Usage};

fn parseOptions(args: *std.process.Args.Iterator) UsageError!Options {
    var options: Options = .{};
    _ = args.skip();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--seed")) {
            options.seed = try parseNumber(args.next());
        } else if (std.mem.eql(u8, arg, "--cases")) {
            options.cases = try parseNumber(args.next());
        } else if (std.mem.eql(u8, arg, "--case")) {
            options.only_case = try parseNumber(args.next());
        } else if (std.mem.eql(u8, arg, "--ref")) {
            options.reference_path = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--require-ref")) {
            options.require_reference = true;
        } else if (std.mem.eql(u8, arg, "--no-ref")) {
            options.no_reference = true;
        } else if (std.mem.eql(u8, arg, "--subject-ref")) {
            options.subject_reference_path = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--subject")) {
            const name = args.next() orelse return error.Usage;
            options.subject = std.meta.stringToEnum(SubjectKind, name) orelse return error.Usage;
        } else {
            return error.Usage;
        }
    }
    if (options.seed == null) return error.Usage;
    if (options.require_reference and options.no_reference) return error.Usage;
    if (options.subject_reference_path != null and options.subject != .reference) return error.Usage;
    return options;
}

fn parseNumber(text: ?[]const u8) UsageError!u64 {
    return std.fmt.parseInt(u64, text orelse return error.Usage, 10) catch error.Usage;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buffer);
    const out = &stdout_writer.interface;
    defer out.flush() catch {};

    var args = init.minimal.args.iterate();
    const options = parseOptions(&args) catch {
        try out.writeAll(usage);
        return 2;
    };

    var reference: ?*reference_mod.Reference = null;
    var differential_note: []const u8 = "ran";
    if (options.no_reference) {
        differential_note = "SKIPPED (--no-ref)";
    } else if (std.Io.Dir.cwd().access(io, options.reference_path, .{})) {
        reference = try reference_mod.Reference.spawn(gpa, io, options.reference_path);
    } else |_| {
        if (options.require_reference) {
            try out.print("dst: reference driver missing at {s}; build it with tools/ref/build.sh\n", .{options.reference_path});
            return 2;
        }
        differential_note = "SKIPPED (no reference; run tools/ref/build.sh)";
    }
    defer if (reference) |r| r.deinit(gpa);

    var sim: simulation.Simulation = .{ .out = out, .seed = options.seed.?, .reference = reference };
    switch (options.subject) {
        .library => {
            const library = subjects.LibrarySubject.init() catch {
                try out.writeAll("dst: the library has no src/slhdsa yet; use --subject reference to self-test the harness\n");
                return 2;
            };
            try runAll(&sim, &options, library, gpa);
        },
        .reference => {
            const path = options.subject_reference_path orelse options.reference_path;
            const self_reference = try reference_mod.Reference.spawn(gpa, io, path);
            defer self_reference.deinit(gpa);
            try runAll(&sim, &options, subjects.ReferenceSubject{ .reference = self_reference }, gpa);
        },
    }
    try printSummary(out, &sim, &options, differential_note);
    return if (sim.stats.violations == 0) 0 else 1;
}

fn runAll(sim: *simulation.Simulation, options: *const Options, subject: anytype, gpa: std.mem.Allocator) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const first = options.only_case orelse 0;
    const count = if (options.only_case != null) 1 else options.cases;
    for (first..first + count) |case_index| {
        _ = arena_state.reset(.retain_capacity);
        sim.case_index = case_index;
        try simulation.runCase(sim, subject, arena_state.allocator());
    }
    assert(sim.stats.cases == count);
}

fn printSummary(out: *std.Io.Writer, sim: *const simulation.Simulation, options: *const Options, differential_note: []const u8) !void {
    const stats = sim.stats;
    try out.print("dst seed={d} subject={s} cases={d} sign_verify={d} determinism={d} tamper={d} error_paths={d} differential={s}({d}) violations={d} {s}\n", .{
        sim.seed,          @tagName(options.subject),                   stats.cases,
        stats.sign_verify, stats.determinism,                           stats.tamper,
        stats.error_paths, differential_note,                           stats.differential,
        stats.violations,  if (stats.violations == 0) "ok" else "FAIL",
    });
}
