//! Deterministic simulation of fastslhdsa: zig build dst -- --seed N [--cases K]

const std = @import("std");
const assert = std.debug.assert;
const reference_mod = @import("reference.zig");
const simulation = @import("simulation.zig");
const subjects = @import("subjects.zig");
const faults = @import("faults.zig");
const scheduled_faults = @import("scheduled_faults.zig");
const cache_faults = @import("cache_faults.zig");
const campaign = @import("campaign.zig");
const parameter_sets = @import("parameter_sets.zig");
const scheduled = @import("scheduled.zig");
const kernel_hook = @import("kernel_hook.zig");

const usage =
    \\usage: dst --seed N [--cases K] [--case C] [--ref PATH] [--require-ref | --no-ref]
    \\           [--subject library|reference] [--subject-ref PATH] [--faults F]
    \\  --seed N        root seed; every case derives from (N, case index)
    \\  --cases K       number of cases (default 4)
    \\  --case C        run only case C of seed N (reproduce a violation)
    \\  --ref PATH      reference driver (default output/ref/bin/slhdsa-ref)
    \\  --require-ref   fail when the reference driver is missing
    \\  --no-ref        do not run the differential check
    \\  --subject S     library (default) or reference (harness self-test)
    \\  --subject-ref P driver used as the reference subject (default --ref)
    \\  --faults F      fault-injection runs per seed, library only (default 2)
    \\  --no-sets       skip the cases each seed runs on the fast parameter sets
    \\                  and through job-decomposed signing
    \\  --verbose       print one line per fault run
    \\  --allow-changed-valid  count, instead of failing on, faults other than
    \\                  the randomizer that release a changed valid signature
    \\campaign mode (scripts/fuzz-campaign):
    \\       dst --specs FILE --report FILE [--edges FILE] [reference options]
    \\  --specs FILE    run one JSON spec per line (dst/spec.zig) instead of --seed
    \\  --report FILE   one JSON report line per spec: violations, features, edges
    \\  --edges FILE    known code edges (one byte each), updated after the run
    \\       dst --describe   print the simulation's dimensions as JSON
    \\       dst --check-specs FILE   validate spec lines without running them
    \\
;

const cases_default = 4;
const faults_default = 2;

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
    faults: u64 = faults_default,
    verbose: bool = false,
    allow_changed_valid: bool = false,
    specs: ?[]const u8 = null,
    report: ?[]const u8 = null,
    edges: ?[]const u8 = null,
    describe: bool = false,
    check_specs: ?[]const u8 = null,
    sets: bool = true,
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
        } else if (std.mem.eql(u8, arg, "--allow-changed-valid")) {
            options.allow_changed_valid = true;
        } else if (std.mem.eql(u8, arg, "--specs")) {
            options.specs = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--report")) {
            options.report = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--edges")) {
            options.edges = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--no-sets")) {
            options.sets = false;
        } else if (std.mem.eql(u8, arg, "--check-specs")) {
            options.check_specs = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--describe")) {
            options.describe = true;
        } else if (std.mem.eql(u8, arg, "--verbose")) {
            options.verbose = true;
        } else if (std.mem.eql(u8, arg, "--faults")) {
            options.faults = try parseNumber(args.next());
        } else if (std.mem.eql(u8, arg, "--subject-ref")) {
            options.subject_reference_path = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--subject")) {
            const name = args.next() orelse return error.Usage;
            options.subject = std.meta.stringToEnum(SubjectKind, name) orelse return error.Usage;
        } else {
            return error.Usage;
        }
    }
    if (options.describe or options.check_specs != null) return options;
    if ((options.specs == null) != (options.report == null)) return error.Usage;
    if (options.edges != null and options.specs == null) return error.Usage;
    if (options.specs != null) {
        if (options.seed != null or options.subject != .library) return error.Usage;
        options.seed = 0;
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

    if (options.describe) {
        try campaign.describe(out);
        return 0;
    }
    if (options.check_specs) |path| {
        const invalid = try campaign.checkSpecs(out, gpa, io, path);
        return if (invalid == 0) 0 else 1;
    }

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

    var sim: simulation.Simulation = .{ .out = out, .seed = options.seed.?, .reference = reference, .verbose = options.verbose, .allow_changed_valid = options.allow_changed_valid, .io = io };
    var fault_stats: faults.Stats = .{};
    switch (options.subject) {
        .library => {
            if (comptime !subjects.library_available) {
                try out.writeAll("dst: the library has no SLH-DSA-SHA2-128s yet; use --subject reference to self-test the harness\n");
                return 2;
            }
            const library = try subjects.LibrarySubject.init(gpa, io);
            defer library.deinit(gpa);
            if (options.specs) |specs| {
                try campaign.runSpecs(&sim, &fault_stats, library, gpa, io, .{ .specs = specs, .report = options.report.?, .edges = options.edges });
                try out.print("dst specs={s} cases={d} faults={d} anywhere={d} differential={s}({d}) violations={d} {s}\n", .{
                    specs,             sim.stats.cases,        fault_stats.runs,     fault_stats.anywhere_runs,
                    differential_note, sim.stats.differential, sim.stats.violations, if (sim.stats.violations == 0) "ok" else "FAIL",
                });
                return if (sim.stats.violations == 0) 0 else 1;
            }
            try runAll(&sim, &options, library, gpa);
            try runSets(&sim, &options, gpa);
            try runFaults(&sim, &options, &fault_stats, library, gpa);
        },
        .reference => {
            const path = options.subject_reference_path orelse options.reference_path;
            const self_reference = try reference_mod.Reference.spawn(gpa, io, path);
            defer self_reference.deinit(gpa);
            try runAll(&sim, &options, subjects.ReferenceSubject{ .reference = self_reference }, gpa);
        },
    }
    try printSummary(out, &sim, &options, differential_note, &fault_stats);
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

fn runSets(sim: *simulation.Simulation, options: *const Options, gpa: std.mem.Allocator) !void {
    if (options.only_case != null or !options.sets) return;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    sim.phase = "set";
    try parameter_sets.runSeed(sim, arena_state.allocator(), sim.seed);
    sim.phase = "scheduled";
    sim.case_index = 0;
    try scheduled.runSeed(sim, sim.seed);
    sim.phase = "kernel_hook";
    try kernel_hook.check(sim, sim.seed);
    sim.phase = "case";
}

fn runFaults(sim: *simulation.Simulation, options: *const Options, stats: *faults.Stats, subject: anytype, gpa: std.mem.Allocator) !void {
    if (options.only_case != null) return;
    try faults.checkHook(sim);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    for (0..options.faults) |fault_index| {
        _ = arena_state.reset(.retain_capacity);
        sim.phase = "fault";
        sim.case_index = fault_index;
        try faults.run(sim, stats, subject, arena_state.allocator(), fault_index);
        if (@hasDecl(@TypeOf(subject), "fault_targets")) {
            _ = arena_state.reset(.retain_capacity);
            sim.phase = "scheduled-fault";
            try scheduled_faults.run(sim, &stats.scheduled, subject, arena_state.allocator(), fault_index);
            sim.phase = "cache-build-fault";
            try cache_faults.run(sim, &stats.cache_build, fault_index);
        }
    }
    assert(stats.runs <= options.faults);
}

fn printSummary(out: *std.Io.Writer, sim: *const simulation.Simulation, options: *const Options, differential_note: []const u8, fault_stats: *const faults.Stats) !void {
    const stats = sim.stats;
    try out.print("dst seed={d} subject={s} cases={d} sign_verify={d} determinism={d} tamper={d} error_paths={d} differential={s}({d})", .{
        sim.seed,          @tagName(options.subject), stats.cases,
        stats.sign_verify, stats.determinism,         stats.tamper,
        stats.error_paths, differential_note,         stats.differential,
    });
    if (options.subject == .library) {
        try out.print(" faults={d}(rejected={d} masked={d} valid_other={d} unchecked_invalid={d} anywhere={d} anywhere_rejected={d} anywhere_masked={d} changed_valid={d}{s})", .{
            fault_stats.runs,                                    fault_stats.rejected,          fault_stats.masked,
            fault_stats.valid_other,                             fault_stats.unchecked_invalid, fault_stats.anywhere_runs,
            fault_stats.anywhere_rejected,                       fault_stats.anywhere_masked,   fault_stats.changed_valid,
            if (options.allow_changed_valid) " allowed" else "",
        });
        const scheduled_stats = &fault_stats.scheduled;
        try out.print(" scheduled_faults={d}(fault_detected={d} cache_mismatch={d} masked={d} valid_other={d} cache_entry={d})", .{
            scheduled_stats.runs,   scheduled_stats.fault_detected, scheduled_stats.cache_mismatch,
            scheduled_stats.masked, scheduled_stats.valid_other,    scheduled_stats.cache_entry_runs,
        });
        const cache_stats = &fault_stats.cache_build;
        try out.print(" cache_build_faults={d}(detected={d} identical={d})", .{ cache_stats.runs, cache_stats.detected, cache_stats.identical });
    } else {
        try out.writeAll(" faults=n/a(reference subject)");
    }
    try out.print(" violations={d} {s}\n", .{ stats.violations, if (stats.violations == 0) "ok" else "FAIL" });
}

test {
    _ = @import("case.zig");
    _ = @import("spec.zig");
    _ = @import("features.zig");
    _ = @import("parameter_sets.zig");
    _ = @import("scheduled.zig");
    _ = @import("kernel_hook.zig");
}
