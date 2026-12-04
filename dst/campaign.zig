//! Campaign mode: executes spec lines (spec.zig) from a file and writes one
//! JSON report line per spec: violations, feature labels, code edges hit and
//! edges new to a known-edge map. scripts/fuzz-campaign generates the specs,
//! keeps the corpus and steers the weights.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const fault = fastslhdsa.fault;
const params = @import("params.zig");
const case_mod = @import("case.zig");
const spec_mod = @import("spec.zig");
const faults = @import("faults.zig");
const simulation = @import("simulation.zig");
const coverage = @import("coverage.zig");
const features_mod = @import("features.zig");
const parameter_sets = @import("parameter_sets.zig");
const scheduled = @import("scheduled.zig");
const Features = features_mod.Features;

/// Spec files and edge maps are bounded so a corrupt file cannot exhaust memory.
const specs_bytes_max = 64 * 1024 * 1024;
const signature_digest_bytes = 8;

pub const Paths = struct {
    specs: []const u8,
    report: []const u8,
    /// One byte per coverage counter, read before and rewritten after the run.
    edges: ?[]const u8,
};

const Report = struct {
    index: u64,
    invalid: bool = false,
    violations: u64,
    features: []const []const u8,
    edges: u64,
    new_edges: []const u32,
    signature: []const u8,
};

pub fn runSpecs(sim: *simulation.Simulation, stats: *faults.Stats, subject: anytype, gpa: std.mem.Allocator, io: std.Io, paths: Paths) !void {
    const cwd = std.Io.Dir.cwd();
    const specs_text = try cwd.readFileAlloc(io, paths.specs, gpa, .limited(specs_bytes_max));
    defer gpa.free(specs_text);
    const known = try loadKnownEdges(gpa, io, paths.edges);
    defer gpa.free(known);

    const report_file = try cwd.createFile(io, paths.report, .{});
    defer report_file.close(io);
    var report_buffer: [64 * 1024]u8 = undefined;
    var report_writer = report_file.writer(io, &report_buffer);
    const out = &report_writer.interface;

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var lines = std.mem.tokenizeScalar(u8, specs_text, '\n');
    var index: u64 = 0;
    while (lines.next()) |line| : (index += 1) {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        sim.phase = "spec";
        sim.case_index = index;
        const report = try runLine(sim, stats, subject, arena, line, known, index);
        try std.json.Stringify.value(report, .{}, out);
        try out.writeAll("\n");
        // Flushed per spec so a crash leaves every finished report behind.
        try out.flush();
    }
    if (paths.edges) |path| try cwd.writeFile(io, .{ .sub_path = path, .data = known });
}

/// Parses and validates every spec line without running it; returns how
/// many were invalid and prints their line numbers.
pub fn checkSpecs(out: *std.Io.Writer, gpa: std.mem.Allocator, io: std.Io, specs_path: []const u8) !u64 {
    const specs_text = try std.Io.Dir.cwd().readFileAlloc(io, specs_path, gpa, .limited(specs_bytes_max));
    defer gpa.free(specs_text);
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var lines = std.mem.tokenizeScalar(u8, specs_text, '\n');
    var index: u64 = 0;
    var invalid: u64 = 0;
    while (lines.next()) |line| : (index += 1) {
        _ = arena_state.reset(.retain_capacity);
        _ = spec_mod.parse(arena_state.allocator(), line) catch |err| {
            invalid += 1;
            try out.print("invalid spec {d}: {s}: {s}\n", .{ index, @errorName(err), line });
            continue;
        };
    }
    try out.print("checked {d} specs, {d} invalid\n", .{ index, invalid });
    return invalid;
}

fn loadKnownEdges(gpa: std.mem.Allocator, io: std.Io, path: ?[]const u8) ![]u8 {
    const count = coverage.counters().len;
    const known = try gpa.alloc(u8, count);
    @memset(known, 0);
    const edges_path = path orelse return known;
    const previous = std.Io.Dir.cwd().readFileAlloc(io, edges_path, gpa, .limited(count + 1)) catch |err| switch (err) {
        error.FileNotFound => return known,
        else => return err,
    };
    defer gpa.free(previous);
    // A map from another build has another length; start from nothing.
    if (previous.len == count) @memcpy(known, previous);
    return known;
}

fn runLine(sim: *simulation.Simulation, stats: *faults.Stats, subject: anytype, arena: std.mem.Allocator, line: []const u8, known: []u8, index: u64) !Report {
    var features = Features.init(arena);
    sim.features = &features;
    defer sim.features = null;
    const spec = spec_mod.parse(arena, line) catch {
        return .{ .index = index, .invalid = true, .violations = 0, .features = &.{}, .edges = 0, .new_edges = &.{}, .signature = "" };
    };
    const violations_before = sim.stats.violations;
    coverage.reset();
    const signature = try runSpec(sim, stats, subject, arena, &spec);
    var new_edges: std.ArrayList(u32) = .empty;
    try coverage.collectNew(known, arena, &new_edges);
    return .{
        .index = index,
        .violations = sim.stats.violations - violations_before,
        .features = features.slice(),
        .edges = coverage.hitCount(),
        .new_edges = new_edges.items,
        .signature = signature,
    };
}

/// Runs every check the spec asks for; returns a short digest of the clean
/// signature (empty for an oversized context) so runs on different backends
/// can be compared.
fn runSpec(sim: *simulation.Simulation, stats: *faults.Stats, subject: anytype, arena: std.mem.Allocator, spec: *const spec_mod.Spec) ![]const u8 {
    const case = try spec_mod.materialize(spec, arena);
    if (spec.parameter_set != .sha2_128s) return runOtherSet(sim, arena, spec, &case);
    try noteShape(sim, spec, &case);
    if (case.context.len > params.context_bytes_max) {
        try checkOversizedContext(sim, subject, &case);
        return "";
    }
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(spec.seed, 1));
    fault.begin(null);
    const signed = simulation.checkCase(sim, subject, prng.random(), arena, &case) catch |err| {
        _ = fault.end();
        return err;
    };
    const census = fault.end();
    for (census.hits, 0..) |hits, point| {
        try sim.note("hits:{s}:b{d}", .{ @tagName(@as(fault.Point, @fromBackingInt(@intCast(point)))), features_mod.bucket(hits) });
    }
    const request: params.SignRequest = .{
        .mode = case.mode,
        .pre_hash = case.pre_hash,
        .secret_key = &signed.key_pair.secret_key,
        .message = case.message,
        .context = case.context,
        .opt_rand = case.optRand(),
    };
    if (spec.scheduled) |*scheduled_spec| try scheduled.run(sim, scheduled_spec, &request, &signed.key_pair.public_key, &signed.signature);
    if (spec.verify_probes > 0) try checkVerifyProbes(sim, subject, prng.random(), arena, &request, &signed, spec.verify_probes);
    for (spec.faults) |fault_spec| {
        try faults.runPlanned(sim, stats, subject, &request, &signed.key_pair.public_key, &signed.signature, .{
            .point = fault_spec.point,
            .position_permille = fault_spec.position_permille,
            .bit = fault_spec.bit,
            .pass = fault_spec.pass,
        });
    }
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&signed.signature, &digest, .{});
    const hex = std.fmt.bytesToHex(digest[0..signature_digest_bytes].*, .lower);
    return arena.dupe(u8, &hex);
}

fn runOtherSet(sim: *simulation.Simulation, arena: std.mem.Allocator, spec: *const spec_mod.Spec, case: *const case_mod.Case) ![]const u8 {
    try sim.note("mode:{s}", .{@tagName(spec.mode)});
    try sim.note("set:{s}:mode:{s}", .{ @tagName(spec.parameter_set), @tagName(spec.mode) });
    try sim.note("set:{s}:message:{s}", .{ @tagName(spec.parameter_set), messageClass(case.message.len) });
    try sim.note("set:{s}:context:{s}", .{ @tagName(spec.parameter_set), contextClass(case.context.len) });
    const request: parameter_sets.Request = .{
        .seed = spec.seed,
        .mode = spec.mode,
        .pre_hash = spec.pre_hash,
        .message = case.message,
        .context = case.context,
        .opt_rand = spec.opt_rand,
    };
    const digest = switch (spec.parameter_set) {
        inline else => |set| try parameter_sets.run(set, sim, &request),
    };
    const hex = std.fmt.bytesToHex(digest, .lower);
    return arena.dupe(u8, &hex);
}

const ProbeKind = enum { random_bytes, bit_flips, zero_region, swap_layers, swap_fors_trees, splice_other, randomizer_from_other, structure_bit };

/// Regions of R || SIG_FORS || SIG_HT for structure_bit: one is drawn
/// uniformly, so a 16-byte authentication node is as likely as a chain.
const Structure = enum { randomizer, fors_secret, fors_auth, wots_chain, xmss_auth };

/// Verification of structured corruptions of a valid signature must give
/// the same verdict in the library and the reference, whatever it is.
fn checkVerifyProbes(sim: *simulation.Simulation, subject: anytype, random: std.Random, arena: std.mem.Allocator, request: *const params.SignRequest, signed: *const simulation.Signed, count: u32) !void {
    const reference = sim.reference orelse return;
    // A second valid signature of the same key over another message, for splices.
    const other_message = try arena.alloc(u8, request.message.len + 1);
    @memcpy(other_message[0..request.message.len], request.message);
    other_message[request.message.len] = 0x5a;
    var other_request = request.*;
    other_request.message = other_message;
    var other: [params.signature_bytes]u8 = undefined;
    try subject.sign(&other_request, &other);
    for (0..count) |_| {
        const kind = random.enumValue(ProbeKind);
        var probe = signed.signature;
        corrupt(random, kind, &probe, &other);
        const verify_request: params.VerifyRequest = .{
            .mode = request.mode,
            .pre_hash = request.pre_hash,
            .public_key = &signed.key_pair.public_key,
            .message = request.message,
            .context = request.context,
            .signature = &probe,
        };
        const subject_accepts = try subject.verify(&verify_request);
        const reference_accepts = try reference.verify(&verify_request);
        const unchanged = std.mem.eql(u8, &probe, &signed.signature);
        try sim.note("verify_probe:{s}:{s}", .{ @tagName(kind), if (unchanged) "unchanged" else if (subject_accepts) "accepted" else "rejected" });
        try sim.expect(subject_accepts == reference_accepts, "verify_differential", "{s} probe: library verify {} but reference {}", .{ @tagName(kind), subject_accepts, reference_accepts });
        try sim.expect(unchanged or !subject_accepts, "verify_differential", "{s} probe changed the signature and still verifies", .{@tagName(kind)});
    }
}

fn corrupt(random: std.Random, kind: ProbeKind, probe: *[params.signature_bytes]u8, other: *const [params.signature_bytes]u8) void {
    const layer_start = params.n + params.fors_signature_bytes;
    switch (kind) {
        .random_bytes => random.bytes(probe),
        .bit_flips => for (0..1 + random.uintLessThan(usize, 64)) |_| {
            const bit = random.uintLessThan(usize, probe.len * 8);
            probe[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        },
        .zero_region => {
            const start = random.uintLessThan(usize, probe.len);
            const end = start + 1 + random.uintLessThan(usize, probe.len - start);
            @memset(probe[start..end], 0);
        },
        .swap_layers => {
            const first = random.uintLessThan(usize, params.layers);
            const second = (first + 1 + random.uintLessThan(usize, params.layers - 1)) % params.layers;
            const a = probe[layer_start + first * params.layer_signature_bytes ..][0..params.layer_signature_bytes];
            const b = probe[layer_start + second * params.layer_signature_bytes ..][0..params.layer_signature_bytes];
            var keep: [params.layer_signature_bytes]u8 = undefined;
            @memcpy(&keep, a);
            @memcpy(a, b);
            @memcpy(b, &keep);
        },
        .swap_fors_trees => {
            const tree_bytes = (params.fors_height + 1) * params.n;
            const first = random.uintLessThan(usize, params.fors_trees);
            const second = (first + 1 + random.uintLessThan(usize, params.fors_trees - 1)) % params.fors_trees;
            const a = probe[params.n + first * tree_bytes ..][0..tree_bytes];
            const b = probe[params.n + second * tree_bytes ..][0..tree_bytes];
            var keep: [(params.fors_height + 1) * params.n]u8 = undefined;
            @memcpy(&keep, a);
            @memcpy(a, b);
            @memcpy(b, &keep);
        },
        .splice_other => {
            const start = random.uintLessThan(usize, probe.len);
            const end = start + 1 + random.uintLessThan(usize, probe.len - start);
            @memcpy(probe[start..end], other[start..end]);
        },
        .randomizer_from_other => @memcpy(probe[0..params.n], other[0..params.n]),
        .structure_bit => {
            const node = structureNode(random, random.enumValue(Structure));
            const bit = random.uintLessThan(usize, params.n * 8);
            probe[node + bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        },
    }
}

/// Byte offset of one n-byte node of the given structure.
fn structureNode(random: std.Random, structure: Structure) usize {
    const fors_tree_bytes = (params.fors_height + 1) * params.n;
    const layer_start = params.n + params.fors_signature_bytes;
    const fors_tree = random.uintLessThan(usize, params.fors_trees);
    const layer = random.uintLessThan(usize, params.layers);
    return switch (structure) {
        .randomizer => 0,
        .fors_secret => params.n + fors_tree * fors_tree_bytes,
        .fors_auth => params.n + fors_tree * fors_tree_bytes + (1 + random.uintLessThan(usize, params.fors_height)) * params.n,
        .wots_chain => layer_start + layer * params.layer_signature_bytes + random.uintLessThan(usize, params.wots_chains) * params.n,
        .xmss_auth => layer_start + layer * params.layer_signature_bytes + (params.wots_chains + random.uintLessThan(usize, params.layer_height)) * params.n,
    };
}

/// Signing with a 256-byte context fails with ContextTooLong in both
/// implementations, and verification under it rejects.
fn checkOversizedContext(sim: *simulation.Simulation, subject: anytype, case: *const case_mod.Case) !void {
    assert(case.context.len == spec_mod.context_bytes_oversized);
    assert(case.mode != .internal);
    sim.stats.cases += 1;
    const key_pair = try subject.keygen(&case.seeds);
    const request: params.SignRequest = .{
        .mode = case.mode,
        .pre_hash = case.pre_hash,
        .secret_key = &key_pair.secret_key,
        .message = case.message,
        .context = case.context,
        .opt_rand = case.optRand(),
    };
    var signature: [params.signature_bytes]u8 = @splat(0);
    const result = subject.sign(&request, &signature);
    try sim.expect(result == error.ContextTooLong, "error_paths", "signing with a {d}-byte context did not fail with ContextTooLong", .{case.context.len});
    try sim.expect(std.mem.allEqual(u8, &signature, 0), "error_paths", "failed signing wrote signature bytes", .{});
    // Pure mode is the context check both implementations share.
    if (sim.reference) |reference| if (case.mode == .pure) {
        const reference_result = reference.sign(&request, &signature);
        try sim.expect(reference_result == error.ContextTooLong, "error_paths", "reference accepted a {d}-byte context", .{case.context.len});
    };
    const verify_request: params.VerifyRequest = .{
        .mode = case.mode,
        .pre_hash = case.pre_hash,
        .public_key = &key_pair.public_key,
        .message = case.message,
        .context = case.context,
        .signature = &signature,
    };
    const verified = subject.verify(&verify_request);
    const accepted = verified catch |err| accepted: {
        try sim.note("oversized:verify:{s}", .{@errorName(err)});
        break :accepted false;
    };
    try sim.expect(!accepted, "error_paths", "verification under a {d}-byte context accepted", .{case.context.len});
    sim.stats.error_paths += 1;
}

/// Static labels of the spec's shape: mode, pre-hash, length classes and
/// where M' ends relative to SHA-256 blocks in H_msg and PRF_msg.
fn noteShape(sim: *simulation.Simulation, spec: *const spec_mod.Spec, case: *const case_mod.Case) !void {
    try sim.note("mode:{s}", .{@tagName(spec.mode)});
    if (spec.mode == .prehash) try sim.note("prehash:{s}:{s}", .{ @tagName(spec.pre_hash), prehashTail(spec.pre_hash, case.message.len) });
    try sim.note("opt_rand:{s}", .{@tagName(spec.opt_rand)});
    try sim.note("fill:{s}", .{@tagName(spec.fill)});
    try sim.note("message:{s}", .{messageClass(case.message.len)});
    try sim.note("context:{s}", .{contextClass(case.context.len)});
    if (case.context.len > params.context_bytes_max) return;
    const m_prime = mPrimeBytes(spec.mode, spec.pre_hash, case.message.len, case.context.len);
    // H_msg (SHA2, n = 16) hashes R || PK.seed || PK.root || M'.
    try sim.note("h_msg_tail:{s}", .{tailClass(3 * params.n + m_prime)});
    // PRF_msg is HMAC-SHA-256 over opt_rand || M' after the key block.
    try sim.note("prf_msg_tail:{s}", .{tailClass(params.n + m_prime)});
    for (spec.faults) |fault_spec| try sim.note("fault_pass:{s}", .{@tagName(fault_spec.pass)});
}

const sha256_block_bytes = 64;
/// 0x80 and the 8-byte length: the last block holds at most 55 message bytes.
const sha256_pad_bytes = 9;

fn mPrimeBytes(mode: params.Mode, pre_hash: params.PreHash, message_bytes: usize, context_bytes: usize) usize {
    const prefix_bytes = 2;
    const oid_bytes = 11;
    return switch (mode) {
        .internal => message_bytes,
        .pure => prefix_bytes + context_bytes + message_bytes,
        .prehash => prefix_bytes + context_bytes + oid_bytes + switch (pre_hash) {
            inline else => |tag| fastslhdsa.PreHash.digestBytes(@field(fastslhdsa.PreHash, @tagName(tag))),
        },
    };
}

fn tailClass(bytes: usize) []const u8 {
    const tail = bytes % sha256_block_bytes;
    if (tail == sha256_block_bytes - sha256_pad_bytes) return "55";
    if (tail == sha256_block_bytes - sha256_pad_bytes + 1) return "56";
    if (tail == sha256_block_bytes - 1) return "63";
    if (tail == 0) return "0";
    if (tail < sha256_block_bytes - sha256_pad_bytes) return "fits";
    return "spills";
}

fn messageClass(bytes: usize) []const u8 {
    if (bytes == 0) return "empty";
    if (bytes <= params.n) return "tiny";
    if (bytes <= 200) return "short";
    if (bytes <= case_mod.message_bytes_max) return "long";
    return "huge";
}

fn contextClass(bytes: usize) []const u8 {
    if (bytes == 0) return "empty";
    if (bytes < params.context_bytes_max) return "partial";
    if (bytes == params.context_bytes_max) return "max";
    return "oversized";
}

/// Where the message ends in the pre-hash function's last block.
fn prehashTail(pre_hash: params.PreHash, message_bytes: usize) []const u8 {
    const rate: usize, const pad: usize = switch (pre_hash) {
        .sha2_224, .sha2_256 => .{ 64, 9 },
        .sha2_384, .sha2_512, .sha2_512_224, .sha2_512_256 => .{ 128, 17 },
        .sha3_224 => .{ 144, 1 },
        .sha3_256, .shake_256 => .{ 136, 1 },
        .sha3_384 => .{ 104, 1 },
        .sha3_512 => .{ 72, 1 },
        .shake_128 => .{ 168, 1 },
    };
    const tail = message_bytes % rate;
    if (tail == 0) return "block";
    if (tail == rate - 1) return "block_minus_1";
    if (tail == rate - pad) return "pad_edge";
    if (tail == rate - pad + 1) return "pad_spill";
    return "other";
}

/// The simulation's dimensions, for the campaign generator: it reads these
/// instead of hard-coding them, and treats a change as a new objective.
pub fn describe(out: *std.Io.Writer) !void {
    const Description = struct {
        points: []const []const u8,
        modes: []const []const u8,
        pre_hashes: []const []const u8,
        opt_rand: []const []const u8,
        fills: []const []const u8,
        passes: []const []const u8,
        message_bytes_limit: usize,
        context_bytes_max: usize,
        coverage_counters: usize,
        capabilities: []const []const u8,
        parameter_sets: []const []const u8,
    };
    const description: Description = .{
        .points = comptime tagNames(fault.Point),
        .modes = comptime tagNames(params.Mode),
        .pre_hashes = comptime tagNames(params.PreHash),
        .opt_rand = comptime tagNames(spec_mod.OptRand),
        .fills = comptime tagNames(spec_mod.Fill),
        .passes = comptime tagNames(faults.Pass),
        .message_bytes_limit = case_mod.message_bytes_limit,
        .context_bytes_max = params.context_bytes_max,
        .coverage_counters = coverage.counters().len,
        .capabilities = comptime capabilities(),
        .parameter_sets = comptime tagNames(parameter_sets.ParameterSet),
    };
    try std.json.Stringify.value(description, .{}, out);
    try out.writeAll("\n");
}

fn tagNames(comptime T: type) []const []const u8 {
    const field_names = @typeInfo(T).@"enum".field_names;
    var names: [field_names.len][]const u8 = undefined;
    for (field_names, 0..) |name, index| names[index] = name;
    const final = names;
    return &final;
}

/// Optional library features the simulation can drive in this build.
fn capabilities() []const []const u8 {
    const Scheme = fastslhdsa.SlhDsaSha2_128s;
    var names: []const []const u8 = &.{"sign"};
    if (@hasDecl(Scheme, "Scheduled")) names = names ++ &[_][]const u8{"scheduled"};
    if (@hasDecl(fastslhdsa.slhdsa, "kernels")) names = names ++ &[_][]const u8{"kernels"};
    if (@hasDecl(fastslhdsa.slhdsa, "cache")) names = names ++ &[_][]const u8{"key_cache"};
    return names;
}
