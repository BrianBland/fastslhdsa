//! Invariants checked for every generated case. Generic over the subject so
//! the harness can run against the library or, as a self-test, against the
//! reference itself.

const std = @import("std");
const assert = std.debug.assert;
const params = @import("params.zig");
const case_mod = @import("case.zig");
const Reference = @import("reference.zig").Reference;
const Features = @import("features.zig").Features;

pub const Stats = struct {
    cases: u64 = 0,
    sign_verify: u64 = 0,
    determinism: u64 = 0,
    tamper: u64 = 0,
    error_paths: u64 = 0,
    differential: u64 = 0,
    violations: u64 = 0,
};

pub const Simulation = struct {
    out: *std.Io.Writer,
    seed: u64,
    case_index: u64 = 0,
    /// "case" or "fault": what case_index counts, for reproducing a violation.
    phase: []const u8 = "case",
    reference: ?*Reference,
    verbose: bool = false,
    allow_changed_valid: bool = false,
    stats: Stats = .{},
    /// Labels of the behaviour a case reached, for campaign feedback.
    features: ?*Features = null,
    /// For thread pools of job-decomposed signing.
    io: ?std.Io = null,

    /// Records a feature label when a campaign collects them.
    pub fn note(sim: *Simulation, comptime format: []const u8, arguments: anytype) !void {
        const features = sim.features orelse return;
        try features.print(format, arguments);
    }

    pub fn violation(
        sim: *Simulation,
        comptime invariant: []const u8,
        comptime format: []const u8,
        arguments: anytype,
    ) !void {
        sim.stats.violations += 1;
        try sim.out.print("violation seed={d} {s}={d} invariant=" ++ invariant ++ ": " ++ format ++ "\n", .{ sim.seed, sim.phase, sim.case_index } ++ arguments);
        try sim.out.flush();
    }

    pub fn expect(sim: *Simulation, ok: bool, comptime invariant: []const u8, comptime format: []const u8, arguments: anytype) !void {
        if (!ok) try sim.violation(invariant, format, arguments);
    }
};

pub fn runCase(sim: *Simulation, subject: anytype, arena: std.mem.Allocator) !void {
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(sim.seed, sim.case_index));
    const random = prng.random();
    const case = try case_mod.generate(random, arena);
    _ = try checkCase(sim, subject, random, arena, &case);
}

pub const Signed = struct {
    key_pair: params.KeyPair,
    signature: [params.signature_bytes]u8,
};

/// Every per-case invariant on one materialized case; returns the keys and
/// the clean signature for checks that build on them.
pub fn checkCase(sim: *Simulation, subject: anytype, random: std.Random, arena: std.mem.Allocator, case: *const case_mod.Case) !Signed {
    sim.stats.cases += 1;

    const key_pair = try subject.keygen(&case.seeds);
    try checkKeyLayout(sim, case, &key_pair);
    const request: params.SignRequest = .{
        .mode = case.mode,
        .pre_hash = case.pre_hash,
        .secret_key = &key_pair.secret_key,
        .message = case.message,
        .context = case.context,
        .opt_rand = case.optRand(),
    };
    var signature: [params.signature_bytes]u8 = undefined;
    try subject.sign(&request, &signature);
    const valid = try subject.verify(&verifyRequest(&request, &key_pair.public_key, &signature));
    try sim.expect(valid, "sign_verify", "fresh signature rejected (mode={s} pre_hash={s} msg={d}B ctx={d}B deterministic={})", .{ @tagName(case.mode), @tagName(case.pre_hash), case.message.len, case.context.len, case.deterministic });
    sim.stats.sign_verify += 1;

    try checkDeterminism(sim, subject, &request, &key_pair, &signature);
    if (sim.reference) |reference| {
        try checkDifferential(sim, reference, case, &request, &key_pair, &signature);
    }
    try checkTamper(sim, subject, random, arena, &request, &key_pair, &signature);
    try checkErrorPaths(sim, subject, arena, &request, &key_pair, &signature);
    return .{ .key_pair = key_pair, .signature = signature };
}

fn verifyRequest(
    request: *const params.SignRequest,
    public_key: *const [params.public_key_bytes]u8,
    signature: []const u8,
) params.VerifyRequest {
    return .{
        .mode = request.mode,
        .pre_hash = request.pre_hash,
        .public_key = public_key,
        .message = request.message,
        .context = request.context,
        .signature = signature,
    };
}

/// FIPS 205 section 9.1: SK = SK.seed || SK.prf || PK.seed || PK.root and
/// PK = PK.seed || PK.root.
fn checkKeyLayout(sim: *Simulation, case: *const case_mod.Case, key_pair: *const params.KeyPair) !void {
    const n = params.n;
    const sk = &key_pair.secret_key;
    try sim.expect(std.mem.eql(u8, sk[0..n], &case.seeds.sk_seed), "key_layout", "SK.seed not at SK[0..n]", .{});
    try sim.expect(std.mem.eql(u8, sk[n .. 2 * n], &case.seeds.sk_prf), "key_layout", "SK.prf not at SK[n..2n]", .{});
    try sim.expect(std.mem.eql(u8, sk[2 * n .. 3 * n], &case.seeds.pk_seed), "key_layout", "PK.seed not at SK[2n..3n]", .{});
    try sim.expect(std.mem.eql(u8, sk[2 * n ..], &key_pair.public_key), "key_layout", "PK differs from SK[2n..4n]", .{});
}

fn checkDeterminism(
    sim: *Simulation,
    subject: anytype,
    request: *const params.SignRequest,
    key_pair: *const params.KeyPair,
    signature: *const [params.signature_bytes]u8,
) !void {
    var again: [params.signature_bytes]u8 = undefined;
    for (0..subject.variantCount()) |variant| {
        try subject.signVariant(variant, request, &again);
        try sim.expect(std.mem.eql(u8, &again, signature), "determinism", "variant {s} signed different bytes", .{subject.variantName(variant)});
        sim.stats.determinism += 1;
    }
    if (request.opt_rand == null) {
        var explicit = request.*;
        explicit.opt_rand = key_pair.public_key[0..params.n];
        try subject.sign(&explicit, &again);
        try sim.expect(std.mem.eql(u8, &again, signature), "determinism", "deterministic signing differs from opt_rand = PK.seed", .{});
        sim.stats.determinism += 1;
    } else if (std.mem.eql(u8, request.opt_rand.?, key_pair.public_key[0..params.n])) {
        var implicit = request.*;
        implicit.opt_rand = null;
        try subject.sign(&implicit, &again);
        try sim.expect(std.mem.eql(u8, &again, signature), "determinism", "opt_rand = PK.seed differs from deterministic signing", .{});
        sim.stats.determinism += 1;
    }
}

fn checkDifferential(
    sim: *Simulation,
    reference: *Reference,
    case: *const case_mod.Case,
    request: *const params.SignRequest,
    key_pair: *const params.KeyPair,
    signature: *const [params.signature_bytes]u8,
) !void {
    const reference_keys = try reference.keygen(&case.seeds);
    try sim.expect(std.mem.eql(u8, &reference_keys.secret_key, &key_pair.secret_key), "differential", "secret key differs from reference", .{});
    try sim.expect(std.mem.eql(u8, &reference_keys.public_key, &key_pair.public_key), "differential", "public key differs from reference", .{});
    var reference_signature: [params.signature_bytes]u8 = undefined;
    try reference.sign(request, &reference_signature);
    const first_difference = std.mem.indexOfDiff(u8, &reference_signature, signature);
    try sim.expect(first_difference == null, "differential", "signature differs from reference at byte {?d} (mode={s} pre_hash={s} msg={d}B ctx={d}B deterministic={})", .{ first_difference, @tagName(case.mode), @tagName(case.pre_hash), case.message.len, case.context.len, case.deterministic });
    const reference_accepts = try reference.verify(&verifyRequest(request, &key_pair.public_key, signature));
    try sim.expect(reference_accepts, "differential", "reference rejects the signature", .{});
    sim.stats.differential += 1;
}

/// Verifies a modified request with the subject (and the reference when
/// present) and expects both to reject it.
fn expectReject(sim: *Simulation, subject: anytype, verify_request: *const params.VerifyRequest, comptime what: []const u8) !void {
    const result = subject.verify(verify_request);
    try sim.note("reject:" ++ what ++ ":{s}", .{rejectionName(result)});
    const accepted = try acceptance(result);
    try sim.expect(!accepted, "tamper", what ++ " still verifies", .{});
    if (sim.reference) |reference| {
        const reference_accepted = try acceptance(reference.verify(verify_request));
        try sim.expect(!reference_accepted, "tamper", what ++ " still verifies under the reference", .{});
    }
    sim.stats.tamper += 1;
}

fn rejectionName(result: anyerror!bool) []const u8 {
    const accepted = result catch |err| return @errorName(err);
    return if (accepted) "accepted" else "false";
}

/// A verification that fails on a bad length or context is a rejection.
fn acceptance(result: anyerror!bool) anyerror!bool {
    return result catch |err| switch (err) {
        error.ContextTooLong, error.SignatureLength => false,
        else => err,
    };
}

fn otherPreHash(random: std.Random, pre_hash: params.PreHash) params.PreHash {
    const count = std.enums.values(params.PreHash).len;
    const offset = 1 + random.uintLessThan(usize, count - 1);
    const other: params.PreHash = @fromBackingInt(@intCast((@backingInt(pre_hash) + offset) % count));
    assert(other != pre_hash);
    return other;
}

fn flipBit(random: std.Random, bytes: []u8) void {
    assert(bytes.len > 0);
    const bit = random.uintLessThan(usize, bytes.len * 8);
    bytes[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
}

fn checkTamper(
    sim: *Simulation,
    subject: anytype,
    random: std.Random,
    arena: std.mem.Allocator,
    request: *const params.SignRequest,
    key_pair: *const params.KeyPair,
    signature: *const [params.signature_bytes]u8,
) !void {
    const base = verifyRequest(request, &key_pair.public_key, signature);
    var bad_signature = signature.*;
    flipBit(random, &bad_signature);
    var tampered = base;
    tampered.signature = &bad_signature;
    try expectReject(sim, subject, &tampered, "signature with one flipped bit");

    tampered = base;
    tampered.message = try tamperedCopy(random, arena, request.message, case_mod.message_bytes_limit);
    try expectReject(sim, subject, &tampered, "message with one flipped bit or extra byte");

    if (request.mode != .internal) {
        tampered = base;
        tampered.context = try tamperedCopy(random, arena, request.context, params.context_bytes_max);
        try expectReject(sim, subject, &tampered, "context with one flipped bit or extra byte");

        tampered = base;
        tampered.mode = .internal;
        tampered.context = &.{};
        try expectReject(sim, subject, &tampered, "external signature checked as internal");
    }
    if (request.mode == .pure) {
        tampered = base;
        tampered.mode = .prehash;
        try expectReject(sim, subject, &tampered, "pure signature checked as pre-hash");
    }
    if (request.mode == .prehash) {
        tampered = base;
        tampered.mode = .pure;
        try expectReject(sim, subject, &tampered, "pre-hash signature checked as pure");

        tampered = base;
        tampered.pre_hash = otherPreHash(random, request.pre_hash);
        try expectReject(sim, subject, &tampered, "pre-hash signature checked with another pre-hash function");
    }

    var bad_public_key = key_pair.public_key;
    flipBit(random, &bad_public_key);
    tampered = base;
    tampered.public_key = &bad_public_key;
    try expectReject(sim, subject, &tampered, "public key with one flipped bit");
}

/// Returns a copy that differs from bytes: one flipped bit, or one appended
/// byte when bytes is empty (or one removed byte when it is at its maximum).
fn tamperedCopy(random: std.Random, arena: std.mem.Allocator, bytes: []const u8, bytes_max: usize) ![]u8 {
    if (bytes.len == 0) {
        const copy = try arena.alloc(u8, 1);
        copy[0] = random.int(u8);
        return copy;
    }
    if (random.boolean() and bytes.len < bytes_max) {
        const copy = try arena.alloc(u8, bytes.len + 1);
        @memcpy(copy[0..bytes.len], bytes);
        copy[bytes.len] = random.int(u8);
        return copy;
    }
    const copy = try arena.dupe(u8, bytes);
    flipBit(random, copy);
    return copy;
}

fn checkErrorPaths(
    sim: *Simulation,
    subject: anytype,
    arena: std.mem.Allocator,
    request: *const params.SignRequest,
    key_pair: *const params.KeyPair,
    signature: *const [params.signature_bytes]u8,
) !void {
    const base = verifyRequest(request, &key_pair.public_key, signature);
    var short = base;
    short.signature = signature[0 .. params.signature_bytes - 1];
    try expectReject(sim, subject, &short, "signature one byte short");
    const long_signature = try arena.alloc(u8, params.signature_bytes + 1);
    @memcpy(long_signature[0..params.signature_bytes], signature);
    long_signature[params.signature_bytes] = 0;
    var long = base;
    long.signature = long_signature;
    try expectReject(sim, subject, &long, "signature one byte long");

    const long_context = try arena.alloc(u8, params.context_bytes_max + 1);
    @memset(long_context, 0);
    var too_long = request.*;
    too_long.mode = .pure;
    too_long.context = long_context;
    var ignored: [params.signature_bytes]u8 = undefined;
    const sign_result = subject.sign(&too_long, &ignored);
    try sim.expect(sign_result == error.ContextTooLong, "error_paths", "signing with a {d}-byte context did not fail with ContextTooLong", .{long_context.len});
    if (sim.reference) |reference| {
        const reference_result = reference.sign(&too_long, &ignored);
        try sim.expect(reference_result == error.ContextTooLong, "error_paths", "reference accepted a {d}-byte context", .{long_context.len});
    }
    var too_long_verify = base;
    too_long_verify.mode = .pure;
    too_long_verify.context = long_context;
    try expectReject(sim, subject, &too_long_verify, "verification with a 256-byte context");
    if (@TypeOf(subject).checks_prehash_context) try checkPrehashContextTooLong(sim, subject, request, &base, long_context);
    sim.stats.error_paths += 1;
}

/// The pre-hash entry points check the context length on their own, so
/// every case also signs and verifies in pre-hash mode with a 256-byte
/// context. Only the library's checks are under test here.
fn checkPrehashContextTooLong(
    sim: *Simulation,
    subject: anytype,
    request: *const params.SignRequest,
    base: *const params.VerifyRequest,
    long_context: []const u8,
) !void {
    assert(long_context.len > params.context_bytes_max);
    var too_long = request.*;
    too_long.mode = .prehash;
    too_long.context = long_context;
    var ignored: [params.signature_bytes]u8 = undefined;
    const sign_result = subject.sign(&too_long, &ignored);
    try sim.expect(sign_result == error.ContextTooLong, "error_paths", "pre-hash signing with a {d}-byte context did not fail with ContextTooLong", .{long_context.len});
    var too_long_verify = base.*;
    too_long_verify.mode = .prehash;
    too_long_verify.context = long_context;
    const verify_result = subject.verify(&too_long_verify);
    try sim.note("reject:pre-hash verification with a 256-byte context:{s}", .{rejectionName(verify_result)});
    try sim.expect(verify_result == error.ContextTooLong, "error_paths", "pre-hash verification with a {d}-byte context did not fail with ContextTooLong", .{long_context.len});
}
