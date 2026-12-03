//! NIST ACVP SLH-DSA known-answer tests (vectors/acvp, see vectors/README.md).
//!
//! build.zig embeds the selected vector files as anonymous imports named
//! "<mode>/<parameterSet>" and lists them in kat_options.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const kat_options = @import("kat_options");
const slhdsa = fastslhdsa.slhdsa;
const params = slhdsa.params;
const PreHash = slhdsa.PreHash;

const testing = std.testing;

const SignatureTest = struct {
    tcId: u32,
    sk: []const u8,
    pk: []const u8,
    message: []const u8,
    context: ?[]const u8 = null,
    hashAlg: []const u8,
    additionalRandomness: ?[]const u8 = null,
    signature: []const u8,
    testPassed: ?bool = null,
};

const SignatureFile = struct {
    testGroups: []const struct {
        tgId: u32,
        parameterSet: []const u8,
        deterministic: ?bool = null,
        signatureInterface: []const u8,
        preHash: []const u8,
        tests: []const SignatureTest,
    },
};

const name_compare_branch_quota = 100_000;

const Interface = enum { internal, pure, prehash };

fn interfaceOf(signature_interface: []const u8, pre_hash: []const u8) !Interface {
    if (std.mem.eql(u8, signature_interface, "internal")) return .internal;
    if (!std.mem.eql(u8, signature_interface, "external")) return error.UnknownInterface;
    if (std.mem.eql(u8, pre_hash, "pure")) return .pure;
    if (std.mem.eql(u8, pre_hash, "preHash")) return .prehash;
    return error.UnknownInterface;
}

const hash_names = [_]struct { []const u8, PreHash }{
    .{ "SHA2-224", .sha2_224 },         .{ "SHA2-256", .sha2_256 },
    .{ "SHA2-384", .sha2_384 },         .{ "SHA2-512", .sha2_512 },
    .{ "SHA2-512/224", .sha2_512_224 }, .{ "SHA2-512/256", .sha2_512_256 },
    .{ "SHA3-224", .sha3_224 },         .{ "SHA3-256", .sha3_256 },
    .{ "SHA3-384", .sha3_384 },         .{ "SHA3-512", .sha3_512 },
    .{ "SHAKE-128", .shake_128 },       .{ "SHAKE-256", .shake_256 },
};

fn preHashOf(name: []const u8) !PreHash {
    for (hash_names) |entry| {
        if (std.mem.eql(u8, entry[0], name)) return entry[1];
    }
    return error.UnknownHash;
}

fn hexAlloc(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    const bytes = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(bytes);
    const decoded = try std.fmt.hexToBytes(bytes, hex);
    assert(decoded.len == bytes.len);
    return bytes;
}

fn hexFixed(comptime length: usize, hex: []const u8) ![length]u8 {
    if (hex.len != 2 * length) return error.VectorLength;
    var bytes: [length]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, hex);
    return bytes;
}

fn paramsNamed(comptime name: []const u8) params.Params {
    @setEvalBranchQuota(name_compare_branch_quota);
    inline for (params.all) |p| {
        if (comptime std.mem.eql(u8, p.name, name)) return p;
    }
    @compileError("unknown parameter set " ++ name);
}

const KeyGenTest = struct {
    tcId: u32,
    skSeed: []const u8,
    skPrf: []const u8,
    pkSeed: []const u8,
    sk: []const u8,
    pk: []const u8,
};

/// One ACVP test case bound to the function that checks it.
const Job = struct {
    run: *const fn (job: *const Job) anyerror!void,
    parameter_set: []const u8,
    mode: []const u8,
    tc_id: u32,
    interface: Interface = .internal,
    deterministic: bool = true,
    key_gen: *const KeyGenTest = undefined,
    signature: *const SignatureTest = undefined,
};

fn KeyGenCheck(comptime p: params.Params) type {
    return struct {
        fn run(job: *const Job) !void {
            const Scheme = slhdsa.SlhDsa(p);
            const case = job.key_gen;
            const key_pair = Scheme.keyGenInternal(
                &try hexFixed(p.n, case.skSeed),
                &try hexFixed(p.n, case.skPrf),
                &try hexFixed(p.n, case.pkSeed),
            );
            try testing.expectEqualSlices(u8, &try hexFixed(Scheme.secret_key_bytes, case.sk), &key_pair.secret_key);
            try testing.expectEqualSlices(u8, &try hexFixed(Scheme.public_key_bytes, case.pk), &key_pair.public_key);
            const imported = try Scheme.secretKeyFromBytes(&key_pair.secret_key);
            try testing.expectEqualSlices(u8, &key_pair.secret_key, &imported);
        }
    };
}

fn SigGenCheck(comptime p: params.Params) type {
    return struct {
        fn run(job: *const Job) !void {
            const Scheme = slhdsa.SlhDsa(p);
            const allocator = testing.allocator;
            const case = job.signature;
            const secret_key = try hexFixed(Scheme.secret_key_bytes, case.sk);
            const public_key = try hexFixed(Scheme.public_key_bytes, case.pk);
            const message = try hexAlloc(allocator, case.message);
            defer allocator.free(message);
            const context = try hexAlloc(allocator, case.context orelse "");
            defer allocator.free(context);
            var opt_rand_bytes: Scheme.Seed = undefined;
            var opt_rand: ?*const Scheme.Seed = null;
            if (!job.deterministic) {
                opt_rand_bytes = try hexFixed(p.n, case.additionalRandomness orelse return error.MissingRandomness);
                opt_rand = &opt_rand_bytes;
            }
            const expected = try hexFixed(Scheme.signature_bytes, case.signature);
            var signature: Scheme.Signature = undefined;
            switch (job.interface) {
                .internal => {
                    try Scheme.signInternal(message, &secret_key, opt_rand, .{}, &signature);
                    try testing.expect(Scheme.verifyInternal(message, &signature, &public_key));
                },
                .pure => {
                    try Scheme.sign(&secret_key, message, context, opt_rand, .{}, &signature);
                    try testing.expect(try Scheme.verify(&public_key, message, context, &signature));
                },
                .prehash => {
                    const pre_hash = try preHashOf(case.hashAlg);
                    try Scheme.signPrehash(&secret_key, message, context, pre_hash, opt_rand, .{}, &signature);
                    try testing.expect(try Scheme.verifyPrehash(&public_key, message, context, pre_hash, &signature));
                },
            }
            if (!std.mem.eql(u8, &expected, &signature)) return error.SignatureMismatch;
        }
    };
}

fn SigVerCheck(comptime p: params.Params) type {
    return struct {
        fn run(job: *const Job) !void {
            const Scheme = slhdsa.SlhDsa(p);
            const allocator = testing.allocator;
            const case = job.signature;
            const public_key = try hexFixed(Scheme.public_key_bytes, case.pk);
            const message = try hexAlloc(allocator, case.message);
            defer allocator.free(message);
            const context = try hexAlloc(allocator, case.context orelse "");
            defer allocator.free(context);
            const signature = try hexAlloc(allocator, case.signature);
            defer allocator.free(signature);
            const expected = case.testPassed orelse return error.MissingResult;
            const accepted = switch (job.interface) {
                .internal => signature.len == Scheme.signature_bytes and
                    Scheme.verifyInternal(message, signature[0..Scheme.signature_bytes], &public_key),
                .pure => Scheme.verify(&public_key, message, context, signature) catch |err| switch (err) {
                    error.SignatureLength => false,
                    error.ContextTooLong => return err,
                },
                .prehash => Scheme.verifyPrehash(&public_key, message, context, try preHashOf(case.hashAlg), signature) catch |err| switch (err) {
                    error.SignatureLength => false,
                    error.ContextTooLong => return err,
                },
            };
            if (accepted != expected) return error.VerdictMismatch;
        }
    };
}

fn collectKeyGen(comptime p: params.Params, arena: std.mem.Allocator, data: []const u8, jobs: *std.ArrayList(Job)) !void {
    const File = struct { testGroups: []const struct { parameterSet: []const u8, tests: []const KeyGenTest } };
    const file = try std.json.parseFromSliceLeaky(File, arena, data, .{ .ignore_unknown_fields = true });
    for (file.testGroups) |group| {
        try testing.expectEqualStrings(p.name, group.parameterSet);
        for (group.tests) |*case| {
            try jobs.append(testing.allocator, .{
                .run = KeyGenCheck(p).run,
                .parameter_set = p.name,
                .mode = "keyGen",
                .tc_id = case.tcId,
                .key_gen = case,
            });
        }
    }
}

const SignatureMode = enum { sig_gen, sig_ver };

fn collectSignatures(comptime p: params.Params, comptime mode: SignatureMode, arena: std.mem.Allocator, data: []const u8, jobs: *std.ArrayList(Job)) !void {
    const file = try std.json.parseFromSliceLeaky(SignatureFile, arena, data, .{ .ignore_unknown_fields = true });
    for (file.testGroups) |group| {
        try testing.expectEqualStrings(p.name, group.parameterSet);
        const interface = try interfaceOf(group.signatureInterface, group.preHash);
        for (group.tests) |*case| {
            try jobs.append(testing.allocator, .{
                .run = switch (mode) {
                    .sig_gen => SigGenCheck(p).run,
                    .sig_ver => SigVerCheck(p).run,
                },
                .parameter_set = p.name,
                .mode = @tagName(mode),
                .tc_id = case.tcId,
                .interface = interface,
                .deterministic = group.deterministic orelse true,
                .signature = case,
            });
        }
    }
}

const Shared = struct {
    jobs: []const Job,
    next: std.atomic.Value(usize) = .init(0),
    failures: std.atomic.Value(usize) = .init(0),
};

fn worker(shared: *Shared) void {
    while (true) {
        const index = shared.next.fetchAdd(1, .monotonic);
        if (index >= shared.jobs.len) return;
        const job = &shared.jobs[index];
        job.run(job) catch |err| {
            std.debug.print("ACVP {s} {s} tcId {d}: {s}\n", .{ job.mode, job.parameter_set, job.tc_id, @errorName(err) });
            _ = shared.failures.fetchAdd(1, .monotonic);
        };
    }
}

const workers_max = 16;

fn runParallel(jobs: []const Job) !void {
    var shared: Shared = .{ .jobs = jobs };
    const cpu_count = std.Thread.getCpuCount() catch 1;
    const worker_count = @max(1, @min(workers_max, cpu_count, jobs.len));
    var threads: [workers_max]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (threads[0..spawned]) |thread| thread.join();
    while (spawned + 1 < worker_count) : (spawned += 1) {
        threads[spawned] = try std.Thread.spawn(.{}, worker, .{&shared});
    }
    worker(&shared);
    for (threads[0..spawned]) |thread| thread.join();
    spawned = 0;
    try testing.expectEqual(0, shared.failures.load(.monotonic));
}

test "ACVP keyGen, sigGen and sigVer" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var jobs: std.ArrayList(Job) = .empty;
    defer jobs.deinit(testing.allocator);
    inline for (kat_options.sig_gen) |name| {
        try collectSignatures(comptime paramsNamed(name), .sig_gen, arena, @embedFile("sigGen/" ++ name), &jobs);
    }
    const sig_gen_count = jobs.items.len;
    inline for (kat_options.key_gen) |name| {
        try collectKeyGen(comptime paramsNamed(name), arena, @embedFile("keyGen/" ++ name), &jobs);
    }
    const key_gen_count = jobs.items.len - sig_gen_count;
    inline for (kat_options.sig_ver) |name| {
        try collectSignatures(comptime paramsNamed(name), .sig_ver, arena, @embedFile("sigVer/" ++ name), &jobs);
    }
    const sig_ver_count = jobs.items.len - sig_gen_count - key_gen_count;
    try testing.expect(sig_gen_count > 0 or kat_options.sig_gen.len == 0);
    try testing.expect(key_gen_count > 0 or kat_options.key_gen.len == 0);
    try testing.expect(sig_ver_count > 0 or kat_options.sig_ver.len == 0);
    try runParallel(jobs.items);
}
