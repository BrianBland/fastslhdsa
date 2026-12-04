//! zig build test-ffi: turns the ACVP vectors (vectors/acvp) into a line
//! format the C and JavaScript tests read without a JSON parser.
//! Arguments: the vectors/acvp directory, the output path.
//!
//! Lines, fields separated by one space, byte strings in lowercase hex ("-"
//! for empty):
//!   keygen <parameter set> <SK.seed||SK.prf||PK.seed> <sk> <pk>
//!   siggen <parameter set> <pre-hash or "pure"> <sk> <message> <context> <signature>
//!   sigver <parameter set> <pre-hash or "pure"> <pk> <message> <context> <signature> <1|0>
//! siggen keeps the deterministic external-interface cases (the C ABI signs
//! hedged with OS randomness or deterministically, never with given randomness).

const std = @import("std");

const file_bytes_max = 64 * 1024 * 1024;

/// Every keyGen set; signature vectors of the sets the C tests cover.
const key_gen_sets = [_][]const u8{
    "SLH-DSA-SHA2-128s",  "SLH-DSA-SHA2-128f",  "SLH-DSA-SHA2-192s",  "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",  "SLH-DSA-SHA2-256f",  "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
};
const signature_sets = [_][]const u8{ "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128f" };

const KeyGenFile = struct {
    testGroups: []const struct {
        parameterSet: []const u8,
        tests: []const struct { skSeed: []const u8, skPrf: []const u8, pkSeed: []const u8, sk: []const u8, pk: []const u8 },
    },
};

const SignatureTest = struct {
    sk: ?[]const u8 = null,
    pk: []const u8,
    message: []const u8,
    context: ?[]const u8 = null,
    hashAlg: ?[]const u8 = null,
    signature: []const u8,
    testPassed: ?bool = null,
};

const SignatureFile = struct {
    testGroups: []const struct {
        parameterSet: []const u8,
        deterministic: ?bool = null,
        signatureInterface: []const u8,
        preHash: []const u8,
        tests: []const SignatureTest,
    },
};

fn hexOrDash(bytes: []const u8) []const u8 {
    return if (bytes.len == 0) "-" else bytes;
}

fn lower(arena: std.mem.Allocator, hex: []const u8) ![]const u8 {
    const copy = try arena.dupe(u8, hex);
    for (copy) |*byte| byte.* = std.ascii.toLower(byte.*);
    return hexOrDash(copy);
}

fn readJson(comptime T: type, io: std.Io, arena: std.mem.Allocator, path: []const u8) !T {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(file_bytes_max));
    return std.json.parseFromSliceLeaky(T, arena, bytes, .{ .ignore_unknown_fields = true });
}

fn hashName(test_case: SignatureTest, pre_hash: []const u8) []const u8 {
    if (std.mem.eql(u8, pre_hash, "pure")) return "pure";
    return test_case.hashAlg orelse "pure";
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) return error.Usage;
    const root = args[1];
    var out: std.ArrayList(u8) = .empty;
    for (key_gen_sets) |name| {
        const file = try readJson(KeyGenFile, io, arena, try std.fmt.allocPrint(arena, "{s}/keyGen/{s}.json", .{ root, name }));
        for (file.testGroups) |group| for (group.tests) |case| {
            const seed = try std.mem.concat(arena, u8, &.{ case.skSeed, case.skPrf, case.pkSeed });
            try out.print(arena, "keygen {s} {s} {s} {s}\n", .{ group.parameterSet, try lower(arena, seed), try lower(arena, case.sk), try lower(arena, case.pk) });
        };
    }
    for (signature_sets) |name| {
        const generation = try readJson(SignatureFile, io, arena, try std.fmt.allocPrint(arena, "{s}/sigGen/{s}.json", .{ root, name }));
        for (generation.testGroups) |group| {
            if (!std.mem.eql(u8, group.signatureInterface, "external")) continue;
            if (!(group.deterministic orelse false)) continue;
            for (group.tests) |case| {
                try out.print(arena, "siggen {s} {s} {s} {s} {s} {s}\n", .{
                    group.parameterSet,                       hashName(case, group.preHash),
                    try lower(arena, case.sk.?),              try lower(arena, case.message),
                    try lower(arena, case.context orelse ""), try lower(arena, case.signature),
                });
            }
        }
        const verification = try readJson(SignatureFile, io, arena, try std.fmt.allocPrint(arena, "{s}/sigVer/{s}.json", .{ root, name }));
        for (verification.testGroups) |group| {
            if (!std.mem.eql(u8, group.signatureInterface, "external")) continue;
            for (group.tests) |case| {
                try out.print(arena, "sigver {s} {s} {s} {s} {s} {s} {d}\n", .{
                    group.parameterSet,                       hashName(case, group.preHash),
                    try lower(arena, case.pk),                try lower(arena, case.message),
                    try lower(arena, case.context orelse ""), try lower(arena, case.signature),
                    @intFromBool(case.testPassed.?),
                });
            }
        }
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[2], .data = out.items });
}
