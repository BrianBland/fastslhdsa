//! Every FIPS 205 parameter set (table 2) through the library's generic
//! SlhDsa(params): keys, signing in each mode, verification, determinism,
//! tamper and length errors, and the reference differential by name. The
//! SHA2-128s path with faults stays in simulation.zig and faults.zig.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const params = @import("params.zig");
const case_mod = @import("case.zig");
const simulation = @import("simulation.zig");
const reference_mod = @import("reference.zig");

pub const ParameterSet = enum {
    sha2_128s,
    sha2_128f,
    sha2_192s,
    sha2_192f,
    sha2_256s,
    sha2_256f,
    shake_128s,
    shake_128f,
    shake_192s,
    shake_192f,
    shake_256s,
    shake_256f,

    pub fn Scheme(comptime set: ParameterSet) type {
        const slhdsa = fastslhdsa.slhdsa;
        return switch (set) {
            .sha2_128s => slhdsa.SlhDsaSha2_128s,
            .sha2_128f => slhdsa.SlhDsaSha2_128f,
            .sha2_192s => slhdsa.SlhDsaSha2_192s,
            .sha2_192f => slhdsa.SlhDsaSha2_192f,
            .sha2_256s => slhdsa.SlhDsaSha2_256s,
            .sha2_256f => slhdsa.SlhDsaSha2_256f,
            .shake_128s => slhdsa.SlhDsaShake_128s,
            .shake_128f => slhdsa.SlhDsaShake_128f,
            .shake_192s => slhdsa.SlhDsaShake_192s,
            .shake_192f => slhdsa.SlhDsaShake_192f,
            .shake_256s => slhdsa.SlhDsaShake_256s,
            .shake_256f => slhdsa.SlhDsaShake_256f,
        };
    }

    /// The name the reference driver takes (FIPS 205 table 2).
    pub fn name(set: ParameterSet) []const u8 {
        return switch (set) {
            .sha2_128s => "SLH-DSA-SHA2-128s",
            .sha2_128f => "SLH-DSA-SHA2-128f",
            .sha2_192s => "SLH-DSA-SHA2-192s",
            .sha2_192f => "SLH-DSA-SHA2-192f",
            .sha2_256s => "SLH-DSA-SHA2-256s",
            .sha2_256f => "SLH-DSA-SHA2-256f",
            .shake_128s => "SLH-DSA-SHAKE-128s",
            .shake_128f => "SLH-DSA-SHAKE-128f",
            .shake_192s => "SLH-DSA-SHAKE-192s",
            .shake_192f => "SLH-DSA-SHAKE-192f",
            .shake_256s => "SLH-DSA-SHAKE-256s",
            .shake_256f => "SLH-DSA-SHAKE-256f",
        };
    }
};

pub const Request = struct {
    seed: u64,
    mode: params.Mode,
    pre_hash: params.PreHash,
    message: []const u8,
    context: []const u8,
    opt_rand: OptRandBytes,
};

/// opt_rand as bytes of the set's n, or null for deterministic signing.
pub const OptRandBytes = @import("spec.zig").OptRand;

/// Runs every check on one case of set; returns a digest of the signature.
pub fn run(comptime set: ParameterSet, sim: *simulation.Simulation, request: *const Request) ![signature_digest_bytes]u8 {
    const Scheme = set.Scheme();
    const n = Scheme.n;
    var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(request.seed, 2));
    const random = prng.random();
    var seeds: [3][n]u8 = undefined;
    for (&seeds) |*seed| random.bytes(seed);
    var opt_rand_bytes: [n]u8 = undefined;
    random.bytes(&opt_rand_bytes);
    switch (request.opt_rand) {
        .deterministic, .random => {},
        .pk_seed => opt_rand_bytes = seeds[2],
        .zero => @memset(&opt_rand_bytes, 0),
        .ones => @memset(&opt_rand_bytes, 0xff),
    }
    const opt_rand: ?*const [n]u8 = if (request.opt_rand == .deterministic) null else &opt_rand_bytes;
    try sim.note("set:{s}", .{@tagName(set)});
    sim.stats.cases += 1;

    const key_pair = Scheme.keyGenInternal(&seeds[0], &seeds[1], &seeds[2]);
    try checkKeyImport(Scheme, set, sim, random, &key_pair);
    var signature: Scheme.Signature = undefined;
    try sign(Scheme, request, &key_pair.secret_key, opt_rand, .hardened, &signature);
    const valid = try verify(Scheme, request, &key_pair.public_key, &signature);
    try sim.expect(valid, "sign_verify", "{s}: fresh signature rejected", .{@tagName(set)});
    sim.stats.sign_verify += 1;

    var again: Scheme.Signature = undefined;
    try sign(Scheme, request, &key_pair.secret_key, opt_rand, .unhardened, &again);
    try sim.expect(std.mem.eql(u8, &again, &signature), "determinism", "{s}: unhardened signing signed different bytes", .{@tagName(set)});
    if (opt_rand == null) {
        try sign(Scheme, request, &key_pair.secret_key, &seeds[2], .hardened, &again);
        try sim.expect(std.mem.eql(u8, &again, &signature), "determinism", "{s}: deterministic signing differs from opt_rand = PK.seed", .{@tagName(set)});
    }
    sim.stats.determinism += 1;

    if (sim.reference) |reference| {
        const named: reference_mod.Named = .{ .reference = reference, .name = set.name() };
        var reference_secret: Scheme.SecretKey = undefined;
        var reference_public: Scheme.PublicKey = undefined;
        try named.keygen(&seeds[0], &seeds[1], &seeds[2], &reference_secret, &reference_public);
        try sim.expect(std.mem.eql(u8, &reference_secret, &key_pair.secret_key), "differential", "{s}: secret key differs from reference", .{@tagName(set)});
        try sim.expect(std.mem.eql(u8, &reference_public, &key_pair.public_key), "differential", "{s}: public key differs from reference", .{@tagName(set)});
        var reference_signature: Scheme.Signature = undefined;
        try named.sign(request.mode, request.pre_hash, &key_pair.secret_key, request.message, request.context, if (opt_rand) |bytes| bytes else null, &reference_signature);
        const first_difference = std.mem.indexOfDiff(u8, &reference_signature, &signature);
        try sim.expect(first_difference == null, "differential", "{s}: signature differs from reference at byte {?d}", .{ @tagName(set), first_difference });
        const reference_accepts = try named.verify(request.mode, request.pre_hash, &key_pair.public_key, request.message, request.context, &signature);
        try sim.expect(reference_accepts, "differential", "{s}: reference rejects the signature", .{@tagName(set)});
        sim.stats.differential += 1;
    }
    try checkTamper(Scheme, set, sim, random, request, &key_pair.public_key, &signature);

    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&signature, &digest, .{});
    return digest[0..signature_digest_bytes].*;
}

pub const signature_digest_bytes = 8;

/// The fast sets the seed mode runs once per seed.
pub const fast_sets = [_]ParameterSet{ .sha2_128f, .sha2_192f, .sha2_256f, .shake_128f, .shake_192f, .shake_256f };
const seed_stream_base: u64 = 2 << 32;
const seed_message_bytes_max = 300;

/// One case per fast set, derived from seed: mode, pre-hash, lengths and
/// opt_rand drawn from the seed's stream.
pub fn runSeed(sim: *simulation.Simulation, arena: std.mem.Allocator, seed: u64) !void {
    inline for (fast_sets, 0..) |set, index| {
        var prng = std.Random.DefaultPrng.init(case_mod.caseSeed(seed, seed_stream_base + index));
        const random = prng.random();
        const mode: params.Mode = random.enumValue(params.Mode);
        const context = try arena.alloc(u8, if (mode == .internal) 0 else random.uintAtMost(usize, params.context_bytes_max));
        random.bytes(context);
        const message = try arena.alloc(u8, random.uintAtMost(usize, seed_message_bytes_max));
        random.bytes(message);
        const request: Request = .{
            .seed = random.int(u64),
            .mode = mode,
            .pre_hash = random.enumValue(params.PreHash),
            .message = message,
            .context = context,
            .opt_rand = random.enumValue(OptRandBytes),
        };
        sim.case_index = index;
        _ = try run(set, sim, &request);
    }
}

fn checkTamper(comptime Scheme: type, comptime set: ParameterSet, sim: *simulation.Simulation, random: std.Random, request: *const Request, public_key: *const Scheme.PublicKey, signature: *const Scheme.Signature) !void {
    var bad = signature.*;
    const bit = random.uintLessThan(usize, bad.len * 8);
    bad[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    try sim.expect(!try verify(Scheme, request, public_key, &bad), "tamper", "{s}: signature with one flipped bit still verifies", .{@tagName(set)});
    if (sim.reference) |reference| {
        const named: reference_mod.Named = .{ .reference = reference, .name = set.name() };
        const accepted = try named.verify(request.mode, request.pre_hash, public_key, request.message, request.context, &bad);
        try sim.expect(!accepted, "tamper", "{s}: signature with one flipped bit verifies under the reference", .{@tagName(set)});
    }
    var bad_key = public_key.*;
    bad_key[random.uintLessThan(usize, bad_key.len)] ^= 1;
    try sim.expect(!try verify(Scheme, request, &bad_key, signature), "tamper", "{s}: public key with one flipped bit still verifies", .{@tagName(set)});
    if (request.mode != .internal) {
        const short = Scheme.verify(public_key, request.message, request.context, signature[0 .. signature.len - 1]);
        try sim.expect(short == error.SignatureLength, "error_paths", "{s}: signature one byte short not rejected with SignatureLength", .{@tagName(set)});
    }
    sim.stats.tamper += 1;
}

/// Key import (external input): a generated key imports unchanged, a key one
/// byte short or long is KeyLength, and a flipped bit in SK.seed, PK.seed or
/// PK.root (which PK.root must be recomputable from) is KeyInconsistent.
fn checkKeyImport(comptime Scheme: type, comptime set: ParameterSet, sim: *simulation.Simulation, random: std.Random, key_pair: *const Scheme.KeyPair) !void {
    const n = Scheme.n;
    const secret_key = &key_pair.secret_key;
    if (Scheme.secretKeyFromBytes(secret_key)) |imported| {
        try sim.expect(std.mem.eql(u8, &imported, secret_key), "key_import", "{s}: imported secret key differs", .{@tagName(set)});
    } else |err| {
        try sim.violation("key_import", "{s}: a generated secret key was rejected with {s}", .{ @tagName(set), @errorName(err) });
    }
    try sim.expect(Scheme.secretKeyFromBytes(secret_key[0 .. secret_key.len - 1]) == error.KeyLength, "key_import", "{s}: secret key one byte short not KeyLength", .{@tagName(set)});
    var long: [Scheme.secret_key_bytes + 1]u8 = undefined;
    @memcpy(long[0..Scheme.secret_key_bytes], secret_key);
    long[Scheme.secret_key_bytes] = 0;
    try sim.expect(Scheme.secretKeyFromBytes(&long) == error.KeyLength, "key_import", "{s}: secret key one byte long not KeyLength", .{@tagName(set)});
    // SK = SK.seed || SK.prf || PK.seed || PK.root; SK.prf is not bound to PK.root.
    const field_starts = [_]usize{ 0, 2 * n, 3 * n };
    const field = random.uintLessThan(usize, field_starts.len);
    var corrupted = secret_key.*;
    const bit = random.uintLessThan(usize, n * 8);
    corrupted[field_starts[field] + bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
    const result = Scheme.secretKeyFromBytes(&corrupted);
    try sim.note("key_import:field{d}:{s}", .{ field, if (result) |_| "accepted" else |err| @errorName(err) });
    try sim.expect(result == error.KeyInconsistent, "key_import", "{s}: secret key with a flipped bit in field {d} not KeyInconsistent", .{ @tagName(set), field });
    const public_key = &key_pair.public_key;
    if (Scheme.publicKeyFromBytes(public_key)) |imported| {
        try sim.expect(std.mem.eql(u8, &imported, public_key), "key_import", "{s}: imported public key differs", .{@tagName(set)});
    } else |err| {
        try sim.violation("key_import", "{s}: a generated public key was rejected with {s}", .{ @tagName(set), @errorName(err) });
    }
    try sim.expect(Scheme.publicKeyFromBytes(public_key[0 .. public_key.len - 1]) == error.KeyLength, "key_import", "{s}: public key one byte short not KeyLength", .{@tagName(set)});
}

fn libraryPreHash(pre_hash: params.PreHash) fastslhdsa.PreHash {
    return switch (pre_hash) {
        inline else => |tag| @field(fastslhdsa.PreHash, @tagName(tag)),
    };
}

fn sign(comptime Scheme: type, request: *const Request, secret_key: *const Scheme.SecretKey, opt_rand: ?*const [Scheme.n]u8, comptime mode: fastslhdsa.slhdsa.hardening.Mode, signature: *Scheme.Signature) !void {
    const Sign = if (mode == .hardened) Scheme else Scheme.Unhardened;
    return switch (request.mode) {
        .pure => Sign.sign(secret_key, request.message, request.context, opt_rand, signature),
        .prehash => Sign.signPrehash(secret_key, request.message, request.context, libraryPreHash(request.pre_hash), opt_rand, signature),
        .internal => Sign.signInternal(request.message, secret_key, opt_rand, signature),
    };
}

fn verify(comptime Scheme: type, request: *const Request, public_key: *const Scheme.PublicKey, signature: *const Scheme.Signature) !bool {
    return switch (request.mode) {
        .pure => Scheme.verify(public_key, request.message, request.context, signature),
        .prehash => Scheme.verifyPrehash(public_key, request.message, request.context, libraryPreHash(request.pre_hash), signature),
        .internal => Scheme.verifyInternal(request.message, signature, public_key),
    };
}
