//! The library under test, SLH-DSA-SHA2-128s from src/slhdsa.

const std = @import("std");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const params = @import("params.zig");

const Scheme = fastslhdsa.SlhDsaSha2_128s;

comptime {
    assert(Scheme.n == params.n);
    assert(Scheme.public_key_bytes == params.public_key_bytes);
    assert(Scheme.secret_key_bytes == params.secret_key_bytes);
    assert(Scheme.signature_bytes == params.signature_bytes);
    assert(fastslhdsa.slhdsa.context_bytes_max == params.context_bytes_max);
}

const Variant = struct {
    name: []const u8,
    options: fastslhdsa.SignOptions,
};

/// Every way of signing that must produce the same bytes.
const variants = [_]Variant{
    .{ .name = "repeat", .options = .{} },
    .{ .name = "verify-after-sign", .options = .{ .verify_after_sign = true } },
};

pub const LibrarySubject = struct {
    pub const checks_prehash_context = true;

    pub fn init() LibrarySubject {
        return .{};
    }

    pub fn keygen(_: LibrarySubject, seeds: *const params.Seeds) !params.KeyPair {
        const key_pair = Scheme.keyGenInternal(&seeds.sk_seed, &seeds.sk_prf, &seeds.pk_seed);
        return .{ .secret_key = key_pair.secret_key, .public_key = key_pair.public_key };
    }

    pub fn sign(_: LibrarySubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        signWith(request, .{}, signature) catch |err| switch (err) {
            error.ContextTooLong => return error.ContextTooLong,
            error.FaultDetected => @panic("verify-after-sign is off, so no fault can be detected"),
        };
    }

    /// Signs with verify-after-sign; error.FaultDetected means nothing was released.
    pub fn signChecked(_: LibrarySubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.SignError!void {
        return signWith(request, .{ .verify_after_sign = true }, signature);
    }

    pub fn verify(_: LibrarySubject, request: *const params.VerifyRequest) !bool {
        switch (request.mode) {
            .pure => return Scheme.verify(request.public_key, request.message, request.context, request.signature),
            .prehash => return Scheme.verifyPrehash(request.public_key, request.message, request.context, libraryPreHash(request.pre_hash), request.signature),
            .internal => {
                assert(request.context.len == 0);
                if (request.signature.len != params.signature_bytes) return error.SignatureLength;
                return Scheme.verifyInternal(request.message, request.signature[0..params.signature_bytes], request.public_key);
            },
        }
    }

    pub fn variantCount(_: LibrarySubject) usize {
        return variants.len;
    }

    pub fn variantName(_: LibrarySubject, index: usize) []const u8 {
        return variants[index].name;
    }

    pub fn signVariant(_: LibrarySubject, index: usize, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        return signWith(request, variants[index].options, signature);
    }
};

fn libraryPreHash(pre_hash: params.PreHash) fastslhdsa.PreHash {
    return switch (pre_hash) {
        inline else => |tag| @field(fastslhdsa.PreHash, @tagName(tag)),
    };
}

fn signWith(request: *const params.SignRequest, options: fastslhdsa.SignOptions, signature: *[params.signature_bytes]u8) fastslhdsa.slhdsa.SignError!void {
    switch (request.mode) {
        .pure => return Scheme.sign(request.secret_key, request.message, request.context, request.opt_rand, options, signature),
        .prehash => return Scheme.signPrehash(request.secret_key, request.message, request.context, libraryPreHash(request.pre_hash), request.opt_rand, options, signature),
        .internal => {
            assert(request.context.len == 0);
            return Scheme.signInternal(request.message, request.secret_key, request.opt_rand, options, signature);
        },
    }
}
