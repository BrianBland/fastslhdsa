//! What the C entry layer (src/ffi/root.zig) and every CPU variant of the
//! core (src/ffi/core.zig) agree on: status codes, parameter set numbering,
//! limits and the table of core functions. Both sides compile this file in
//! their own compilation unit, so everything here is extern-compatible.

const std = @import("std");
const assert = std.debug.assert;

pub const abi_version: i32 = 1;
pub const version_major = 0;
pub const version_minor = 1;
pub const version_patch = 0;
pub const version_string = std.fmt.comptimePrint("{d}.{d}.{d}", .{ version_major, version_minor, version_patch });

/// Returned by every function of the C ABI: zero is success, every error is negative.
pub const Status = enum(i32) {
    ok = 0,
    invalid_signature = -1,
    bad_param = -2,
    bad_length = -3,
    null_pointer = -4,
    context_too_long = -5,
    key_inconsistent = -6,
    fault_detected = -7,
    cache_mismatch = -8,
    random_unavailable = -9,
    buffer_too_small = -10,
    busy = -11,
    abi_mismatch = -12,
    bad_handle = -13,
    overlap = -14,
    bad_thread_count = -15,
    thread_start_failed = -16,

    pub fn code(status: Status) i32 {
        return @backingInt(status);
    }

    pub fn description(status: Status) [:0]const u8 {
        return switch (status) {
            .ok => "ok",
            .invalid_signature => "signature is invalid",
            .bad_param => "unknown parameter set, pre-hash function or cache layer count",
            .bad_length => "buffer length does not match the parameter set",
            .null_pointer => "required pointer is NULL",
            .context_too_long => "context is longer than 255 bytes",
            .key_inconsistent => "secret key PK.root does not match SK.seed and PK.seed",
            .fault_detected => "signing self-check failed; no signature released",
            .cache_mismatch => "signer cache failed its check against PK.root",
            .random_unavailable => "operating system randomness unavailable",
            .buffer_too_small => "output buffer too small",
            .busy => "signer is in use by another call",
            .abi_mismatch => "library ABI version differs from the expected one",
            .bad_handle => "memory does not hold an initialized signer",
            .overlap => "an output buffer overlaps another buffer",
            .bad_thread_count => "thread count out of range for this build",
            .thread_start_failed => "signer worker threads could not be started",
        };
    }
};

/// Parameter sets as the C ABI numbers them: FIPS 205 table 2 order, from 1
/// so that zero-initialised memory is never a valid parameter set.
pub const Param = enum(u32) {
    sha2_128s = 1,
    sha2_128f = 2,
    sha2_192s = 3,
    sha2_192f = 4,
    sha2_256s = 5,
    sha2_256f = 6,
    shake_128s = 7,
    shake_128f = 8,
    shake_192s = 9,
    shake_192f = 10,
    shake_256s = 11,
    shake_256f = 12,

    pub fn fromInt(value: i32) ?Param {
        if (value < 1 or value > param_count) return null;
        return @fromBackingInt(@intCast(@as(u32, @intCast(value))));
    }

    /// Index into params.all.
    pub fn index(param: Param) usize {
        return @backingInt(param) - 1;
    }
};
pub const param_count = 12;

/// Pre-hash functions of HashSLH-DSA: the values of the library's PreHash
/// (the last OID arc), so the two never need a translation table.
pub const prehash_min = 1;
pub const prehash_max = 12;
/// The pure (non pre-hash) message domain inside the core table calls.
pub const prehash_none: u32 = 0;

/// FIPS 205 bound on the context string.
pub const context_bytes_max = 255;

/// Top hypertree layers a signer may cache.
pub const cache_layers_max = 2;
/// Threads a signer may run (the calling thread included).
pub const threads_max = 16;
/// Threads a signer runs when the caller passes 0: the logical CPUs, at most this.
pub const threads_auto_max = 8;
/// Alignment the signer uses inside caller memory; signer sizes include
/// alignment_slack so callers may pass memory of any alignment.
pub const signer_alignment = 128;
pub const alignment_slack = signer_alignment - 1;
/// Bytes of the signer header that precedes the core's part of the memory.
pub const signer_header_bytes = signer_alignment;

/// Core functions of one CPU variant. The entry layer has validated every
/// argument before a call: lengths match the parameter set, pointers are
/// non-null, the context is at most 255 bytes and outputs overlap nothing.
pub const Table = extern struct {
    /// Bytes of the signer body for (param, cache_layers).
    signer_body_bytes: *const fn (param: u32, cache_layers: u32) callconv(.c) usize,
    /// slh_keygen_internal from seed = SK.seed || SK.prf || PK.seed.
    keygen: *const fn (param: u32, seed: [*]const u8, public_key: [*]u8, secret_key: [*]u8) callconv(.c) i32,
    /// Recomputes PK.root from SK.seed and PK.seed.
    check_secret_key: *const fn (param: u32, secret_key: [*]const u8) callconv(.c) i32,
    /// Hardened slh_sign / hash_slh_sign; randomness null is deterministic.
    sign: SignFn,
    /// sign without self-checks (docs/HARDENING.md); same bytes as sign.
    sign_unhardened: SignFn,
    /// slh_verify / hash_slh_verify: ok or invalid_signature.
    verify: *const fn (
        param: u32,
        prehash: u32,
        public_key: [*]const u8,
        message: [*]const u8,
        message_len: usize,
        context: [*]const u8,
        context_len: usize,
        signature: [*]const u8,
    ) callconv(.c) i32,
    /// Validates the key, starts thread_count - 1 workers and builds the cache in body.
    signer_init: *const fn (body: *anyopaque, body_len: usize, param: u32, cache_layers: u32, secret_key: [*]const u8, thread_count: u32) callconv(.c) i32,
    /// Hardened scheduled signing with the signer's cache.
    signer_sign: SignerSignFn,
    /// signer_sign without self-checks; same bytes as signer_sign.
    signer_sign_unhardened: SignerSignFn,
    signer_public_key: *const fn (body: *anyopaque, param: u32, cache_layers: u32, public_key: [*]u8) callconv(.c) void,
    /// Stops the workers and zeroizes the body.
    signer_destroy: *const fn (body: *anyopaque, param: u32, cache_layers: u32) callconv(.c) void,
};

/// One-shot signing of the core: hardened or not by the table entry.
pub const SignFn = *const fn (
    param: u32,
    prehash: u32,
    secret_key: [*]const u8,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32;

/// Signing with an initialized signer body: hardened or not by the table entry.
pub const SignerSignFn = *const fn (
    body: *anyopaque,
    param: u32,
    cache_layers: u32,
    prehash: u32,
    message: [*]const u8,
    message_len: usize,
    context: [*]const u8,
    context_len: usize,
    randomness: ?[*]const u8,
    signature: [*]u8,
) callconv(.c) i32;

/// Name of a variant's exported core table.
pub fn tableSymbol(comptime variant_name: []const u8) []const u8 {
    return "fastslhdsa__" ++ variant_name ++ "_table";
}

test "status codes are distinct and negative except ok" {
    const values = @typeInfo(Status).@"enum".field_values;
    inline for (values, 0..) |value, index| {
        if (index == 0) try std.testing.expectEqual(0, value) else try std.testing.expect(value < 0);
        inline for (values[0..index]) |earlier| try std.testing.expect(earlier != value);
    }
}

test "parameter numbering covers every set once" {
    try std.testing.expectEqual(param_count, @typeInfo(Param).@"enum".field_names.len);
    try std.testing.expectEqual(null, Param.fromInt(0));
    try std.testing.expectEqual(null, Param.fromInt(param_count + 1));
    try std.testing.expectEqual(null, Param.fromInt(-1));
    for (1..param_count + 1) |value| {
        const param = Param.fromInt(@intCast(value)).?;
        try std.testing.expectEqual(value - 1, param.index());
    }
    assert(signer_header_bytes % signer_alignment == 0);
}
