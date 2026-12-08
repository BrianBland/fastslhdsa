//! The C ABI of fastslhdsa (include/fastslhdsa.h). This layer validates
//! every argument, draws OS randomness, guards signer handles and zeroes
//! outputs on every error, then calls the core variant dispatch picked for
//! the running CPU. Nothing here allocates; nothing panics on caller input.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const fastslhdsa = @import("fastslhdsa");
const interface = @import("interface.zig");
const dispatch = @import("dispatch.zig");
const entropy = @import("entropy.zig");
const signer_body = @import("signer_body.zig");

const params = fastslhdsa.slhdsa.params;
const Params = fastslhdsa.slhdsa.Params;
const Hardening = fastslhdsa.slhdsa.Hardening;
const Status = interface.Status;
const Param = interface.Param;

/// A library inside someone else's process: no per-thread signal stack (a
/// 256 KiB thread-local buffer every host thread would carry) and no
/// segfault handler of its own.
pub const std_options: std.Options = .{
    .signal_stack_size = null,
    .enable_segfault_handler = false,
};

pub const Error = error{
    InvalidSignature,
    BadParam,
    BadLength,
    NullPointer,
    ContextTooLong,
    KeyInconsistent,
    FaultDetected,
    CacheMismatch,
    RandomUnavailable,
    BufferTooSmall,
    Busy,
    AbiMismatch,
    BadHandle,
    Overlap,
    BadThreadCount,
    ThreadStartFailed,
};

fn statusOf(err: Error) Status {
    return switch (err) {
        error.InvalidSignature => .invalid_signature,
        error.BadParam => .bad_param,
        error.BadLength => .bad_length,
        error.NullPointer => .null_pointer,
        error.ContextTooLong => .context_too_long,
        error.KeyInconsistent => .key_inconsistent,
        error.FaultDetected => .fault_detected,
        error.CacheMismatch => .cache_mismatch,
        error.RandomUnavailable => .random_unavailable,
        error.BufferTooSmall => .buffer_too_small,
        error.Busy => .busy,
        error.AbiMismatch => .abi_mismatch,
        error.BadHandle => .bad_handle,
        error.Overlap => .overlap,
        error.BadThreadCount => .bad_thread_count,
        error.ThreadStartFailed => .thread_start_failed,
    };
}

/// The error of a core status; the core returns only statuses of this enum.
fn errorOf(status_code: i32) Error!void {
    const status = std.enums.fromInt(Status, status_code) orelse unreachable;
    return switch (status) {
        .ok => {},
        .invalid_signature => error.InvalidSignature,
        .bad_param => error.BadParam,
        .bad_length => error.BadLength,
        .null_pointer => error.NullPointer,
        .context_too_long => error.ContextTooLong,
        .key_inconsistent => error.KeyInconsistent,
        .fault_detected => error.FaultDetected,
        .cache_mismatch => error.CacheMismatch,
        .random_unavailable => error.RandomUnavailable,
        .buffer_too_small => error.BufferTooSmall,
        .busy => error.Busy,
        .abi_mismatch => error.AbiMismatch,
        .bad_handle => error.BadHandle,
        .overlap => error.Overlap,
        .bad_thread_count => error.BadThreadCount,
        .thread_start_failed => error.ThreadStartFailed,
    };
}

fn code(result: Error!void) i32 {
    result catch |err| return statusOf(err).code();
    return Status.ok.code();
}

/// Lengths of one parameter set, looked up at run time.
const Sizes = struct {
    n: usize,
    public_key: usize,
    secret_key: usize,
    signature: usize,
    seed: usize,
    name: [:0]const u8,
};

const sizes_table: [interface.param_count]Sizes = blk: {
    var table: [interface.param_count]Sizes = undefined;
    for (&table, params.all) |*entry, p| {
        entry.* = .{
            .n = p.n,
            .public_key = p.publicKeyBytes(),
            .secret_key = p.secretKeyBytes(),
            .signature = p.signatureBytes(),
            .seed = 3 * p.n,
            .name = p.name ++ "",
        };
    }
    break :blk table;
};

fn paramOf(value: i32) Error!Param {
    return Param.fromInt(value) orelse error.BadParam;
}

fn sizesOf(param: Param) *const Sizes {
    return &sizes_table[param.index()];
}

fn preHashOf(value: i32) Error!u32 {
    if (value < interface.prehash_min or value > interface.prehash_max) return error.BadParam;
    return @intCast(value);
}

/// Stands in for NULL inputs of length zero, so the core sees valid pointers.
const empty_input = [1]u8{0};

/// An input buffer: NULL is allowed only with length zero.
fn input(pointer: ?[*]const u8, length: usize) Error![]const u8 {
    if (length == 0) return empty_input[0..0];
    const bytes = pointer orelse return error.NullPointer;
    return bytes[0..length];
}

/// An output buffer: never NULL, so it can always be zeroed on error.
fn output(pointer: ?[*]u8, length: usize) Error![]u8 {
    const bytes = pointer orelse return error.NullPointer;
    return bytes[0..length];
}

fn exactLength(bytes: []const u8, expected: usize) Error!void {
    if (bytes.len != expected) return error.BadLength;
}

fn checkContext(context: []const u8) Error!void {
    if (context.len > interface.context_bytes_max) return error.ContextTooLong;
}

fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const a_start = @intFromPtr(a.ptr);
    const b_start = @intFromPtr(b.ptr);
    return a_start < b_start + b.len and b_start < a_start + a.len;
}

/// A caller buffer before any check, NULL as empty: for overlap checks only.
fn raw(pointer: anytype, length: usize) []const u8 {
    const bytes: [*]const u8 = @ptrCast(pointer orelse return &.{});
    return bytes[0..length];
}

/// Every output must be disjoint from every other buffer of the call. This
/// runs before anything is written: on Overlap no buffer is touched, since
/// zeroing an output would destroy the input it overlaps.
fn checkOutputsDisjoint(outputs: []const []const u8, inputs: []const []const u8) Error!void {
    for (outputs, 0..) |out, index| {
        for (inputs) |other| {
            if (overlaps(out, other)) return error.Overlap;
        }
        for (outputs[index + 1 ..]) |other| {
            if (overlaps(out, other)) return error.Overlap;
        }
    }
}

fn zero(bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
}

// ---------------------------------------------------------------- metadata

export fn fastslhdsa_abi_version() callconv(.c) i32 {
    return interface.abi_version;
}

export fn fastslhdsa_check_abi(expected: i32) callconv(.c) i32 {
    if (expected != interface.abi_version) return Status.abi_mismatch.code();
    return Status.ok.code();
}

export fn fastslhdsa_version() callconv(.c) [*:0]const u8 {
    return interface.version_string;
}

export fn fastslhdsa_status_string(status: i32) callconv(.c) [*:0]const u8 {
    const known = std.enums.fromInt(Status, status) orelse return "unknown status";
    return known.description();
}

export fn fastslhdsa_cpu_variant() callconv(.c) [*:0]const u8 {
    return dispatch.selectedName();
}

export fn fastslhdsa_param_name(param: i32) callconv(.c) ?[*:0]const u8 {
    const known = paramOf(param) catch return null;
    return sizesOf(known).name;
}

export fn fastslhdsa_param_from_name(name: ?[*]const u8, name_len: usize) callconv(.c) i32 {
    const bytes = input(name, name_len) catch |err| return statusOf(err).code();
    for (sizes_table, 1..) |entry, value| {
        if (std.mem.eql(u8, entry.name, bytes)) return @intCast(value);
    }
    return Status.bad_param.code();
}

export fn fastslhdsa_public_key_bytes(param: i32) callconv(.c) usize {
    const known = paramOf(param) catch return 0;
    return sizesOf(known).public_key;
}

export fn fastslhdsa_secret_key_bytes(param: i32) callconv(.c) usize {
    const known = paramOf(param) catch return 0;
    return sizesOf(known).secret_key;
}

export fn fastslhdsa_signature_bytes(param: i32) callconv(.c) usize {
    const known = paramOf(param) catch return 0;
    return sizesOf(known).signature;
}

export fn fastslhdsa_seed_bytes(param: i32) callconv(.c) usize {
    const known = paramOf(param) catch return 0;
    return sizesOf(known).seed;
}

export fn fastslhdsa_zeroize(pointer: ?*anyopaque, length: usize) callconv(.c) void {
    const bytes: [*]u8 = @ptrCast(pointer orelse return);
    zero(bytes[0..length]);
}

/// wasm32 only: the first byte of linear memory the module never uses. A
/// JavaScript wrapper places every buffer from here up (docs/ABI.md).
fn wasmHeapBase() callconv(.c) usize {
    return @intFromPtr(&__heap_base);
}

/// Set by the wasm linker past the data and the stack.
extern var __heap_base: u8;

comptime {
    if (builtin.cpu.arch.isWasm()) @export(&wasmHeapBase, .{ .name = "fastslhdsa_wasm_heap_base" });
}

// ---------------------------------------------------------------- keys

export fn fastslhdsa_keygen(param: i32, pk_out: ?[*]u8, pk_len: usize, sk_out: ?[*]u8, sk_len: usize) callconv(.c) i32 {
    return code(keygen(param, .drawn, null, 0, pk_out, pk_len, sk_out, sk_len));
}

export fn fastslhdsa_keygen_from_seed(param: i32, seed: ?[*]const u8, seed_len: usize, pk_out: ?[*]u8, pk_len: usize, sk_out: ?[*]u8, sk_len: usize) callconv(.c) i32 {
    return code(keygen(param, .given, seed, seed_len, pk_out, pk_len, sk_out, sk_len));
}

fn zeroKeys(pk_out: ?[*]u8, pk_len: usize, sk_out: ?[*]u8, sk_len: usize) void {
    if (pk_out) |bytes| zero(bytes[0..pk_len]);
    if (sk_out) |bytes| zero(bytes[0..sk_len]);
}

const SeedSource = enum { drawn, given };

/// A drawn seed is SK.seed || SK.prf || PK.seed from the OS.
fn keygen(param_value: i32, source: SeedSource, seed: ?[*]const u8, seed_len: usize, pk_out: ?[*]u8, pk_len: usize, sk_out: ?[*]u8, sk_len: usize) Error!void {
    try checkOutputsDisjoint(&.{ raw(pk_out, pk_len), raw(sk_out, sk_len) }, &.{raw(seed, seed_len)});
    errdefer zeroKeys(pk_out, pk_len, sk_out, sk_len);
    const public_key = try output(pk_out, pk_len);
    const secret_key = try output(sk_out, sk_len);
    const param = try paramOf(param_value);
    const sizes = sizesOf(param);
    try exactLength(public_key, sizes.public_key);
    try exactLength(secret_key, sizes.secret_key);
    var drawn: [3 * params_n_max]u8 = undefined;
    defer zero(&drawn);
    const seed_bytes = switch (source) {
        .given => try input(seed, seed_len),
        .drawn => blk: {
            assert(seed == null);
            try entropy.fill(drawn[0..sizes.seed]);
            break :blk drawn[0..sizes.seed];
        },
    };
    try exactLength(seed_bytes, sizes.seed);
    try errorOf(dispatch.table().keygen(@backingInt(param), seed_bytes.ptr, public_key.ptr, secret_key.ptr));
}

const params_n_max = 32;

export fn fastslhdsa_public_key_from_secret_key(param: i32, sk: ?[*]const u8, sk_len: usize, pk_out: ?[*]u8, pk_len: usize) callconv(.c) i32 {
    return code(publicKeyFromSecretKey(param, sk, sk_len, pk_out, pk_len));
}

fn publicKeyFromSecretKey(param_value: i32, sk: ?[*]const u8, sk_len: usize, pk_out: ?[*]u8, pk_len: usize) Error!void {
    try checkOutputsDisjoint(&.{raw(pk_out, pk_len)}, &.{raw(sk, sk_len)});
    const public_key = try output(pk_out, pk_len);
    errdefer zero(public_key);
    const param = try paramOf(param_value);
    const sizes = sizesOf(param);
    try exactLength(public_key, sizes.public_key);
    const secret_key = try input(sk, sk_len);
    try exactLength(secret_key, sizes.secret_key);
    try errorOf(dispatch.table().check_secret_key(@backingInt(param), secret_key.ptr));
    @memcpy(public_key, secret_key[2 * sizes.n ..]);
}

// ---------------------------------------------------------------- one-shot signing

const Randomness = enum { hedged, deterministic };

const SignRequest = struct {
    param: i32,
    prehash: u32,
    randomness: Randomness,
    hardening: Hardening,
    sk: ?[*]const u8,
    sk_len: usize,
    msg: ?[*]const u8,
    msg_len: usize,
    ctx: ?[*]const u8,
    ctx_len: usize,
    sig_out: ?[*]u8,
    sig_capacity: usize,
    sig_len_out: ?*usize,
};

/// The signature output, zeroed (and its length set to 0) on every error.
const SignatureOutput = struct {
    bytes: []u8,
    length: *usize,

    /// Checks the outputs against the call's inputs first (Overlap touches nothing).
    fn open(sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize, inputs: []const []const u8) Error!SignatureOutput {
        try checkOutputsDisjoint(&.{ raw(sig_out, sig_capacity), raw(sig_len_out, @sizeOf(usize)) }, inputs);
        const bytes = try output(sig_out, sig_capacity);
        errdefer zero(bytes);
        const length = sig_len_out orelse return error.NullPointer;
        length.* = 0;
        return .{ .bytes = bytes, .length = length };
    }

    fn fail(self: SignatureOutput) void {
        zero(self.bytes);
        self.length.* = 0;
    }

    fn capacityFor(self: SignatureOutput, sizes: *const Sizes) Error![]u8 {
        if (self.bytes.len < sizes.signature) return error.BufferTooSmall;
        return self.bytes[0..sizes.signature];
    }
};

fn signOneShot(request: SignRequest) Error!void {
    const out = try SignatureOutput.open(request.sig_out, request.sig_capacity, request.sig_len_out, &.{
        raw(request.sk, request.sk_len), raw(request.msg, request.msg_len), raw(request.ctx, request.ctx_len),
    });
    errdefer out.fail();
    const param = try paramOf(request.param);
    const sizes = sizesOf(param);
    const signature = try out.capacityFor(sizes);
    const secret_key = try input(request.sk, request.sk_len);
    try exactLength(secret_key, sizes.secret_key);
    const message = try input(request.msg, request.msg_len);
    const context = try input(request.ctx, request.ctx_len);
    try checkContext(context);
    const table = dispatch.table();
    try errorOf(table.check_secret_key(@backingInt(param), secret_key.ptr));
    var drawn: [params_n_max]u8 = undefined;
    defer zero(&drawn);
    const randomness = try drawRandomness(request.randomness, drawn[0..sizes.n]);
    const sign = switch (request.hardening) {
        .hardened => table.sign,
        .unhardened => table.sign_unhardened,
    };
    try errorOf(sign(@backingInt(param), request.prehash, secret_key.ptr, message.ptr, message.len, context.ptr, context.len, randomness, signature.ptr));
    if (out.bytes.len > signature.len) zero(out.bytes[signature.len..]);
    out.length.* = signature.len;
}

/// opt_rand of slh_sign: n fresh OS bytes when hedged, none when deterministic.
fn drawRandomness(randomness: Randomness, buffer: []u8) Error!?[*]const u8 {
    switch (randomness) {
        .deterministic => return null,
        .hedged => {
            try entropy.fill(buffer);
            return buffer.ptr;
        },
    }
}

export fn fastslhdsa_sign(param: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signOneShot(.{ .param = param, .prehash = interface.prehash_none, .randomness = .hedged, .hardening = .hardened, .sk = sk, .sk_len = sk_len, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_sign_deterministic(param: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signOneShot(.{ .param = param, .prehash = interface.prehash_none, .randomness = .deterministic, .hardening = .hardened, .sk = sk, .sk_len = sk_len, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_sign_unhardened(param: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signOneShot(.{ .param = param, .prehash = interface.prehash_none, .randomness = .hedged, .hardening = .unhardened, .sk = sk, .sk_len = sk_len, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_sign_deterministic_unhardened(param: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signOneShot(.{ .param = param, .prehash = interface.prehash_none, .randomness = .deterministic, .hardening = .unhardened, .sk = sk, .sk_len = sk_len, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_sign_prehash(param: i32, prehash: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signPrehashOneShot(param, prehash, .hedged, .hardened, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_sign_prehash_deterministic(param: i32, prehash: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signPrehashOneShot(param, prehash, .deterministic, .hardened, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_sign_prehash_unhardened(param: i32, prehash: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signPrehashOneShot(param, prehash, .hedged, .unhardened, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_sign_prehash_deterministic_unhardened(param: i32, prehash: i32, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signPrehashOneShot(param, prehash, .deterministic, .unhardened, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

fn signPrehashOneShot(param: i32, prehash: i32, randomness: Randomness, hardening: Hardening, sk: ?[*]const u8, sk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) Error!void {
    const pre_hash = preHashOf(prehash) catch |err| {
        const inputs = [_][]const u8{ raw(sk, sk_len), raw(msg, msg_len), raw(ctx, ctx_len) };
        const out = try SignatureOutput.open(sig_out, sig_capacity, sig_len_out, &inputs);
        out.fail();
        return err;
    };
    return signOneShot(.{ .param = param, .prehash = pre_hash, .randomness = randomness, .hardening = hardening, .sk = sk, .sk_len = sk_len, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out });
}

// ---------------------------------------------------------------- verification

fn verifyAny(param_value: i32, prehash: u32, pk: ?[*]const u8, pk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig: ?[*]const u8, sig_len: usize) Error!void {
    const param = try paramOf(param_value);
    const sizes = sizesOf(param);
    const public_key = try input(pk, pk_len);
    try exactLength(public_key, sizes.public_key);
    const message = try input(msg, msg_len);
    const context = try input(ctx, ctx_len);
    try checkContext(context);
    const signature = try input(sig, sig_len);
    if (signature.len != sizes.signature) return error.InvalidSignature;
    const status = dispatch.table().verify(@backingInt(param), prehash, public_key.ptr, message.ptr, message.len, context.ptr, context.len, signature.ptr);
    if (status != Status.ok.code()) {
        assert(status == Status.invalid_signature.code());
        return error.InvalidSignature;
    }
}

export fn fastslhdsa_verify(param: i32, pk: ?[*]const u8, pk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig: ?[*]const u8, sig_len: usize) callconv(.c) i32 {
    return code(verifyAny(param, interface.prehash_none, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len));
}

export fn fastslhdsa_verify_prehash(param: i32, prehash: i32, pk: ?[*]const u8, pk_len: usize, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig: ?[*]const u8, sig_len: usize) callconv(.c) i32 {
    const pre_hash = preHashOf(prehash) catch |err| return statusOf(err).code();
    return code(verifyAny(param, pre_hash, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len));
}

// ---------------------------------------------------------------- signer handle

/// Distinguishes initialised signer memory; xor-ed with the header address
/// so a copied or moved handle does not pass as a signer.
const signer_magic: usize = @truncate(@as(u64, 0x4653_4c48_4453_4131));

const Header = struct {
    magic: usize,
    busy: u32,
    param: u32,
    cache_layers: u32,
    thread_count: u32,
    variant: u8,
    /// Bytes from the caller's pointer to the end of the body: what destroy zeroes.
    used_bytes: usize,
};

comptime {
    assert(@sizeOf(Header) <= interface.signer_header_bytes);
    assert(@alignOf(Header) <= interface.signer_alignment);
}

fn headerAt(memory: *anyopaque) *Header {
    const aligned = std.mem.alignForward(usize, @intFromPtr(memory), interface.signer_alignment);
    return @ptrFromInt(aligned);
}

fn bodyOf(header: *Header) *anyopaque {
    return @ptrFromInt(@intFromPtr(header) + interface.signer_header_bytes);
}

fn magicFor(header: *const Header) usize {
    return signer_magic ^ @intFromPtr(header);
}

fn isSigner(header: *const Header) bool {
    return @atomicLoad(usize, &header.magic, .acquire) == magicFor(header);
}

/// Exclusive use of a signer for one call, or Busy / BadHandle.
const Lease = struct {
    header: *Header,

    fn acquire(signer: ?*anyopaque) Error!Lease {
        const memory = signer orelse return error.NullPointer;
        const header = headerAt(memory);
        if (!isSigner(header)) return error.BadHandle;
        if (@cmpxchgStrong(u32, &header.busy, 0, 1, .acquire, .monotonic) != null) return error.Busy;
        if (!isSigner(header)) {
            @atomicStore(u32, &header.busy, 0, .release);
            return error.BadHandle;
        }
        assert(header.variant == dispatch.selectedIndex());
        return .{ .header = header };
    }

    fn release(lease: Lease) void {
        assert(@atomicLoad(u32, &lease.header.busy, .monotonic) == 1);
        @atomicStore(u32, &lease.header.busy, 0, .release);
    }
};

fn cacheLayersOf(value: i32) Error!u32 {
    if (value < 0 or value > interface.cache_layers_max) return error.BadParam;
    return @intCast(value);
}

fn signerBytes(param: Param, cache_layers: u32) usize {
    const body_bytes = dispatch.table().signer_body_bytes(@backingInt(param), cache_layers);
    assert(body_bytes > 0);
    return interface.alignment_slack + interface.signer_header_bytes + body_bytes;
}

export fn fastslhdsa_signer_size(param: i32, cache_layers: i32) callconv(.c) usize {
    const known = paramOf(param) catch return 0;
    const layers = cacheLayersOf(cache_layers) catch return 0;
    return signerBytes(known, layers);
}

export fn fastslhdsa_signer_align() callconv(.c) usize {
    return interface.signer_alignment;
}

/// Threads a signer runs for the caller's request; 0 is the logical CPUs, capped.
fn threadCountFor(requested: u32) Error!u32 {
    if (!signer_body.threaded) {
        if (requested > 1) return error.BadThreadCount;
        return 1;
    }
    if (requested > interface.threads_max) return error.BadThreadCount;
    if (requested > 0) return requested;
    const cpus = std.Thread.getCpuCount() catch 1;
    return @intCast(std.math.clamp(cpus, 1, interface.threads_auto_max));
}

export fn fastslhdsa_signer_init(memory: ?*anyopaque, memory_len: usize, param: i32, sk: ?[*]const u8, sk_len: usize, thread_count: u32, cache_layers: i32) callconv(.c) i32 {
    return code(signerInit(memory, memory_len, param, sk, sk_len, thread_count, cache_layers));
}

fn signerInit(memory: ?*anyopaque, memory_len: usize, param_value: i32, sk: ?[*]const u8, sk_len: usize, requested_threads: u32, cache_layers_value: i32) Error!void {
    const start = memory orelse return error.NullPointer;
    const region: []u8 = @as([*]u8, @ptrCast(start))[0..memory_len];
    if (memory_len >= interface.alignment_slack + interface.signer_header_bytes and isSigner(headerAt(start))) {
        return error.BadHandle;
    }
    try checkOutputsDisjoint(&.{region}, &.{raw(sk, sk_len)});
    errdefer zero(region);
    const param = try paramOf(param_value);
    const cache_layers = try cacheLayersOf(cache_layers_value);
    const sizes = sizesOf(param);
    if (memory_len < signerBytes(param, cache_layers)) return error.BufferTooSmall;
    const secret_key = try input(sk, sk_len);
    try exactLength(secret_key, sizes.secret_key);
    const thread_count = try threadCountFor(requested_threads);
    const table = dispatch.table();
    const header = headerAt(start);
    const body_bytes = table.signer_body_bytes(@backingInt(param), cache_layers);
    const used_bytes = @intFromPtr(header) - @intFromPtr(start) + interface.signer_header_bytes + body_bytes;
    assert(used_bytes <= memory_len);
    header.* = .{
        .magic = 0,
        .busy = 0,
        .param = @backingInt(param),
        .cache_layers = cache_layers,
        .thread_count = thread_count,
        .variant = dispatch.selectedIndex(),
        .used_bytes = used_bytes,
    };
    try errorOf(table.signer_init(bodyOf(header), body_bytes, @backingInt(param), cache_layers, secret_key.ptr, thread_count));
    @atomicStore(usize, &header.magic, magicFor(header), .release);
}

const SignerSignRequest = struct {
    signer: ?*anyopaque,
    prehash: u32,
    randomness: Randomness,
    hardening: Hardening,
    msg: ?[*]const u8,
    msg_len: usize,
    ctx: ?[*]const u8,
    ctx_len: usize,
    sig_out: ?[*]u8,
    sig_capacity: usize,
    sig_len_out: ?*usize,
};

/// The bytes of a live signer, or none: what its outputs must not overlap.
fn signerRegion(signer: ?*anyopaque) []const u8 {
    const memory = signer orelse return &.{};
    const header = headerAt(memory);
    if (!isSigner(header)) return &.{};
    const used_bytes = @atomicLoad(usize, &header.used_bytes, .monotonic);
    return @as([*]const u8, @ptrCast(memory))[0..used_bytes];
}

fn signerSign(request: SignerSignRequest) Error!void {
    const out = try SignatureOutput.open(request.sig_out, request.sig_capacity, request.sig_len_out, &.{
        raw(request.msg, request.msg_len), raw(request.ctx, request.ctx_len), signerRegion(request.signer),
    });
    errdefer out.fail();
    const lease = try Lease.acquire(request.signer);
    defer lease.release();
    const header = lease.header;
    const param: Param = @fromBackingInt(@intCast(header.param));
    const sizes = sizesOf(param);
    const signature = try out.capacityFor(sizes);
    const message = try input(request.msg, request.msg_len);
    const context = try input(request.ctx, request.ctx_len);
    try checkContext(context);
    var drawn: [params_n_max]u8 = undefined;
    defer zero(&drawn);
    const randomness = try drawRandomness(request.randomness, drawn[0..sizes.n]);
    const table = dispatch.table();
    const sign = switch (request.hardening) {
        .hardened => table.signer_sign,
        .unhardened => table.signer_sign_unhardened,
    };
    try errorOf(sign(bodyOf(header), header.param, header.cache_layers, request.prehash, message.ptr, message.len, context.ptr, context.len, randomness, signature.ptr));
    if (out.bytes.len > signature.len) zero(out.bytes[signature.len..]);
    out.length.* = signature.len;
}

export fn fastslhdsa_signer_sign(signer: ?*anyopaque, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSign(.{ .signer = signer, .prehash = interface.prehash_none, .randomness = .hedged, .hardening = .hardened, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_signer_sign_deterministic(signer: ?*anyopaque, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSign(.{ .signer = signer, .prehash = interface.prehash_none, .randomness = .deterministic, .hardening = .hardened, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_signer_sign_unhardened(signer: ?*anyopaque, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSign(.{ .signer = signer, .prehash = interface.prehash_none, .randomness = .hedged, .hardening = .unhardened, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_signer_sign_deterministic_unhardened(signer: ?*anyopaque, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSign(.{ .signer = signer, .prehash = interface.prehash_none, .randomness = .deterministic, .hardening = .unhardened, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out }));
}

export fn fastslhdsa_signer_sign_prehash(signer: ?*anyopaque, prehash: i32, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSignPrehash(signer, prehash, .hedged, .hardened, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_signer_sign_prehash_deterministic(signer: ?*anyopaque, prehash: i32, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSignPrehash(signer, prehash, .deterministic, .hardened, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_signer_sign_prehash_unhardened(signer: ?*anyopaque, prehash: i32, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSignPrehash(signer, prehash, .hedged, .unhardened, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

export fn fastslhdsa_signer_sign_prehash_deterministic_unhardened(signer: ?*anyopaque, prehash: i32, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) callconv(.c) i32 {
    return code(signerSignPrehash(signer, prehash, .deterministic, .unhardened, msg, msg_len, ctx, ctx_len, sig_out, sig_capacity, sig_len_out));
}

fn signerSignPrehash(signer: ?*anyopaque, prehash: i32, randomness: Randomness, hardening: Hardening, msg: ?[*]const u8, msg_len: usize, ctx: ?[*]const u8, ctx_len: usize, sig_out: ?[*]u8, sig_capacity: usize, sig_len_out: ?*usize) Error!void {
    const pre_hash = preHashOf(prehash) catch |err| {
        const inputs = [_][]const u8{ raw(msg, msg_len), raw(ctx, ctx_len), signerRegion(signer) };
        const out = try SignatureOutput.open(sig_out, sig_capacity, sig_len_out, &inputs);
        out.fail();
        return err;
    };
    return signerSign(.{ .signer = signer, .prehash = pre_hash, .randomness = randomness, .hardening = hardening, .msg = msg, .msg_len = msg_len, .ctx = ctx, .ctx_len = ctx_len, .sig_out = sig_out, .sig_capacity = sig_capacity, .sig_len_out = sig_len_out });
}

export fn fastslhdsa_signer_public_key(signer: ?*anyopaque, pk_out: ?[*]u8, pk_len: usize) callconv(.c) i32 {
    return code(signerPublicKey(signer, pk_out, pk_len));
}

fn signerPublicKey(signer: ?*anyopaque, pk_out: ?[*]u8, pk_len: usize) Error!void {
    try checkOutputsDisjoint(&.{raw(pk_out, pk_len)}, &.{signerRegion(signer)});
    const public_key = try output(pk_out, pk_len);
    errdefer zero(public_key);
    const lease = try Lease.acquire(signer);
    defer lease.release();
    const header = lease.header;
    const sizes = sizesOf(@fromBackingInt(@intCast(header.param)));
    try exactLength(public_key, sizes.public_key);
    dispatch.table().signer_public_key(bodyOf(header), header.param, header.cache_layers, public_key.ptr);
}

export fn fastslhdsa_signer_destroy(signer: ?*anyopaque) callconv(.c) i32 {
    return code(signerDestroy(signer));
}

fn signerDestroy(signer: ?*anyopaque) Error!void {
    const lease = try Lease.acquire(signer);
    const header = lease.header;
    @atomicStore(usize, &header.magic, 0, .release);
    dispatch.table().signer_destroy(bodyOf(header), header.param, header.cache_layers);
    const used: []u8 = @as([*]u8, @ptrCast(signer.?))[0..header.used_bytes];
    zero(used);
}

test {
    _ = interface;
    _ = dispatch;
    _ = entropy;
}

/// Deterministic signatures through the C ABI (the dispatched core variant)
/// equal the Zig API of this compilation's library instance byte for byte.
fn expectSameAsZigApi(comptime p: Params, comptime param: Param) !void {
    const Scheme = fastslhdsa.slhdsa.SlhDsa(p);
    var seed: [3 * p.n]u8 = undefined;
    for (&seed, 0..) |*byte, index| byte.* = @truncate(index *% 29 +% @backingInt(param));
    const key_pair = Scheme.keyGenInternal(seed[0..p.n], seed[p.n .. 2 * p.n], seed[2 * p.n ..]);
    var public_key: Scheme.PublicKey = undefined;
    var secret_key: Scheme.SecretKey = undefined;
    const param_value: i32 = @intCast(@backingInt(param));
    try std.testing.expectEqual(0, fastslhdsa_keygen_from_seed(param_value, &seed, seed.len, &public_key, public_key.len, &secret_key, secret_key.len));
    try std.testing.expectEqualSlices(u8, &key_pair.public_key, &public_key);
    try std.testing.expectEqualSlices(u8, &key_pair.secret_key, &secret_key);
    const message = "C ABI against the Zig API";
    const context = "ctx";
    var expected: Scheme.Signature = undefined;
    try Scheme.sign(&key_pair.secret_key, message, context, null, &expected);
    var actual: Scheme.Signature = undefined;
    var actual_len: usize = 0;
    try std.testing.expectEqual(0, fastslhdsa_sign_deterministic(param_value, &secret_key, secret_key.len, message, message.len, context, context.len, &actual, actual.len, &actual_len));
    try std.testing.expectEqual(actual.len, actual_len);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    @memset(&actual, 0);
    try std.testing.expectEqual(0, fastslhdsa_sign_deterministic_unhardened(param_value, &secret_key, secret_key.len, message, message.len, context, context.len, &actual, actual.len, &actual_len));
    try std.testing.expectEqual(actual.len, actual_len);
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    try Scheme.signPrehash(&key_pair.secret_key, message, context, .sha3_256, null, &expected);
    try std.testing.expectEqual(0, fastslhdsa_sign_prehash_deterministic(param_value, @backingInt(fastslhdsa.slhdsa.PreHash.sha3_256), &secret_key, secret_key.len, message, message.len, context, context.len, &actual, actual.len, &actual_len));
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    @memset(&actual, 0);
    try std.testing.expectEqual(0, fastslhdsa_sign_prehash_deterministic_unhardened(param_value, @backingInt(fastslhdsa.slhdsa.PreHash.sha3_256), &secret_key, secret_key.len, message, message.len, context, context.len, &actual, actual.len, &actual_len));
    try std.testing.expectEqualSlices(u8, &expected, &actual);
    try std.testing.expectEqual(0, fastslhdsa_verify_prehash(param_value, @backingInt(fastslhdsa.slhdsa.PreHash.sha3_256), &public_key, public_key.len, message, message.len, context, context.len, &actual, actual.len));
}

test "deterministic signatures, hardened and unhardened, match the Zig API for every parameter set" {
    inline for (params.all, 0..) |p, index| {
        try expectSameAsZigApi(p, @fromBackingInt(@intCast(index + 1)));
    }
}
