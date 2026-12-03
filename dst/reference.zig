//! Client for tools/ref/driver.c, the slhdsa-c reference behind a pipe.

const std = @import("std");
const assert = std.debug.assert;
const params = @import("params.zig");

pub const default_path = "output/ref/bin/slhdsa-ref";
/// Largest signature of any parameter set (SLH-DSA-SHA2-256f and SHAKE-256f).
pub const signature_bytes_any_max = 49856;
/// One response line holds at most a signature plus framing, in hex.
const line_bytes_max = 4 * signature_bytes_any_max + 1024;
/// One request line holds at most a key, message, context and signature.
pub const message_bytes_max = 1024 * 1024;
const request_bytes_max = 2 * (message_bytes_max + signature_bytes_any_max + 1024);

pub const Error = error{ ReferenceProtocol, ReferenceExited } ||
    std.Io.Writer.Error || std.Io.Reader.DelimiterError;

pub const Reference = struct {
    io: std.Io,
    child: std.process.Child,
    writer: std.Io.File.Writer,
    reader: std.Io.File.Reader,
    write_buffer: []u8,
    read_buffer: []u8,

    pub fn spawn(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !*Reference {
        const self = try gpa.create(Reference);
        errdefer gpa.destroy(self);
        self.io = io;
        self.write_buffer = try gpa.alloc(u8, request_bytes_max);
        errdefer gpa.free(self.write_buffer);
        self.read_buffer = try gpa.alloc(u8, line_bytes_max);
        errdefer gpa.free(self.read_buffer);
        self.child = try std.process.spawn(io, .{
            .argv = &.{path},
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .inherit,
        });
        self.writer = self.child.stdin.?.writer(io, self.write_buffer);
        self.reader = self.child.stdout.?.reader(io, self.read_buffer);
        try self.checkSizes();
        return self;
    }

    pub fn deinit(self: *Reference, gpa: std.mem.Allocator) void {
        self.child.stdin.?.close(self.io);
        self.child.stdin = null;
        _ = self.child.wait(self.io) catch {};
        gpa.free(self.read_buffer);
        gpa.free(self.write_buffer);
        gpa.destroy(self);
    }

    fn roundTrip(self: *Reference) Error![]const u8 {
        try self.writer.interface.writeAll("\n");
        try self.writer.interface.flush();
        const line = try self.reader.interface.takeDelimiter('\n') orelse
            return error.ReferenceExited;
        assert(line.len > 0);
        return line;
    }

    fn checkSizes(self: *Reference) !void {
        try self.writer.interface.print("sizes {s}", .{params.name});
        const line = try self.roundTrip();
        var expected_buffer: [64]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buffer, "ok {d} {d} {d} {d}", .{
            params.n, params.public_key_bytes, params.secret_key_bytes, params.signature_bytes,
        });
        if (!std.mem.eql(u8, line, expected)) return error.ReferenceProtocol;
    }

    pub fn keygen(self: *Reference, seeds: *const params.Seeds) Error!params.KeyPair {
        const w = &self.writer.interface;
        try w.print("keygen {s}", .{params.name});
        try writeHex(w, &seeds.sk_seed);
        try writeHex(w, &seeds.sk_prf);
        try writeHex(w, &seeds.pk_seed);
        var fields = try Fields.parse(try self.roundTrip());
        var key_pair: params.KeyPair = undefined;
        try fields.expectHex(&key_pair.secret_key);
        try fields.expectHex(&key_pair.public_key);
        try fields.expectEnd();
        return key_pair;
    }

    pub fn sign(
        self: *Reference,
        request: *const params.SignRequest,
        signature: *[params.signature_bytes]u8,
    ) (Error || params.SignError)!void {
        assert(request.message.len <= message_bytes_max);
        assert(request.mode != .internal or request.context.len == 0);
        const w = &self.writer.interface;
        try w.print("sign {s}", .{params.name});
        try writeMode(w, request.mode, request.pre_hash);
        try writeHex(w, request.secret_key);
        try writeHex(w, request.message);
        try writeHex(w, request.context);
        try writeHex(w, if (request.opt_rand) |opt_rand| opt_rand else &.{});
        const line = try self.roundTrip();
        if (std.mem.eql(u8, line, "err ctx_length")) return error.ContextTooLong;
        var fields = try Fields.parse(line);
        try fields.expectHex(signature);
        try fields.expectEnd();
    }

    pub fn verify(self: *Reference, request: *const params.VerifyRequest) (Error || params.SignError)!bool {
        assert(request.message.len <= message_bytes_max);
        assert(request.signature.len <= params.signature_bytes + message_bytes_max);
        const w = &self.writer.interface;
        try w.print("verify {s}", .{params.name});
        try writeMode(w, request.mode, request.pre_hash);
        try writeHex(w, request.public_key);
        try writeHex(w, request.message);
        try writeHex(w, request.context);
        try writeHex(w, request.signature);
        const line = try self.roundTrip();
        if (std.mem.eql(u8, line, "err ctx_length")) return error.ContextTooLong;
        if (std.mem.eql(u8, line, "ok 1")) return true;
        if (std.mem.eql(u8, line, "ok 0")) return false;
        return error.ReferenceProtocol;
    }
};

/// Calls for any parameter set by its FIPS 205 name, with caller-sized buffers.
pub const Named = struct {
    reference: *Reference,
    name: []const u8,

    pub fn keygen(self: Named, sk_seed: []const u8, sk_prf: []const u8, pk_seed: []const u8, secret_key: []u8, public_key: []u8) Error!void {
        const w = &self.reference.writer.interface;
        try w.print("keygen {s}", .{self.name});
        try writeHex(w, sk_seed);
        try writeHex(w, sk_prf);
        try writeHex(w, pk_seed);
        var fields = try Fields.parse(try self.reference.roundTrip());
        try fields.expectHex(secret_key);
        try fields.expectHex(public_key);
        try fields.expectEnd();
    }

    pub fn sign(self: Named, mode: params.Mode, pre_hash: params.PreHash, secret_key: []const u8, message: []const u8, context: []const u8, opt_rand: ?[]const u8, signature: []u8) (Error || params.SignError)!void {
        assert(message.len <= message_bytes_max);
        const w = &self.reference.writer.interface;
        try w.print("sign {s}", .{self.name});
        try writeMode(w, mode, pre_hash);
        try writeHex(w, secret_key);
        try writeHex(w, message);
        try writeHex(w, context);
        try writeHex(w, opt_rand orelse &.{});
        const line = try self.reference.roundTrip();
        if (std.mem.eql(u8, line, "err ctx_length")) return error.ContextTooLong;
        var fields = try Fields.parse(line);
        try fields.expectHex(signature);
        try fields.expectEnd();
    }

    pub fn verify(self: Named, mode: params.Mode, pre_hash: params.PreHash, public_key: []const u8, message: []const u8, context: []const u8, signature: []const u8) (Error || params.SignError)!bool {
        assert(message.len <= message_bytes_max);
        assert(signature.len <= signature_bytes_any_max + 1);
        const w = &self.reference.writer.interface;
        try w.print("verify {s}", .{self.name});
        try writeMode(w, mode, pre_hash);
        try writeHex(w, public_key);
        try writeHex(w, message);
        try writeHex(w, context);
        try writeHex(w, signature);
        const line = try self.reference.roundTrip();
        if (std.mem.eql(u8, line, "err ctx_length")) return error.ContextTooLong;
        if (std.mem.eql(u8, line, "ok 1")) return true;
        if (std.mem.eql(u8, line, "ok 0")) return false;
        return error.ReferenceProtocol;
    }
};

fn writeMode(w: *std.Io.Writer, mode: params.Mode, pre_hash: params.PreHash) std.Io.Writer.Error!void {
    switch (mode) {
        .internal => try w.writeAll(" internal"),
        .pure => try w.writeAll(" pure"),
        .prehash => try w.print(" hash:{s}", .{pre_hash.wireName()}),
    }
}

fn writeHex(w: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
    if (bytes.len == 0) return w.writeAll(" -");
    try w.print(" {x}", .{bytes});
}

const Fields = struct {
    iterator: std.mem.TokenIterator(u8, .scalar),

    fn parse(line: []const u8) Error!Fields {
        var iterator = std.mem.tokenizeScalar(u8, line, ' ');
        const status = iterator.next() orelse return error.ReferenceProtocol;
        if (!std.mem.eql(u8, status, "ok")) return error.ReferenceProtocol;
        return .{ .iterator = iterator };
    }

    fn expectHex(fields: *Fields, out: []u8) Error!void {
        const hex = fields.iterator.next() orelse return error.ReferenceProtocol;
        if (hex.len != 2 * out.len) return error.ReferenceProtocol;
        _ = std.fmt.hexToBytes(out, hex) catch return error.ReferenceProtocol;
    }

    fn expectEnd(fields: *Fields) Error!void {
        if (fields.iterator.next() != null) return error.ReferenceProtocol;
    }
};
