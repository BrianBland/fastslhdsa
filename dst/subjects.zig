//! Subjects the simulation can drive. Each provides keygen, sign, verify and
//! a list of signing variants (backends, thread counts) that must produce
//! the same bytes.

const std = @import("std");
const params = @import("params.zig");
const Reference = @import("reference.zig").Reference;

/// The reference itself, to self-test the harness without the library.
pub const ReferenceSubject = struct {
    reference: *Reference,

    pub fn keygen(self: ReferenceSubject, seeds: *const params.Seeds) !params.KeyPair {
        return self.reference.keygen(seeds);
    }

    pub fn sign(self: ReferenceSubject, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        return self.reference.sign(request, signature);
    }

    pub fn verify(self: ReferenceSubject, request: *const params.VerifyRequest) !bool {
        return self.reference.verify(request);
    }

    pub fn variantCount(_: ReferenceSubject) usize {
        return 1;
    }

    pub fn variantName(_: ReferenceSubject, _: usize) []const u8 {
        return "reference-repeat";
    }

    pub fn signVariant(self: ReferenceSubject, _: usize, request: *const params.SignRequest, signature: *[params.signature_bytes]u8) !void {
        return self.reference.sign(request, signature);
    }
};

/// The library under test; its adapter lands with src/slhdsa.
pub const LibrarySubject = MissingLibrary;

const MissingLibrary = struct {
    pub fn init() error{LibraryMissing}!MissingLibrary {
        return error.LibraryMissing;
    }
    pub fn keygen(_: MissingLibrary, _: *const params.Seeds) !params.KeyPair {
        unreachable;
    }
    pub fn sign(_: MissingLibrary, _: *const params.SignRequest, _: *[params.signature_bytes]u8) !void {
        unreachable;
    }
    pub fn verify(_: MissingLibrary, _: *const params.VerifyRequest) !bool {
        unreachable;
    }
    pub fn variantCount(_: MissingLibrary) usize {
        unreachable;
    }
    pub fn variantName(_: MissingLibrary, _: usize) []const u8 {
        unreachable;
    }
    pub fn signVariant(_: MissingLibrary, _: usize, _: *const params.SignRequest, _: *[params.signature_bytes]u8) !void {
        unreachable;
    }
};
