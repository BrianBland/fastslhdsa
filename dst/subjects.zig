//! Subjects the simulation can drive. Each provides keygen, sign, verify and
//! a list of signing variants (backends, thread counts) that must produce
//! the same bytes.

const std = @import("std");
const params = @import("params.zig");
const Reference = @import("reference.zig").Reference;

/// The reference itself, to self-test the harness without the library.
pub const ReferenceSubject = struct {
    reference: *Reference,

    /// The pre-hash 256-byte context checks target the library only.
    pub const checks_prehash_context = false;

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

const fastslhdsa = @import("fastslhdsa");

/// The library under test, once it exports SLH-DSA-SHA2-128s.
pub const library_available = @hasDecl(fastslhdsa, "SlhDsaSha2_128s");

pub const LibrarySubject = if (library_available) @import("library.zig").LibrarySubject else void;
