//! SLH-DSA-SHA2-128s sizes (FIPS 205 table 2) the simulation is written for.

pub const name = "SLH-DSA-SHA2-128s";
pub const n = 16;
pub const public_key_bytes = 2 * n;
pub const secret_key_bytes = 4 * n;
pub const signature_bytes = 7856;
pub const context_bytes_max = 255;
/// FIPS 205 table 2 for SHA2-128s: FORS trees k of height a, hypertree of
/// d layers of height h', WOTS+ chains len.
pub const fors_trees = 14;
pub const fors_height = 12;
pub const layers = 7;
pub const layer_height = 9;
pub const wots_chains = 35;
pub const fors_signature_bytes = fors_trees * (fors_height + 1) * n;
pub const layer_signature_bytes = (wots_chains + layer_height) * n;

comptime {
    if (n + fors_signature_bytes + layers * layer_signature_bytes != signature_bytes) @compileError("SHA2-128s layout");
}

/// Which part of R || SIG_FORS || SIG_HT byte index falls in.
pub const Region = union(enum) {
    randomizer,
    fors,
    layer: u32,
};

pub fn region(index: usize) Region {
    if (index < n) return .randomizer;
    if (index < n + fors_signature_bytes) return .fors;
    return .{ .layer = @intCast((index - n - fors_signature_bytes) / layer_signature_bytes) };
}

pub const Mode = enum { internal, pure, prehash };

/// HashSLH-DSA pre-hash functions (FIPS 205 section 10.2).
pub const PreHash = enum {
    sha2_224,
    sha2_256,
    sha2_384,
    sha2_512,
    sha2_512_224,
    sha2_512_256,
    sha3_224,
    sha3_256,
    sha3_384,
    sha3_512,
    shake_128,
    shake_256,

    /// The ACVP name the reference driver takes after "hash:".
    pub fn wireName(pre_hash: PreHash) []const u8 {
        return switch (pre_hash) {
            .sha2_224 => "SHA2-224",
            .sha2_256 => "SHA2-256",
            .sha2_384 => "SHA2-384",
            .sha2_512 => "SHA2-512",
            .sha2_512_224 => "SHA2-512/224",
            .sha2_512_256 => "SHA2-512/256",
            .sha3_224 => "SHA3-224",
            .sha3_256 => "SHA3-256",
            .sha3_384 => "SHA3-384",
            .sha3_512 => "SHA3-512",
            .shake_128 => "SHAKE-128",
            .shake_256 => "SHAKE-256",
        };
    }
};

pub const Seeds = struct {
    sk_seed: [n]u8,
    sk_prf: [n]u8,
    pk_seed: [n]u8,
};

pub const KeyPair = struct {
    secret_key: [secret_key_bytes]u8,
    public_key: [public_key_bytes]u8,
};

pub const SignRequest = struct {
    mode: Mode,
    /// Used only when mode is prehash.
    pre_hash: PreHash = .sha2_256,
    secret_key: *const [secret_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    /// null selects the deterministic variant (opt_rand = PK.seed).
    opt_rand: ?*const [n]u8,
};

pub const VerifyRequest = struct {
    mode: Mode,
    /// Used only when mode is prehash.
    pre_hash: PreHash = .sha2_256,
    public_key: *const [public_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    signature: []const u8,
};

pub const SignError = error{ContextTooLong};
