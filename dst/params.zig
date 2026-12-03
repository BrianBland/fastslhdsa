//! SLH-DSA-SHA2-128s sizes (FIPS 205 table 2) the simulation is written for.

pub const name = "SLH-DSA-SHA2-128s";
pub const n = 16;
pub const public_key_bytes = 2 * n;
pub const secret_key_bytes = 4 * n;
pub const signature_bytes = 7856;
pub const context_bytes_max = 255;

pub const Mode = enum {
    internal,
    pure,

    pub fn wireName(mode: Mode) []const u8 {
        return switch (mode) {
            .internal => "internal",
            .pure => "pure",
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
    secret_key: *const [secret_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    /// null selects the deterministic variant (opt_rand = PK.seed).
    opt_rand: ?*const [n]u8,
};

pub const VerifyRequest = struct {
    mode: Mode,
    public_key: *const [public_key_bytes]u8,
    message: []const u8,
    context: []const u8,
    signature: []const u8,
};

pub const SignError = error{ContextTooLong};
