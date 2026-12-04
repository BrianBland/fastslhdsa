pub const fault = @import("fault.zig");
pub const sha256 = @import("sha256.zig");
pub const keccak = @import("keccak.zig");
pub const sha512 = @import("sha512.zig");
pub const slhdsa = @import("slhdsa/root.zig");

pub const Params = slhdsa.Params;
pub const SlhDsa = slhdsa.SlhDsa;
pub const PreHash = slhdsa.PreHash;
pub const SlhDsaSha2_128s = slhdsa.SlhDsaSha2_128s;

test {
    _ = fault;
    _ = sha256;
    _ = keccak;
    _ = sha512;
    _ = slhdsa;
}
