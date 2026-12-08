//! SLH-DSA (FIPS 205), comptime-parameterised by Params.

const std = @import("std");
pub const params = @import("params.zig");
pub const address = @import("address.zig");
pub const encoding = @import("encoding.zig");
pub const hash = @import("hash.zig");
pub const wots = @import("wots.zig");
pub const merkle = @import("merkle.zig");
pub const xmss = @import("xmss.zig");
pub const fors = @import("fors.zig");
pub const hypertree = @import("hypertree.zig");
pub const prehash = @import("prehash.zig");
pub const kernels = @import("kernels/root.zig");
pub const slhdsa = @import("slhdsa.zig");
pub const pool = @import("pool.zig");
pub const schedule = @import("schedule.zig");
pub const cache = @import("cache.zig");
pub const hardening = @import("hardening.zig");
pub const release = @import("release.zig");

pub const Params = params.Params;
pub const SlhDsa = slhdsa.SlhDsa;
pub const PreHash = prehash.PreHash;
pub const Hardening = slhdsa.Hardening;
pub const SignError = slhdsa.SignError;
pub const VerifyError = slhdsa.VerifyError;
pub const KeyError = slhdsa.KeyError;
pub const ScheduledSignError = slhdsa.ScheduledSignError;
pub const ScheduleShape = schedule.Shape;
pub const Pool = pool.Pool;
pub const Serial = pool.Serial;
pub const CacheBuildError = cache.BuildError;
pub const context_bytes_max = slhdsa.context_bytes_max;

pub const SlhDsaSha2_128s = SlhDsa(params.sha2_128s);
pub const SlhDsaSha2_128f = SlhDsa(params.sha2_128f);
pub const SlhDsaSha2_192s = SlhDsa(params.sha2_192s);
pub const SlhDsaSha2_192f = SlhDsa(params.sha2_192f);
pub const SlhDsaSha2_256s = SlhDsa(params.sha2_256s);
pub const SlhDsaSha2_256f = SlhDsa(params.sha2_256f);
pub const SlhDsaShake_128s = SlhDsa(params.shake_128s);
pub const SlhDsaShake_128f = SlhDsa(params.shake_128f);
pub const SlhDsaShake_192s = SlhDsa(params.shake_192s);
pub const SlhDsaShake_192f = SlhDsa(params.shake_192f);
pub const SlhDsaShake_256s = SlhDsa(params.shake_256s);
pub const SlhDsaShake_256f = SlhDsa(params.shake_256f);

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
    _ = @import("schedule_tests.zig");
    _ = @import("hardening_tests.zig");
    _ = @import("unhardened_tests.zig");
}
