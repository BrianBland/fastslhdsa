//! Whether signing runs its self-checks (docs/HARDENING.md).
//!
//! Every public signing function signs hardened: fresh tree roots and the
//! FORS public key computed twice and compared before they are signed,
//! cached layers checked against PK.root, R recomputed and the signature
//! verified, all before release. The unhardened mode exists only in library
//! instances built with hardening_options.unsafe_unhardened_bench (the
//! simulation, and the benchmarks with -Dunsafe_unhardened_bench=true), to
//! measure what the checks cost and to show what they catch.

const options = @import("hardening_options");

pub const unhardened_available: bool = options.unsafe_unhardened_bench;

pub const Mode = enum { hardened, unhardened };

/// A compile error when mode is unhardened in a build without it.
pub fn require(comptime mode: Mode) void {
    if (mode == .unhardened and !unhardened_available) {
        @compileError("unhardened signing exists only in builds with -Dunsafe_unhardened_bench=true");
    }
}

/// Whether a signing in mode runs the self-checks; comptime true without
/// the unhardened mode, so no runtime value can skip them.
pub fn checks(mode: Mode) bool {
    if (comptime !unhardened_available) return true;
    return mode == .hardened;
}
