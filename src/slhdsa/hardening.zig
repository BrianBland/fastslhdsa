//! Whether signing runs its self-checks (docs/HARDENING.md).
//!
//! Hardened signing, the default of every public signing function: fresh
//! tree roots and the FORS public key computed twice and compared before
//! they are signed, cached layers checked against PK.root, R recomputed and
//! the signature verified, all before release. Unhardened signing skips
//! those checks; it is an explicit opt-in (SlhDsa(p).Unhardened,
//! Scheduled(c).Unhardened, KeyCache.buildMode(.unhardened), the C ABI's
//! *_unhardened functions) and never the default. Both modes sign the same
//! bytes. Entry points take the mode at comptime: hardened one-shot signing
//! contains no branch that skips a check, and the release verification of
//! every hardened signing is selected at comptime too.

pub const Mode = enum { hardened, unhardened };

/// Whether a signing in mode runs the self-checks.
pub fn checks(mode: Mode) bool {
    return mode == .hardened;
}
