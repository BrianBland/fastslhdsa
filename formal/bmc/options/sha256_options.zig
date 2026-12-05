pub const Sha256Backend = enum { auto, portable, sha_ni, avx2, avx512, aarch64 };
pub const backend: Sha256Backend = .portable;
