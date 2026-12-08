//! Raw declarations of the fastslhdsa C ABI (`include/fastslhdsa.h`).
//!
//! Every item mirrors the header one to one; the tests parse the header and
//! fail on any difference in a function, an argument type or a constant. Use
//! the `fastslhdsa` crate for a safe API. The contract every caller must
//! follow is the header's and `docs/ABI.md` of the repository.
//!
//! The crate links the static library `libfastslhdsa`, built from the Zig
//! sources by `build.rs` (see the crate README).
#![no_std]
#![allow(clippy::missing_safety_doc)]

#[cfg(fastslhdsa_unsupported_target)]
compile_error!(concat!(
    "fastslhdsa-sys: no native library for target ",
    env!("FASTSLHDSA_UNSUPPORTED_TARGET"),
    "; supported: x86_64 and aarch64 Linux (glibc, musl), macOS and Windows"
));

pub use core::ffi::{c_char, c_void};

macro_rules! constants {
    ($($name:ident: $ty:ty = $value:expr;)*) => {
        $(pub const $name: $ty = $value;)*
        /// Name and value of every constant above, for the header check.
        pub const CONSTANTS: &[(&str, i64)] = &[$((stringify!($name), $name as i64)),*];
    };
}

macro_rules! functions {
    ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)?;)*) => {
        unsafe extern "C" {
            $(pub fn $name($($arg: $ty),*) $(-> $ret)?;)*
        }
        /// Name, argument types and return type of every function above, for
        /// the header check.
        pub const FUNCTIONS: &[(&str, &[&str], &str)] =
            &[$((stringify!($name), &[$(stringify!($ty)),*], functions!(@ret $($ret)?))),*];
    };
    (@ret) => { "()" };
    (@ret $ret:ty) => { stringify!($ret) };
}

constants! {
    FASTSLHDSA_VERSION_MAJOR: i32 = 0;
    FASTSLHDSA_VERSION_MINOR: i32 = 1;
    FASTSLHDSA_VERSION_PATCH: i32 = 0;
    FASTSLHDSA_ABI_VERSION: i32 = 1;
    FASTSLHDSA_OK: i32 = 0;
    FASTSLHDSA_ERR_INVALID_SIGNATURE: i32 = -1;
    FASTSLHDSA_ERR_BAD_PARAM: i32 = -2;
    FASTSLHDSA_ERR_BAD_LENGTH: i32 = -3;
    FASTSLHDSA_ERR_NULL_POINTER: i32 = -4;
    FASTSLHDSA_ERR_CONTEXT_TOO_LONG: i32 = -5;
    FASTSLHDSA_ERR_KEY_INCONSISTENT: i32 = -6;
    FASTSLHDSA_ERR_FAULT_DETECTED: i32 = -7;
    FASTSLHDSA_ERR_CACHE_MISMATCH: i32 = -8;
    FASTSLHDSA_ERR_RANDOM_UNAVAILABLE: i32 = -9;
    FASTSLHDSA_ERR_BUFFER_TOO_SMALL: i32 = -10;
    FASTSLHDSA_ERR_BUSY: i32 = -11;
    FASTSLHDSA_ERR_ABI_MISMATCH: i32 = -12;
    FASTSLHDSA_ERR_BAD_HANDLE: i32 = -13;
    FASTSLHDSA_ERR_OVERLAP: i32 = -14;
    FASTSLHDSA_ERR_BAD_THREAD_COUNT: i32 = -15;
    FASTSLHDSA_ERR_THREAD_START_FAILED: i32 = -16;
    FASTSLHDSA_SHA2_128S: i32 = 1;
    FASTSLHDSA_SHA2_128F: i32 = 2;
    FASTSLHDSA_SHA2_192S: i32 = 3;
    FASTSLHDSA_SHA2_192F: i32 = 4;
    FASTSLHDSA_SHA2_256S: i32 = 5;
    FASTSLHDSA_SHA2_256F: i32 = 6;
    FASTSLHDSA_SHAKE_128S: i32 = 7;
    FASTSLHDSA_SHAKE_128F: i32 = 8;
    FASTSLHDSA_SHAKE_192S: i32 = 9;
    FASTSLHDSA_SHAKE_192F: i32 = 10;
    FASTSLHDSA_SHAKE_256S: i32 = 11;
    FASTSLHDSA_SHAKE_256F: i32 = 12;
    FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES: usize = 32;
    FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHA2_128S_SEED_BYTES: usize = 48;
    FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES: usize = 7856;
    FASTSLHDSA_SHA2_128F_PUBLIC_KEY_BYTES: usize = 32;
    FASTSLHDSA_SHA2_128F_SECRET_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHA2_128F_SEED_BYTES: usize = 48;
    FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES: usize = 17088;
    FASTSLHDSA_SHA2_192S_PUBLIC_KEY_BYTES: usize = 48;
    FASTSLHDSA_SHA2_192S_SECRET_KEY_BYTES: usize = 96;
    FASTSLHDSA_SHA2_192S_SEED_BYTES: usize = 72;
    FASTSLHDSA_SHA2_192S_SIGNATURE_BYTES: usize = 16224;
    FASTSLHDSA_SHA2_192F_PUBLIC_KEY_BYTES: usize = 48;
    FASTSLHDSA_SHA2_192F_SECRET_KEY_BYTES: usize = 96;
    FASTSLHDSA_SHA2_192F_SEED_BYTES: usize = 72;
    FASTSLHDSA_SHA2_192F_SIGNATURE_BYTES: usize = 35664;
    FASTSLHDSA_SHA2_256S_PUBLIC_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHA2_256S_SECRET_KEY_BYTES: usize = 128;
    FASTSLHDSA_SHA2_256S_SEED_BYTES: usize = 96;
    FASTSLHDSA_SHA2_256S_SIGNATURE_BYTES: usize = 29792;
    FASTSLHDSA_SHA2_256F_PUBLIC_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHA2_256F_SECRET_KEY_BYTES: usize = 128;
    FASTSLHDSA_SHA2_256F_SEED_BYTES: usize = 96;
    FASTSLHDSA_SHA2_256F_SIGNATURE_BYTES: usize = 49856;
    FASTSLHDSA_SHAKE_128S_PUBLIC_KEY_BYTES: usize = 32;
    FASTSLHDSA_SHAKE_128S_SECRET_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHAKE_128S_SEED_BYTES: usize = 48;
    FASTSLHDSA_SHAKE_128S_SIGNATURE_BYTES: usize = 7856;
    FASTSLHDSA_SHAKE_128F_PUBLIC_KEY_BYTES: usize = 32;
    FASTSLHDSA_SHAKE_128F_SECRET_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHAKE_128F_SEED_BYTES: usize = 48;
    FASTSLHDSA_SHAKE_128F_SIGNATURE_BYTES: usize = 17088;
    FASTSLHDSA_SHAKE_192S_PUBLIC_KEY_BYTES: usize = 48;
    FASTSLHDSA_SHAKE_192S_SECRET_KEY_BYTES: usize = 96;
    FASTSLHDSA_SHAKE_192S_SEED_BYTES: usize = 72;
    FASTSLHDSA_SHAKE_192S_SIGNATURE_BYTES: usize = 16224;
    FASTSLHDSA_SHAKE_192F_PUBLIC_KEY_BYTES: usize = 48;
    FASTSLHDSA_SHAKE_192F_SECRET_KEY_BYTES: usize = 96;
    FASTSLHDSA_SHAKE_192F_SEED_BYTES: usize = 72;
    FASTSLHDSA_SHAKE_192F_SIGNATURE_BYTES: usize = 35664;
    FASTSLHDSA_SHAKE_256S_PUBLIC_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHAKE_256S_SECRET_KEY_BYTES: usize = 128;
    FASTSLHDSA_SHAKE_256S_SEED_BYTES: usize = 96;
    FASTSLHDSA_SHAKE_256S_SIGNATURE_BYTES: usize = 29792;
    FASTSLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES: usize = 64;
    FASTSLHDSA_SHAKE_256F_SECRET_KEY_BYTES: usize = 128;
    FASTSLHDSA_SHAKE_256F_SEED_BYTES: usize = 96;
    FASTSLHDSA_SHAKE_256F_SIGNATURE_BYTES: usize = 49856;
    FASTSLHDSA_PUBLIC_KEY_BYTES_MAX: usize = 64;
    FASTSLHDSA_SECRET_KEY_BYTES_MAX: usize = 128;
    FASTSLHDSA_SEED_BYTES_MAX: usize = 96;
    FASTSLHDSA_SIGNATURE_BYTES_MAX: usize = 49856;
    FASTSLHDSA_CONTEXT_BYTES_MAX: usize = 255;
    FASTSLHDSA_PREHASH_SHA2_256: i32 = 1;
    FASTSLHDSA_PREHASH_SHA2_384: i32 = 2;
    FASTSLHDSA_PREHASH_SHA2_512: i32 = 3;
    FASTSLHDSA_PREHASH_SHA2_224: i32 = 4;
    FASTSLHDSA_PREHASH_SHA2_512_224: i32 = 5;
    FASTSLHDSA_PREHASH_SHA2_512_256: i32 = 6;
    FASTSLHDSA_PREHASH_SHA3_224: i32 = 7;
    FASTSLHDSA_PREHASH_SHA3_256: i32 = 8;
    FASTSLHDSA_PREHASH_SHA3_384: i32 = 9;
    FASTSLHDSA_PREHASH_SHA3_512: i32 = 10;
    FASTSLHDSA_PREHASH_SHAKE_128: i32 = 11;
    FASTSLHDSA_PREHASH_SHAKE_256: i32 = 12;
    FASTSLHDSA_CACHE_LAYERS_MAX: i32 = 2;
    FASTSLHDSA_THREADS_MAX: u32 = 16;
    FASTSLHDSA_THREADS_AUTO_MAX: u32 = 8;
    FASTSLHDSA_SIGNER_ALIGN: usize = 128;
    FASTSLHDSA_SHA2_128S_SIGNER_BYTES_0: usize = 12288;
    FASTSLHDSA_SHA2_128S_SIGNER_BYTES_1: usize = 12288;
    FASTSLHDSA_SHA2_128S_SIGNER_BYTES_2: usize = 688128;
    FASTSLHDSA_SHA2_128F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHA2_128F_SIGNER_BYTES_1: usize = 8192;
    FASTSLHDSA_SHA2_128F_SIGNER_BYTES_2: usize = 16384;
    FASTSLHDSA_SHA2_192S_SIGNER_BYTES_0: usize = 32768;
    FASTSLHDSA_SHA2_192S_SIGNER_BYTES_1: usize = 32768;
    FASTSLHDSA_SHA2_192S_SIGNER_BYTES_2: usize = 1290240;
    FASTSLHDSA_SHA2_192F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHA2_192F_SIGNER_BYTES_1: usize = 8192;
    FASTSLHDSA_SHA2_192F_SIGNER_BYTES_2: usize = 24576;
    FASTSLHDSA_SHA2_256S_SIGNER_BYTES_0: usize = 40960;
    FASTSLHDSA_SHA2_256S_SIGNER_BYTES_1: usize = 40960;
    FASTSLHDSA_SHA2_256S_SIGNER_BYTES_2: usize = 880640;
    FASTSLHDSA_SHA2_256F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHA2_256F_SIGNER_BYTES_1: usize = 12288;
    FASTSLHDSA_SHA2_256F_SIGNER_BYTES_2: usize = 73728;
    FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_0: usize = 12288;
    FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_1: usize = 12288;
    FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_2: usize = 688128;
    FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_1: usize = 8192;
    FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_2: usize = 16384;
    FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_0: usize = 32768;
    FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_1: usize = 32768;
    FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_2: usize = 1290240;
    FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_1: usize = 8192;
    FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_2: usize = 24576;
    FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_0: usize = 40960;
    FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_1: usize = 40960;
    FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_2: usize = 880640;
    FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_0: usize = 8192;
    FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_1: usize = 12288;
    FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_2: usize = 73728;
    FASTSLHDSA_SIGNER_BYTES_MAX: usize = 1290240;
}

functions! {
    fn fastslhdsa_abi_version() -> i32;
    fn fastslhdsa_check_abi(expected: i32) -> i32;
    fn fastslhdsa_version() -> *const c_char;
    fn fastslhdsa_status_string(status: i32) -> *const c_char;
    fn fastslhdsa_cpu_variant() -> *const c_char;
    fn fastslhdsa_param_name(param: i32) -> *const c_char;
    fn fastslhdsa_param_from_name(name: *const c_char, name_len: usize) -> i32;
    fn fastslhdsa_public_key_bytes(param: i32) -> usize;
    fn fastslhdsa_secret_key_bytes(param: i32) -> usize;
    fn fastslhdsa_signature_bytes(param: i32) -> usize;
    fn fastslhdsa_seed_bytes(param: i32) -> usize;
    fn fastslhdsa_zeroize(ptr: *mut c_void, len: usize);
    fn fastslhdsa_keygen(param: i32, pk_out: *mut u8, pk_len: usize, sk_out: *mut u8, sk_len: usize) -> i32;
    fn fastslhdsa_keygen_from_seed(
        param: i32,
        seed: *const u8,
        seed_len: usize,
        pk_out: *mut u8,
        pk_len: usize,
        sk_out: *mut u8,
        sk_len: usize,
    ) -> i32;
    fn fastslhdsa_public_key_from_secret_key(
        param: i32,
        sk: *const u8,
        sk_len: usize,
        pk_out: *mut u8,
        pk_len: usize,
    ) -> i32;
    fn fastslhdsa_sign(
        param: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_unhardened(
        param: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_deterministic(
        param: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_deterministic_unhardened(
        param: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_prehash(
        param: i32,
        prehash: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_prehash_unhardened(
        param: i32,
        prehash: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_prehash_deterministic(
        param: i32,
        prehash: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_sign_prehash_deterministic_unhardened(
        param: i32,
        prehash: i32,
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_verify(
        param: i32,
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> i32;
    fn fastslhdsa_verify_prehash(
        param: i32,
        prehash: i32,
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> i32;
    fn fastslhdsa_signer_size(param: i32, cache_layers: i32) -> usize;
    fn fastslhdsa_signer_align() -> usize;
    fn fastslhdsa_signer_init(
        memory: *mut c_void,
        memory_len: usize,
        param: i32,
        sk: *const u8,
        sk_len: usize,
        thread_count: u32,
        cache_layers: i32,
    ) -> i32;
    fn fastslhdsa_signer_sign(
        signer: *mut c_void,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_unhardened(
        signer: *mut c_void,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_deterministic(
        signer: *mut c_void,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_deterministic_unhardened(
        signer: *mut c_void,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_prehash(
        signer: *mut c_void,
        prehash: i32,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_prehash_unhardened(
        signer: *mut c_void,
        prehash: i32,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_prehash_deterministic(
        signer: *mut c_void,
        prehash: i32,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_sign_prehash_deterministic_unhardened(
        signer: *mut c_void,
        prehash: i32,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig_out: *mut u8,
        sig_capacity: usize,
        sig_len_out: *mut usize,
    ) -> i32;
    fn fastslhdsa_signer_public_key(signer: *mut c_void, pk_out: *mut u8, pk_len: usize) -> i32;
    fn fastslhdsa_signer_destroy(signer: *mut c_void) -> i32;
}
