//! The only module with `unsafe`: safe wrappers over the C ABI.
//!
//! Every wrapper passes Rust slices as (pointer, length) pairs, so the
//! library reads and writes exactly the bytes the borrow checker lent it.
//! Borrows also rule out the overlap of an output with another buffer.
#![allow(unsafe_code)]

use core::ffi::{c_void, CStr};
use core::sync::atomic::{AtomicBool, Ordering};

use fastslhdsa_sys as sys;

use crate::error::{check, Error};
use crate::params::Hardening;

/// The ABI version this crate was written for.
pub(crate) const ABI_VERSION: i32 = sys::FASTSLHDSA_ABI_VERSION;

static ABI_CHECKED: AtomicBool = AtomicBool::new(false);

/// Checks once per process that the linked library speaks [`ABI_VERSION`];
/// panics with a clear message otherwise (a build problem, not input).
pub(crate) fn ensure_abi() {
    if ABI_CHECKED.load(Ordering::Acquire) {
        return;
    }
    if let Err(error) = check_abi() {
        panic!("{error}: the linked fastslhdsa library has ABI version {}, this crate needs {ABI_VERSION}", abi_version());
    }
    ABI_CHECKED.store(true, Ordering::Release);
}

pub(crate) fn check_abi() -> Result<(), Error> {
    // SAFETY: takes and returns integers only.
    check(unsafe { sys::fastslhdsa_check_abi(ABI_VERSION) })
}

pub(crate) fn abi_version() -> i32 {
    // SAFETY: no arguments.
    unsafe { sys::fastslhdsa_abi_version() }
}

/// A static NUL-terminated string of the library as `&'static str`.
fn static_str(pointer: *const core::ffi::c_char) -> &'static str {
    assert!(!pointer.is_null(), "the library returned a NULL string");
    // SAFETY: the library documents these strings as static, NUL-terminated ASCII.
    let text = unsafe { CStr::from_ptr(pointer) };
    text.to_str().expect("the library returned a string that is not UTF-8")
}

pub(crate) fn status_string(status: i32) -> &'static str {
    // SAFETY: defined for every int32 value; returns static storage.
    static_str(unsafe { sys::fastslhdsa_status_string(status) })
}

pub(crate) fn version() -> &'static str {
    // SAFETY: no arguments; returns static storage.
    static_str(unsafe { sys::fastslhdsa_version() })
}

pub(crate) fn cpu_variant() -> &'static str {
    // SAFETY: no arguments; returns static storage.
    static_str(unsafe { sys::fastslhdsa_cpu_variant() })
}

pub(crate) fn sizes(param: i32) -> [usize; 4] {
    // SAFETY: integer in, integer out.
    unsafe {
        [
            sys::fastslhdsa_public_key_bytes(param),
            sys::fastslhdsa_secret_key_bytes(param),
            sys::fastslhdsa_seed_bytes(param),
            sys::fastslhdsa_signature_bytes(param),
        ]
    }
}

/// Overwrites `bytes` with zeros in a way the compiler keeps.
pub(crate) fn zeroize(bytes: &mut [u8]) {
    // SAFETY: the slice is valid for writes of its length.
    unsafe { sys::fastslhdsa_zeroize(bytes.as_mut_ptr().cast::<c_void>(), bytes.len()) }
}

pub(crate) fn keygen(param: i32, pk: &mut [u8], sk: &mut [u8]) -> Result<(), Error> {
    ensure_abi();
    // SAFETY: both outputs are distinct exclusive slices of their lengths.
    check(unsafe { sys::fastslhdsa_keygen(param, pk.as_mut_ptr(), pk.len(), sk.as_mut_ptr(), sk.len()) })
}

pub(crate) fn keygen_from_seed(param: i32, seed: &[u8], pk: &mut [u8], sk: &mut [u8]) -> Result<(), Error> {
    ensure_abi();
    // SAFETY: inputs and outputs are valid slices of their lengths.
    check(unsafe {
        sys::fastslhdsa_keygen_from_seed(param, seed.as_ptr(), seed.len(), pk.as_mut_ptr(), pk.len(), sk.as_mut_ptr(), sk.len())
    })
}

pub(crate) fn public_key_from_secret_key(param: i32, sk: &[u8], pk: &mut [u8]) -> Result<(), Error> {
    ensure_abi();
    // SAFETY: valid slices of their lengths.
    check(unsafe { sys::fastslhdsa_public_key_from_secret_key(param, sk.as_ptr(), sk.len(), pk.as_mut_ptr(), pk.len()) })
}

/// How a signature draws its randomizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Randomness {
    /// n fresh bytes of OS randomness (FIPS 205 default).
    Hedged,
    /// opt_rand = PK.seed: the same inputs give the same signature.
    Deterministic,
}

/// One signing request: everything but the key.
#[derive(Clone, Copy)]
pub(crate) struct SignRequest<'a> {
    pub(crate) randomness: Randomness,
    pub(crate) hardening: Hardening,
    pub(crate) prehash: Option<i32>,
    pub(crate) message: &'a [u8],
    pub(crate) context: &'a [u8],
}

type SignFn = unsafe extern "C" fn(i32, *const u8, usize, *const u8, usize, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
type SignPrehashFn =
    unsafe extern "C" fn(i32, i32, *const u8, usize, *const u8, usize, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
#[cfg(feature = "std")]
type SignerSignFn = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
#[cfg(feature = "std")]
type SignerSignPrehashFn =
    unsafe extern "C" fn(*mut c_void, i32, *const u8, usize, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

/// The one-shot pure signing function of a request.
fn sign_fn(request: &SignRequest<'_>) -> SignFn {
    match (request.randomness, request.hardening) {
        (Randomness::Hedged, Hardening::Hardened) => sys::fastslhdsa_sign,
        (Randomness::Deterministic, Hardening::Hardened) => sys::fastslhdsa_sign_deterministic,
        (Randomness::Hedged, Hardening::Unhardened) => sys::fastslhdsa_sign_unhardened,
        (Randomness::Deterministic, Hardening::Unhardened) => sys::fastslhdsa_sign_deterministic_unhardened,
    }
}

/// The one-shot pre-hash signing function of a request.
fn sign_prehash_fn(request: &SignRequest<'_>) -> SignPrehashFn {
    match (request.randomness, request.hardening) {
        (Randomness::Hedged, Hardening::Hardened) => sys::fastslhdsa_sign_prehash,
        (Randomness::Deterministic, Hardening::Hardened) => sys::fastslhdsa_sign_prehash_deterministic,
        (Randomness::Hedged, Hardening::Unhardened) => sys::fastslhdsa_sign_prehash_unhardened,
        (Randomness::Deterministic, Hardening::Unhardened) => sys::fastslhdsa_sign_prehash_deterministic_unhardened,
    }
}

/// The signer's pure signing function of a request.
#[cfg(feature = "std")]
fn signer_sign_fn(request: &SignRequest<'_>) -> SignerSignFn {
    match (request.randomness, request.hardening) {
        (Randomness::Hedged, Hardening::Hardened) => sys::fastslhdsa_signer_sign,
        (Randomness::Deterministic, Hardening::Hardened) => sys::fastslhdsa_signer_sign_deterministic,
        (Randomness::Hedged, Hardening::Unhardened) => sys::fastslhdsa_signer_sign_unhardened,
        (Randomness::Deterministic, Hardening::Unhardened) => sys::fastslhdsa_signer_sign_deterministic_unhardened,
    }
}

/// The signer's pre-hash signing function of a request.
#[cfg(feature = "std")]
fn signer_sign_prehash_fn(request: &SignRequest<'_>) -> SignerSignPrehashFn {
    match (request.randomness, request.hardening) {
        (Randomness::Hedged, Hardening::Hardened) => sys::fastslhdsa_signer_sign_prehash,
        (Randomness::Deterministic, Hardening::Hardened) => sys::fastslhdsa_signer_sign_prehash_deterministic,
        (Randomness::Hedged, Hardening::Unhardened) => sys::fastslhdsa_signer_sign_prehash_unhardened,
        (Randomness::Deterministic, Hardening::Unhardened) => sys::fastslhdsa_signer_sign_prehash_deterministic_unhardened,
    }
}

/// Checks the signature length the library reported and returns the status.
fn finish_signature(status: i32, signature_len: usize, signature: &[u8]) -> Result<(), Error> {
    check(status)?;
    assert_eq!(signature_len, signature.len(), "the library wrote a signature of an unexpected length");
    Ok(())
}

pub(crate) fn sign(param: i32, sk: &[u8], request: SignRequest<'_>, signature: &mut [u8]) -> Result<(), Error> {
    ensure_abi();
    let (message, context) = (request.message, request.context);
    let mut signature_len = 0usize;
    let out = (signature.as_mut_ptr(), signature.len(), &mut signature_len as *mut usize);
    // SAFETY: every pointer comes from a live slice with its own length; the
    // output is an exclusive borrow, so it overlaps no input.
    let status = unsafe {
        match request.prehash {
            None => sign_fn(&request)(
                param,
                sk.as_ptr(),
                sk.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                out.0,
                out.1,
                out.2,
            ),
            Some(prehash) => sign_prehash_fn(&request)(
                param,
                prehash,
                sk.as_ptr(),
                sk.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                out.0,
                out.1,
                out.2,
            ),
        }
    };
    finish_signature(status, signature_len, signature)
}

/// The raw status of verification: OK, INVALID_SIGNATURE or an argument error.
pub(crate) fn verify(param: i32, prehash: Option<i32>, pk: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> i32 {
    ensure_abi();
    // SAFETY: every pointer comes from a live slice with its own length.
    unsafe {
        match prehash {
            None => sys::fastslhdsa_verify(
                param,
                pk.as_ptr(),
                pk.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                signature.as_ptr(),
                signature.len(),
            ),
            Some(prehash) => sys::fastslhdsa_verify_prehash(
                param,
                prehash,
                pk.as_ptr(),
                pk.len(),
                message.as_ptr(),
                message.len(),
                context.as_ptr(),
                context.len(),
                signature.as_ptr(),
                signature.len(),
            ),
        }
    }
}

#[cfg(feature = "std")]
pub(crate) use signer::SignerMemory;

#[cfg(feature = "std")]
mod signer {
    use super::*;
    use core::ptr::NonNull;
    use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};

    /// Heap memory of one native signer. It never moves (the allocation is
    /// owned by this value, not inline in it) and is freed only after
    /// `fastslhdsa_signer_destroy` returned OK; a signer that refuses to be
    /// destroyed is leaked rather than freed under running threads.
    pub(crate) struct SignerMemory {
        pointer: NonNull<u8>,
        layout: Layout,
        live: bool,
    }

    // SAFETY: the native signer may be called from any thread; it rejects a
    // concurrent call with BUSY instead of racing, and the safe wrapper
    // serialises calls with a lock on top.
    unsafe impl Send for SignerMemory {}
    // SAFETY: as above; shared access only reaches the library's own checks.
    unsafe impl Sync for SignerMemory {}

    impl SignerMemory {
        /// Allocates and initializes a signer of `sk`.
        pub(crate) fn new(param: i32, sk: &[u8], thread_count: u32, cache_layers: i32) -> Result<SignerMemory, Error> {
            ensure_abi();
            // SAFETY: integers in, integer out.
            let size = unsafe { sys::fastslhdsa_signer_size(param, cache_layers) };
            if size == 0 {
                return Err(Error::from_status(sys::FASTSLHDSA_ERR_BAD_PARAM));
            }
            let layout = Layout::from_size_align(size, sys::FASTSLHDSA_SIGNER_ALIGN).expect("signer size fits a layout");
            // SAFETY: the layout has a nonzero size.
            let pointer = NonNull::new(unsafe { alloc_zeroed(layout) }).unwrap_or_else(|| handle_alloc_error(layout));
            let mut memory = SignerMemory { pointer, layout, live: false };
            // SAFETY: the memory is exclusively ours, of `size` bytes, and stays put
            // until Drop; sk is a live slice.
            let status = unsafe {
                sys::fastslhdsa_signer_init(memory.raw(), size, param, sk.as_ptr(), sk.len(), thread_count, cache_layers)
            };
            check(status)?;
            memory.live = true;
            Ok(memory)
        }

        fn raw(&self) -> *mut c_void {
            self.pointer.as_ptr().cast::<c_void>()
        }

        pub(crate) fn sign(&self, request: SignRequest<'_>, signature: &mut [u8]) -> Result<(), Error> {
            assert!(self.live, "signing with a destroyed signer");
            let (message, context) = (request.message, request.context);
            let mut signature_len = 0usize;
            let out = (signature.as_mut_ptr(), signature.len(), &mut signature_len as *mut usize);
            let signer = self.raw();
            // SAFETY: the signer memory is live; slices as in [`sign`].
            let status = unsafe {
                match request.prehash {
                    None => signer_sign_fn(&request)(
                        signer,
                        message.as_ptr(),
                        message.len(),
                        context.as_ptr(),
                        context.len(),
                        out.0,
                        out.1,
                        out.2,
                    ),
                    Some(prehash) => signer_sign_prehash_fn(&request)(
                        signer,
                        prehash,
                        message.as_ptr(),
                        message.len(),
                        context.as_ptr(),
                        context.len(),
                        out.0,
                        out.1,
                        out.2,
                    ),
                }
            };
            finish_signature(status, signature_len, signature)
        }

        pub(crate) fn public_key(&self, pk: &mut [u8]) -> Result<(), Error> {
            assert!(self.live, "reading the key of a destroyed signer");
            // SAFETY: the signer memory is live; pk is an exclusive slice.
            check(unsafe { sys::fastslhdsa_signer_public_key(self.raw(), pk.as_mut_ptr(), pk.len()) })
        }

        /// Joins the threads and zeroizes the memory. Idempotent.
        pub(crate) fn destroy(&mut self) -> Result<(), Error> {
            if !self.live {
                return Ok(());
            }
            // SAFETY: the signer memory is live and `&mut self` excludes other calls.
            check(unsafe { sys::fastslhdsa_signer_destroy(self.raw()) })?;
            self.live = false;
            Ok(())
        }
    }

    impl Drop for SignerMemory {
        fn drop(&mut self) {
            if self.destroy().is_err() {
                return; // Never free memory a native signer may still use.
            }
            // SAFETY: allocated with this layout in `new`; the signer is destroyed.
            unsafe { dealloc(self.pointer.as_ptr(), self.layout) }
        }
    }
}
