//! Fast SLH-DSA (FIPS 205) signatures: safe Rust API over the fastslhdsa
//! native library.
//!
//! ```
//! use fastslhdsa::{Sha2_128s, SecretKey};
//!
//! let secret_key = SecretKey::<Sha2_128s>::generate()?;
//! let signature = secret_key.sign(b"message")?;
//! assert!(secret_key.public_key().verify(b"message", &signature));
//! # Ok::<(), fastslhdsa::Error>(())
//! ```
//!
//! - Parameter sets are zero-sized types ([`Sha2_128s`], the default, and the
//!   other eleven); key and signature sizes are compile-time constants and a
//!   key of one set cannot be used with another.
//! - Signing is hedged and fault-hardened by default; deterministic and
//!   pre-hash signing have their own names, and `sign_with_options` with
//!   [`Hardening::Unhardened`] is the explicit opt-out of the self-checks.
//! - [`Signer`] (feature `std`, on by default) keeps the key, threads and a
//!   verified cache for the fastest repeated signing.
//! - Feature `signature` implements the RustCrypto `signature` traits.
//!
//! `#![no_std]` without the `std` feature (keys, one-shot signing, verify).
#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

mod error;
mod ffi;
mod keys;
mod params;
#[cfg(feature = "std")]
mod signer;
#[cfg(feature = "signature")]
mod traits;

pub use error::{Error, ErrorKind};
pub use keys::{PublicKey, SecretKey, SecretKeyBytes, Signature};
pub use params::{
    ByteArray, DefaultParameterSet, Hardening, ParameterSet, ParameterSetId, PreHash, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s,
    Sha2_256f, Sha2_256s, Shake_128f, Shake_128s, Shake_192f, Shake_192s, Shake_256f, Shake_256s, SignOptions,
};
#[cfg(feature = "signature")]
pub use signature;
#[cfg(feature = "std")]
pub use signer::{CacheLayers, Signer, SignerOptions, Threads};

/// The C ABI version this crate was written for.
pub const ABI_VERSION: i32 = ffi::ABI_VERSION;

/// A fresh key pair of `P` from operating system randomness.
pub fn keygen<P: ParameterSet>() -> Result<(PublicKey<P>, SecretKey<P>), Error> {
    let secret_key = SecretKey::<P>::generate()?;
    Ok((*secret_key.public_key(), secret_key))
}

/// The key pair of `seed` = SK.seed || SK.prf || PK.seed (3n bytes).
pub fn keygen_from_seed<P: ParameterSet>(seed: &[u8]) -> Result<(PublicKey<P>, SecretKey<P>), Error> {
    let secret_key = SecretKey::<P>::from_seed(seed)?;
    Ok((*secret_key.public_key(), secret_key))
}

/// Hedged signature of `message` (empty context); see [`SecretKey`] for the
/// other variants.
pub fn sign<P: ParameterSet>(secret_key: &SecretKey<P>, message: &[u8]) -> Result<Signature<P>, Error> {
    secret_key.sign(message)
}

/// Whether `signature` is valid for `message` (empty context); see
/// [`PublicKey`] for the other variants.
pub fn verify<P: ParameterSet>(public_key: &PublicKey<P>, message: &[u8], signature: &Signature<P>) -> bool {
    public_key.verify(message, signature)
}

/// `Ok` when the linked native library speaks [`ABI_VERSION`]. Every call of
/// this crate checks it once and panics with a clear message on a mismatch.
pub fn check_abi() -> Result<(), Error> {
    ffi::check_abi()
}

/// The native library's version, such as `"0.1.0"`.
pub fn library_version() -> &'static str {
    ffi::version()
}

/// The SHA-256 code path the library picked for this CPU (`"avx512_sha"`,
/// `"sha_ni"`, `"sha2"`, `"portable"` and so on).
pub fn cpu_variant() -> &'static str {
    ffi::cpu_variant()
}

/// The library's sizes of a parameter set: public key, secret key, seed,
/// signature (for checking the compile-time sizes).
#[doc(hidden)]
pub fn library_sizes(set: ParameterSetId) -> [usize; 4] {
    ffi::sizes(set.abi_value())
}

/// Misuse that does not compile.
///
/// A public key where a secret key is expected:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, keygen, sign};
/// let (public_key, _secret_key) = keygen::<Sha2_128s>().unwrap();
/// let _ = sign(&public_key, b"message");
/// ```
/// A key of one parameter set with another:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128f, Sha2_128s, Signature, SecretKey};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// let signature: Signature<Sha2_128f> = secret_key.sign(b"message").unwrap();
/// ```
/// Copying a secret key:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, SecretKey};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// let copy = secret_key.clone();
/// ```
/// Printing a secret key with `Display`:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, SecretKey};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// let text = format!("{secret_key}");
/// ```
/// Using a signer after closing it:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, SecretKey, Signer};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// let signer = Signer::new(&secret_key).unwrap();
/// signer.close().unwrap();
/// let _ = signer.sign(b"message");
/// ```
/// Using a secret key after zeroizing it:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, SecretKey};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// secret_key.zeroize();
/// let _ = secret_key.sign(b"message");
/// ```
/// A raw integer where a parameter set or hash function is expected:
/// ```compile_fail
/// use fastslhdsa::{Sha2_128s, SecretKey};
/// let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
/// let _ = secret_key.sign_prehash(b"message", 1);
/// ```
#[cfg(doctest)]
pub struct MisuseDoesNotCompile;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_maps_to_a_kind_with_the_library_message() {
        let statuses = -16..=-1;
        for status in statuses {
            let error = Error::from_status(status);
            assert_ne!(error.kind(), ErrorKind::Unknown, "status {status}");
            assert_eq!(error.message(), ffi::status_string(status));
            assert!(!error.message().is_empty());
        }
        assert_eq!(Error::from_status(-11).kind(), ErrorKind::Busy);
        assert_eq!(Error::from_status(-13).kind(), ErrorKind::BadHandle);
        assert_eq!(Error::from_status(-99).kind(), ErrorKind::Unknown);
    }
}
