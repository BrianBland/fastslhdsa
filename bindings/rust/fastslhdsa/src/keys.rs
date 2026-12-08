//! Public keys, secret keys and signatures, typed by parameter set.

use core::fmt;
use core::marker::PhantomData;

use crate::error::{check, Error};
use crate::ffi::{self, Randomness, SignRequest};
use crate::params::{ByteArray, ParameterSet, PreHash, SignOptions};

/// Generates the eight signing methods (hedged / deterministic, pure /
/// pre-hash, with / without context) and `sign_with_options` on top of
/// `self.sign_request`.
macro_rules! signing_methods {
    () => {
        /// Signs `message` (hedged: fresh randomness per signature, the FIPS 205 default).
        pub fn sign(&self, message: &[u8]) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions::default(), message, &[])
        }
        /// Signs `message` under `context` (at most 255 bytes), hedged.
        pub fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions::default(), message, context)
        }
        /// Signs `message` deterministically: the same key and message always
        /// give the same signature. Prefer [`Self::sign`] unless you need that.
        pub fn sign_deterministic(&self, message: &[u8]) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions { deterministic: true, ..Default::default() }, message, &[])
        }
        /// Deterministic signing under `context` (at most 255 bytes).
        pub fn sign_deterministic_with_context(&self, message: &[u8], context: &[u8]) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions { deterministic: true, ..Default::default() }, message, context)
        }
        /// HashSLH-DSA, hedged: the library hashes `message` with `prehash` and
        /// signs the digest. Verify with `verify_prehash` and the same function.
        pub fn sign_prehash(&self, message: &[u8], prehash: PreHash) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions { prehash: Some(prehash), ..Default::default() }, message, &[])
        }
        /// HashSLH-DSA under `context` (at most 255 bytes), hedged.
        pub fn sign_prehash_with_context(&self, message: &[u8], prehash: PreHash, context: &[u8]) -> Result<Signature<P>, Error> {
            self.sign_request(crate::SignOptions { prehash: Some(prehash), ..Default::default() }, message, context)
        }
        /// HashSLH-DSA, deterministic.
        pub fn sign_prehash_deterministic(&self, message: &[u8], prehash: PreHash) -> Result<Signature<P>, Error> {
            self.sign_request(
                crate::SignOptions { deterministic: true, prehash: Some(prehash), ..Default::default() },
                message,
                &[],
            )
        }
        /// HashSLH-DSA, deterministic, under `context` (at most 255 bytes).
        pub fn sign_prehash_deterministic_with_context(
            &self,
            message: &[u8],
            prehash: PreHash,
            context: &[u8],
        ) -> Result<Signature<P>, Error> {
            self.sign_request(
                crate::SignOptions { deterministic: true, prehash: Some(prehash), ..Default::default() },
                message,
                context,
            )
        }
        /// Signs `message` under `context` (at most 255 bytes) with explicit
        /// `options`. The only way to sign unhardened
        /// (`Hardening::Unhardened`): same bytes, no fault self-checks.
        pub fn sign_with_options(
            &self,
            message: &[u8],
            context: &[u8],
            options: crate::SignOptions,
        ) -> Result<Signature<P>, Error> {
            self.sign_request(options, message, context)
        }
    };
}
#[allow(unused_imports)]
pub(crate) use signing_methods;

/// Builds the request of one signature for the C ABI.
pub(crate) fn request<'a>(options: SignOptions, message: &'a [u8], context: &'a [u8]) -> SignRequest<'a> {
    let randomness = if options.deterministic { Randomness::Deterministic } else { Randomness::Hedged };
    SignRequest { randomness, hardening: options.hardening, prehash: options.prehash.map(PreHash::abi_value), message, context }
}

/// A public key of parameter set `P`.
pub struct PublicKey<P: ParameterSet> {
    bytes: P::PublicKeyArray,
}

impl<P: ParameterSet> PublicKey<P> {
    /// The public key in `bytes` (PK.seed || PK.root); fails with
    /// [`ErrorKind::BadLength`](crate::ErrorKind::BadLength) unless it has
    /// exactly `P`'s length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut array = P::PublicKeyArray::zeroed();
        if bytes.len() != array.bytes().len() {
            return Err(Error::from_status(fastslhdsa_sys::FASTSLHDSA_ERR_BAD_LENGTH));
        }
        array.bytes_mut().copy_from_slice(bytes);
        Ok(PublicKey { bytes: array })
    }

    pub(crate) fn from_array(bytes: P::PublicKeyArray) -> Self {
        PublicKey { bytes }
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.bytes()
    }

    /// The encoded key as an array.
    pub fn to_bytes(&self) -> P::PublicKeyArray {
        self.bytes
    }

    fn verify_status(&self, prehash: Option<PreHash>, message: &[u8], context: &[u8], signature: &[u8]) -> Result<bool, Error> {
        let status =
            ffi::verify(P::ID.abi_value(), prehash.map(PreHash::abi_value), self.as_bytes(), message, context, signature);
        match status {
            fastslhdsa_sys::FASTSLHDSA_OK => Ok(true),
            fastslhdsa_sys::FASTSLHDSA_ERR_INVALID_SIGNATURE => Ok(false),
            _ => Err(Error::from_status(status)),
        }
    }

    /// Whether `signature` is a valid signature of `message` (empty context).
    pub fn verify(&self, message: &[u8], signature: &Signature<P>) -> bool {
        self.verify_status(None, message, &[], signature.as_bytes()).expect("verification with typed arguments cannot fail")
    }

    /// Whether `signature` is valid for `message` under `context`. Fails only
    /// for a context over 255 bytes.
    pub fn verify_with_context(&self, message: &[u8], context: &[u8], signature: &Signature<P>) -> Result<bool, Error> {
        self.verify_status(None, message, context, signature.as_bytes())
    }

    /// Verifies untrusted signature bytes: `Ok(false)` for a signature of the
    /// wrong length, as for any invalid one. Fails only for a context over 255 bytes.
    pub fn verify_bytes(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<bool, Error> {
        self.verify_status(None, message, context, signature)
    }

    /// Whether `signature` is a valid HashSLH-DSA signature of `message` with
    /// `prehash` (empty context).
    pub fn verify_prehash(&self, message: &[u8], prehash: PreHash, signature: &Signature<P>) -> bool {
        self.verify_status(Some(prehash), message, &[], signature.as_bytes())
            .expect("verification with typed arguments cannot fail")
    }

    /// HashSLH-DSA verification under `context`. Fails only for a context over 255 bytes.
    pub fn verify_prehash_with_context(
        &self,
        message: &[u8],
        prehash: PreHash,
        context: &[u8],
        signature: &Signature<P>,
    ) -> Result<bool, Error> {
        self.verify_status(Some(prehash), message, context, signature.as_bytes())
    }

    /// HashSLH-DSA verification of untrusted signature bytes (`Ok(false)` for a wrong length).
    pub fn verify_prehash_bytes(
        &self,
        message: &[u8],
        prehash: PreHash,
        context: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        self.verify_status(Some(prehash), message, context, signature)
    }
}

impl<P: ParameterSet> Clone for PublicKey<P> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<P: ParameterSet> Copy for PublicKey<P> {}
impl<P: ParameterSet> PartialEq for PublicKey<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<P: ParameterSet> Eq for PublicKey<P> {}
impl<P: ParameterSet> core::hash::Hash for PublicKey<P> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}
impl<P: ParameterSet> AsRef<[u8]> for PublicKey<P> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl<P: ParameterSet> TryFrom<&[u8]> for PublicKey<P> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes)
    }
}
impl<P: ParameterSet> fmt::Debug for PublicKey<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PublicKey<{}>(", P::NAME)?;
        write_hex(formatter, self.as_bytes())?;
        formatter.write_str(")")
    }
}

fn write_hex(formatter: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(formatter, "{byte:02x}"))
}

/// A validated secret key of parameter set `P`.
///
/// Not `Clone`, `Copy`, `Display` or serializable; `Debug` prints
/// `SecretKey<SLH-DSA-...>(redacted)`. Its bytes are zeroized on drop. Export
/// them only on purpose with [`SecretKey::export_bytes`].
pub struct SecretKey<P: ParameterSet> {
    bytes: P::SecretKeyArray,
    public_key: PublicKey<P>,
}

impl<P: ParameterSet> SecretKey<P> {
    /// A fresh key from operating system randomness.
    pub fn generate() -> Result<Self, Error> {
        let mut public_key = P::PublicKeyArray::zeroed();
        let mut key: SecretKey<P> =
            SecretKey { bytes: P::SecretKeyArray::zeroed(), public_key: PublicKey::from_array(public_key) };
        ffi::keygen(P::ID.abi_value(), public_key.bytes_mut(), key.bytes.bytes_mut())?;
        key.public_key = PublicKey::from_array(public_key);
        Ok(key)
    }

    /// The key of `seed` = SK.seed || SK.prf || PK.seed (3n bytes),
    /// deterministic (FIPS 205 slh_keygen_internal). The seed is secret.
    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let mut public_key = P::PublicKeyArray::zeroed();
        let mut key: SecretKey<P> =
            SecretKey { bytes: P::SecretKeyArray::zeroed(), public_key: PublicKey::from_array(public_key) };
        ffi::keygen_from_seed(P::ID.abi_value(), seed, public_key.bytes_mut(), key.bytes.bytes_mut())?;
        key.public_key = PublicKey::from_array(public_key);
        Ok(key)
    }

    /// The secret key in `bytes` (SK.seed || SK.prf || PK.seed || PK.root),
    /// checked by the library: [`BadLength`](crate::ErrorKind::BadLength) for a
    /// wrong length, [`KeyInconsistent`](crate::ErrorKind::KeyInconsistent) if
    /// PK.root does not match.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut public_key = P::PublicKeyArray::zeroed();
        ffi::public_key_from_secret_key(P::ID.abi_value(), bytes, public_key.bytes_mut())?;
        let mut key: SecretKey<P> =
            SecretKey { bytes: P::SecretKeyArray::zeroed(), public_key: PublicKey::from_array(public_key) };
        key.bytes.bytes_mut().copy_from_slice(bytes);
        Ok(key)
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey<P> {
        &self.public_key
    }

    /// A copy of the secret key bytes, zeroized when dropped. Handle with care.
    pub fn export_bytes(&self) -> SecretKeyBytes<P> {
        SecretKeyBytes { bytes: self.bytes, set: PhantomData }
    }

    /// Wipes the key now (the same as dropping it).
    pub fn zeroize(self) {
        drop(self);
    }

    pub(crate) fn secret_bytes(&self) -> &[u8] {
        self.bytes.bytes()
    }

    fn sign_request(&self, options: SignOptions, message: &[u8], context: &[u8]) -> Result<Signature<P>, Error> {
        let mut signature: Signature<P> = Signature::zeroed();
        ffi::sign(P::ID.abi_value(), self.secret_bytes(), request(options, message, context), signature.bytes.bytes_mut())?;
        Ok(signature)
    }

    signing_methods!();
}

impl<P: ParameterSet> Drop for SecretKey<P> {
    fn drop(&mut self) {
        ffi::zeroize(self.bytes.bytes_mut());
    }
}

impl<P: ParameterSet> fmt::Debug for SecretKey<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretKey<{}>(redacted)", P::NAME)
    }
}

/// Exported secret key bytes; zeroized on drop, redacted in `Debug`.
pub struct SecretKeyBytes<P: ParameterSet> {
    bytes: P::SecretKeyArray,
    set: PhantomData<P>,
}

impl<P: ParameterSet> SecretKeyBytes<P> {
    /// The secret key bytes.
    pub fn expose(&self) -> &[u8] {
        self.bytes.bytes()
    }
}

impl<P: ParameterSet> Drop for SecretKeyBytes<P> {
    fn drop(&mut self) {
        ffi::zeroize(self.bytes.bytes_mut());
    }
}

impl<P: ParameterSet> fmt::Debug for SecretKeyBytes<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretKeyBytes<{}>(redacted)", P::NAME)
    }
}

/// A signature of parameter set `P`.
pub struct Signature<P: ParameterSet> {
    bytes: P::SignatureArray,
}

impl<P: ParameterSet> Signature<P> {
    pub(crate) fn zeroed() -> Self {
        Signature { bytes: P::SignatureArray::zeroed() }
    }

    /// The signature in `bytes`; [`BadLength`](crate::ErrorKind::BadLength)
    /// unless it has exactly `P`'s length. To verify untrusted bytes of any
    /// length use [`PublicKey::verify_bytes`], which returns `false` instead.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut signature = Self::zeroed();
        if bytes.len() != signature.bytes.bytes().len() {
            check(fastslhdsa_sys::FASTSLHDSA_ERR_BAD_LENGTH)?;
        }
        signature.bytes.bytes_mut().copy_from_slice(bytes);
        Ok(signature)
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.bytes()
    }

    /// The encoded signature as an array.
    pub fn to_bytes(&self) -> P::SignatureArray {
        self.bytes
    }

    #[cfg(feature = "std")]
    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes.bytes_mut()
    }
}

impl<P: ParameterSet> Clone for Signature<P> {
    fn clone(&self) -> Self {
        Signature { bytes: self.bytes }
    }
}
impl<P: ParameterSet> PartialEq for Signature<P> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<P: ParameterSet> Eq for Signature<P> {}
impl<P: ParameterSet> AsRef<[u8]> for Signature<P> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
impl<P: ParameterSet> TryFrom<&[u8]> for Signature<P> {
    type Error = Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_bytes(bytes)
    }
}
impl<P: ParameterSet> fmt::Debug for Signature<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SHOWN_BYTES: usize = 8;
        write!(formatter, "Signature<{}>({} bytes, ", P::NAME, self.as_bytes().len())?;
        write_hex(formatter, &self.as_bytes()[..SHOWN_BYTES])?;
        formatter.write_str("..)")
    }
}
