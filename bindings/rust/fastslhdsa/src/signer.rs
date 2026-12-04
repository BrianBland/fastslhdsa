//! A reusable signer: a validated key, worker threads and a verified cache.

use core::fmt;
use core::marker::PhantomData;
use core::num::NonZeroU32;
use std::sync::Mutex;

use crate::error::Error;
use crate::ffi::{self, Randomness};
use crate::keys::{request, signing_methods, PublicKey, SecretKey, Signature};
use crate::params::{ByteArray, ParameterSet, PreHash};

/// Threads a signer runs, the calling thread included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Threads {
    /// min(logical CPUs, 8).
    #[default]
    Auto,
    /// Exactly this many (1 = no worker threads; at most 16).
    Count(NonZeroU32),
}

impl Threads {
    /// No worker threads: signing runs on the calling thread only.
    pub const ONE: Threads = Threads::Count(NonZeroU32::MIN);

    fn abi_value(self) -> u32 {
        match self {
            Threads::Auto => 0,
            Threads::Count(count) => count.get(),
        }
    }
}

/// Top hypertree layers a signer caches. More layers cost memory (about
/// 0.5-1.3 MiB for the s sets at two) and a slower `Signer::new`, and give
/// faster signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum CacheLayers {
    /// No cache.
    None,
    /// The top layer.
    One,
    /// The top two layers: fastest signing.
    #[default]
    Two,
}

impl CacheLayers {
    fn abi_value(self) -> i32 {
        match self {
            CacheLayers::None => 0,
            CacheLayers::One => 1,
            CacheLayers::Two => 2,
        }
    }
}

/// Options of [`Signer::with_options`]; the default is the fastest signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SignerOptions {
    /// Threads to run.
    pub threads: Threads,
    /// Layers to cache.
    pub cache_layers: CacheLayers,
}

/// The fastest way to sign many messages with one key: holds a copy of the
/// validated key, worker threads and a verified cache of the top hypertree
/// layers, all in native memory that is zeroized and freed when the signer is
/// dropped or [closed](Signer::close).
///
/// `Signer` is `Send + Sync`: calls from several threads are serialised by
/// an internal lock (each signature already uses all the signer's threads).
pub struct Signer<P: ParameterSet> {
    memory: ffi::SignerMemory,
    lock: Mutex<()>,
    public_key: PublicKey<P>,
    set: PhantomData<P>,
}

impl<P: ParameterSet> Signer<P> {
    /// A signer of `secret_key` with the default options (automatic threads,
    /// two cached layers).
    pub fn new(secret_key: &SecretKey<P>) -> Result<Self, Error> {
        Self::with_options(secret_key, SignerOptions::default())
    }

    /// A signer of `secret_key` with `options`.
    pub fn with_options(secret_key: &SecretKey<P>, options: SignerOptions) -> Result<Self, Error> {
        let memory = ffi::SignerMemory::new(
            P::ID.abi_value(),
            secret_key.secret_bytes(),
            options.threads.abi_value(),
            options.cache_layers.abi_value(),
        )?;
        let mut public_key = P::PublicKeyArray::zeroed();
        memory.public_key(public_key.bytes_mut())?;
        let public_key = PublicKey::from_array(public_key);
        assert!(public_key == *secret_key.public_key(), "the signer's public key differs from the secret key's");
        Ok(Signer { memory, lock: Mutex::new(()), public_key, set: PhantomData })
    }

    /// The public key of the signer's key.
    pub fn public_key(&self) -> &PublicKey<P> {
        &self.public_key
    }

    /// Stops the threads and zeroizes and frees the native memory now,
    /// reporting a failure (dropping the signer does the same silently).
    pub fn close(mut self) -> Result<(), Error> {
        self.memory.destroy()
    }

    fn sign_request(
        &self,
        randomness: Randomness,
        prehash: Option<PreHash>,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<P>, Error> {
        let mut signature: Signature<P> = Signature::zeroed();
        let guard = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = self.memory.sign(request(randomness, prehash, message, context), signature.bytes_mut());
        drop(guard);
        result.map(|()| signature)
    }

    signing_methods!();
}

impl<P: ParameterSet> fmt::Debug for Signer<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Signer<{}>(public key: {:?}, secret key: redacted)", P::NAME, self.public_key)
    }
}
