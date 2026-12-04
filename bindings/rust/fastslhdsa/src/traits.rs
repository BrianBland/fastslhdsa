//! The RustCrypto `signature` traits (feature `signature`).

use crate::error::Error;
use crate::keys::{PublicKey, SecretKey, Signature};
use crate::params::ParameterSet;

/// A signing failure (fault detected, randomness unavailable) as a
/// `signature::Error`, keeping the source when allocation is available.
fn signature_error(error: Error) -> signature::Error {
    #[cfg(feature = "std")]
    return signature::Error::from_source(error);
    #[cfg(not(feature = "std"))]
    {
        let _ = error;
        signature::Error::new()
    }
}

impl<P: ParameterSet> signature::SignatureEncoding for Signature<P> {
    type Repr = Signature<P>;
}

/// Hedged signing, as [`SecretKey::sign`].
impl<P: ParameterSet> signature::Signer<Signature<P>> for SecretKey<P> {
    fn try_sign(&self, message: &[u8]) -> Result<Signature<P>, signature::Error> {
        self.sign(message).map_err(signature_error)
    }
}

impl<P: ParameterSet> signature::Keypair for SecretKey<P> {
    type VerifyingKey = PublicKey<P>;
    fn verifying_key(&self) -> PublicKey<P> {
        *self.public_key()
    }
}

impl<P: ParameterSet> signature::Verifier<Signature<P>> for PublicKey<P> {
    fn verify(&self, message: &[u8], signature: &Signature<P>) -> Result<(), signature::Error> {
        if PublicKey::verify(self, message, signature) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

#[cfg(feature = "std")]
mod signer {
    use super::*;
    use crate::signer::Signer;

    /// Hedged signing, as [`Signer::sign`].
    impl<P: ParameterSet> signature::Signer<Signature<P>> for Signer<P> {
        fn try_sign(&self, message: &[u8]) -> Result<Signature<P>, signature::Error> {
            self.sign(message).map_err(signature_error)
        }
    }

    impl<P: ParameterSet> signature::Keypair for Signer<P> {
        type VerifyingKey = PublicKey<P>;
        fn verifying_key(&self) -> PublicKey<P> {
            *self.public_key()
        }
    }
}
