//! The twelve SLH-DSA parameter sets of FIPS 205 table 2, as zero-sized marker
//! types (compile-time sizes) and as a runtime enum.

use core::fmt::Debug;
use core::hash::Hash;

mod sealed {
    pub trait Sealed {}
}

/// A fixed-size byte array: `[u8; N]` for the sizes of a parameter set.
pub trait ByteArray: sealed::Sealed + AsRef<[u8]> + AsMut<[u8]> + Copy + Eq + Hash + Send + Sync + Debug + 'static {
    /// Length in bytes.
    const LEN: usize;
    /// An array of zeros.
    fn zeroed() -> Self;
    /// The bytes.
    fn bytes(&self) -> &[u8];
    /// The bytes, writable.
    fn bytes_mut(&mut self) -> &mut [u8];
}

impl<const N: usize> sealed::Sealed for [u8; N] {}

impl<const N: usize> ByteArray for [u8; N] {
    const LEN: usize = N;
    fn zeroed() -> Self {
        [0; N]
    }
    fn bytes(&self) -> &[u8] {
        self
    }
    fn bytes_mut(&mut self) -> &mut [u8] {
        self
    }
}

/// An SLH-DSA parameter set. Implemented only by the twelve marker types of
/// this module (`Sha2_128s` and so on); sizes are compile-time constants, so a
/// key of one set cannot be used with another.
pub trait ParameterSet: sealed::Sealed + Copy + Clone + Debug + Default + Eq + Hash + Send + Sync + 'static {
    /// The runtime identifier of the set.
    const ID: ParameterSetId;
    /// The FIPS 205 name, such as `"SLH-DSA-SHA2-128s"`.
    const NAME: &'static str;
    /// Public key bytes (2n): PK.seed || PK.root.
    type PublicKeyArray: ByteArray;
    /// Secret key bytes (4n): SK.seed || SK.prf || PK.seed || PK.root.
    type SecretKeyArray: ByteArray;
    /// Key generation seed bytes (3n): SK.seed || SK.prf || PK.seed.
    type SeedArray: ByteArray;
    /// Signature bytes.
    type SignatureArray: ByteArray;
}

macro_rules! parameter_sets {
    ($($(#[$doc:meta])* $marker:ident = $id:literal, $name:literal, $pk:literal, $sk:literal, $seed:literal, $sig:literal;)*) => {
        /// Runtime identifier of a parameter set, with its name and sizes. The
        /// discriminants are the C ABI's `FASTSLHDSA_*` values.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(i32)]
        #[non_exhaustive]
        #[allow(non_camel_case_types)]
        pub enum ParameterSetId {
            $($(#[$doc])* $marker = $id,)*
        }

        impl ParameterSetId {
            /// All twelve parameter sets, in the order of FIPS 205 table 2.
            pub const ALL: [ParameterSetId; 12] = [$(ParameterSetId::$marker),*];

            /// The FIPS 205 name, such as `"SLH-DSA-SHA2-128s"`.
            pub const fn name(self) -> &'static str {
                match self { $(ParameterSetId::$marker => $name,)* }
            }
            /// Public key length in bytes.
            pub const fn public_key_bytes(self) -> usize {
                match self { $(ParameterSetId::$marker => $pk,)* }
            }
            /// Secret key length in bytes.
            pub const fn secret_key_bytes(self) -> usize {
                match self { $(ParameterSetId::$marker => $sk,)* }
            }
            /// Key generation seed length in bytes.
            pub const fn seed_bytes(self) -> usize {
                match self { $(ParameterSetId::$marker => $seed,)* }
            }
            /// Signature length in bytes.
            pub const fn signature_bytes(self) -> usize {
                match self { $(ParameterSetId::$marker => $sig,)* }
            }
            /// The set with exactly this FIPS 205 name.
            pub fn from_name(name: &str) -> Option<ParameterSetId> {
                Self::ALL.into_iter().find(|set| set.name() == name)
            }
            pub(crate) const fn abi_value(self) -> i32 {
                self as i32
            }
        }

        impl core::fmt::Display for ParameterSetId {
            fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str(self.name())
            }
        }

        $(
            $(#[$doc])*
            #[allow(non_camel_case_types)]
            #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
            pub struct $marker;

            impl sealed::Sealed for $marker {}

            impl ParameterSet for $marker {
                const ID: ParameterSetId = ParameterSetId::$marker;
                const NAME: &'static str = $name;
                type PublicKeyArray = [u8; $pk];
                type SecretKeyArray = [u8; $sk];
                type SeedArray = [u8; $seed];
                type SignatureArray = [u8; $sig];
            }
        )*
    };
}

parameter_sets! {
    /// SLH-DSA-SHA2-128s: small signatures, NIST category 1. The default.
    Sha2_128s = 1, "SLH-DSA-SHA2-128s", 32, 64, 48, 7856;
    /// SLH-DSA-SHA2-128f: fast signing, NIST category 1.
    Sha2_128f = 2, "SLH-DSA-SHA2-128f", 32, 64, 48, 17088;
    /// SLH-DSA-SHA2-192s: small signatures, NIST category 3.
    Sha2_192s = 3, "SLH-DSA-SHA2-192s", 48, 96, 72, 16224;
    /// SLH-DSA-SHA2-192f: fast signing, NIST category 3.
    Sha2_192f = 4, "SLH-DSA-SHA2-192f", 48, 96, 72, 35664;
    /// SLH-DSA-SHA2-256s: small signatures, NIST category 5.
    Sha2_256s = 5, "SLH-DSA-SHA2-256s", 64, 128, 96, 29792;
    /// SLH-DSA-SHA2-256f: fast signing, NIST category 5.
    Sha2_256f = 6, "SLH-DSA-SHA2-256f", 64, 128, 96, 49856;
    /// SLH-DSA-SHAKE-128s: small signatures, NIST category 1.
    Shake_128s = 7, "SLH-DSA-SHAKE-128s", 32, 64, 48, 7856;
    /// SLH-DSA-SHAKE-128f: fast signing, NIST category 1.
    Shake_128f = 8, "SLH-DSA-SHAKE-128f", 32, 64, 48, 17088;
    /// SLH-DSA-SHAKE-192s: small signatures, NIST category 3.
    Shake_192s = 9, "SLH-DSA-SHAKE-192s", 48, 96, 72, 16224;
    /// SLH-DSA-SHAKE-192f: fast signing, NIST category 3.
    Shake_192f = 10, "SLH-DSA-SHAKE-192f", 48, 96, 72, 35664;
    /// SLH-DSA-SHAKE-256s: small signatures, NIST category 5.
    Shake_256s = 11, "SLH-DSA-SHAKE-256s", 64, 128, 96, 29792;
    /// SLH-DSA-SHAKE-256f: fast signing, NIST category 5.
    Shake_256f = 12, "SLH-DSA-SHAKE-256f", 64, 128, 96, 49856;
}

/// The documented default parameter set, SLH-DSA-SHA2-128s.
pub type DefaultParameterSet = Sha2_128s;

/// Whether signing runs the library's fault self-checks (docs/HARDENING.md of
/// the repository). [`Hardening::Hardened`] is the default and the only mode
/// the plain signing methods use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Hardening {
    /// Every signature is checked before release (twin roots and a final
    /// verification); a fault returns [`crate::ErrorKind::FaultDetected`].
    #[default]
    Hardened,
    /// No self-checks: faster, but a fault during signing can release a
    /// signature that leaks key material. Opt in only where that risk is
    /// handled outside the library. Output bytes equal the hardened mode's.
    Unhardened,
}

/// Options of the `sign_with_options` methods; the default is hedged, pure
/// (no pre-hash) and hardened, exactly like `sign_with_context`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct SignOptions {
    /// opt_rand = PK.seed instead of fresh randomness (see `sign_deterministic`).
    pub deterministic: bool,
    /// HashSLH-DSA with this function instead of pure signing.
    pub prehash: Option<PreHash>,
    /// Whether the signature is self-checked.
    pub hardening: Hardening,
}

/// The hash function of pre-hash signing (HashSLH-DSA, FIPS 205 section 10.2).
/// The discriminants are the C ABI's `FASTSLHDSA_PREHASH_*` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
#[non_exhaustive]
pub enum PreHash {
    /// SHA-256.
    Sha2_256 = 1,
    /// SHA-384.
    Sha2_384 = 2,
    /// SHA-512.
    Sha2_512 = 3,
    /// SHA-224.
    Sha2_224 = 4,
    /// SHA-512/224.
    Sha2_512_224 = 5,
    /// SHA-512/256.
    Sha2_512_256 = 6,
    /// SHA3-224.
    Sha3_224 = 7,
    /// SHA3-256.
    Sha3_256 = 8,
    /// SHA3-384.
    Sha3_384 = 9,
    /// SHA3-512.
    Sha3_512 = 10,
    /// SHAKE128 (256-bit output).
    Shake128 = 11,
    /// SHAKE256 (512-bit output).
    Shake256 = 12,
}

impl PreHash {
    /// All twelve functions.
    pub const ALL: [PreHash; 12] = [
        PreHash::Sha2_256,
        PreHash::Sha2_384,
        PreHash::Sha2_512,
        PreHash::Sha2_224,
        PreHash::Sha2_512_224,
        PreHash::Sha2_512_256,
        PreHash::Sha3_224,
        PreHash::Sha3_256,
        PreHash::Sha3_384,
        PreHash::Sha3_512,
        PreHash::Shake128,
        PreHash::Shake256,
    ];

    /// The name NIST ACVP uses, such as `"SHA2-256"` or `"SHAKE-128"`.
    pub const fn name(self) -> &'static str {
        match self {
            PreHash::Sha2_256 => "SHA2-256",
            PreHash::Sha2_384 => "SHA2-384",
            PreHash::Sha2_512 => "SHA2-512",
            PreHash::Sha2_224 => "SHA2-224",
            PreHash::Sha2_512_224 => "SHA2-512/224",
            PreHash::Sha2_512_256 => "SHA2-512/256",
            PreHash::Sha3_224 => "SHA3-224",
            PreHash::Sha3_256 => "SHA3-256",
            PreHash::Sha3_384 => "SHA3-384",
            PreHash::Sha3_512 => "SHA3-512",
            PreHash::Shake128 => "SHAKE-128",
            PreHash::Shake256 => "SHAKE-256",
        }
    }

    /// The function with exactly this ACVP name.
    pub fn from_name(name: &str) -> Option<PreHash> {
        Self::ALL.into_iter().find(|function| function.name() == name)
    }

    pub(crate) const fn abi_value(self) -> i32 {
        self as i32
    }
}
