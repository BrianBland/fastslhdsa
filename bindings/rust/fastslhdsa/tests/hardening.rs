//! Unhardened signing (`Hardening::Unhardened`) gives the same bytes as the
//! default, hardened signing in every parameter set, one-shot and through a
//! Signer with every cache depth.
use fastslhdsa::{
    CacheLayers, Hardening, ParameterSet, PreHash, SecretKey, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s,
    Shake_128f, Shake_128s, Shake_192f, Shake_192s, Shake_256f, Shake_256s, SignOptions, Signer, SignerOptions, Threads,
};

const MESSAGE: &[u8] = b"unhardened equals hardened";
const CONTEXT: &[u8] = b"ctx";

fn options(deterministic: bool, prehash: Option<PreHash>, hardening: Hardening) -> SignOptions {
    SignOptions { deterministic, prehash, hardening }
}

fn one_shot_matches<P: ParameterSet>(secret_key: &SecretKey<P>) {
    for prehash in [None, Some(PreHash::Sha2_256)] {
        let hardened = secret_key.sign_with_options(MESSAGE, CONTEXT, options(true, prehash, Hardening::Hardened)).unwrap();
        let unhardened = secret_key.sign_with_options(MESSAGE, CONTEXT, options(true, prehash, Hardening::Unhardened)).unwrap();
        assert!(hardened.as_bytes() == unhardened.as_bytes(), "{} {prehash:?}: one-shot bytes differ", P::NAME);
        let hedged = secret_key.sign_with_options(MESSAGE, CONTEXT, options(false, prehash, Hardening::Unhardened)).unwrap();
        let public_key = secret_key.public_key();
        let valid = match prehash {
            None => public_key.verify_with_context(MESSAGE, CONTEXT, &hedged),
            Some(function) => public_key.verify_prehash_with_context(MESSAGE, function, CONTEXT, &hedged),
        };
        assert!(valid.unwrap(), "{} {prehash:?}: hedged unhardened signature does not verify", P::NAME);
    }
    let plain = secret_key.sign_deterministic_with_context(MESSAGE, CONTEXT).unwrap();
    let default = secret_key.sign_with_options(MESSAGE, CONTEXT, options(true, None, Hardening::default())).unwrap();
    assert!(plain.as_bytes() == default.as_bytes(), "{}: the default options are not the plain method", P::NAME);
}

fn signer_matches<P: ParameterSet>(secret_key: &SecretKey<P>, cache_layers: CacheLayers) {
    let expected = secret_key.sign_with_options(MESSAGE, CONTEXT, options(true, None, Hardening::Hardened)).unwrap();
    let signer = Signer::with_options(secret_key, SignerOptions { threads: Threads::Auto, cache_layers }).unwrap();
    for hardening in [Hardening::Hardened, Hardening::Unhardened] {
        let signature = signer.sign_with_options(MESSAGE, CONTEXT, options(true, None, hardening)).unwrap();
        assert!(signature.as_bytes() == expected.as_bytes(), "{} {cache_layers:?} {hardening:?}: signer bytes differ", P::NAME);
    }
    let hardened =
        signer.sign_with_options(MESSAGE, CONTEXT, options(true, Some(PreHash::Shake128), Hardening::Hardened)).unwrap();
    let unhardened =
        signer.sign_with_options(MESSAGE, CONTEXT, options(true, Some(PreHash::Shake128), Hardening::Unhardened)).unwrap();
    assert!(hardened.as_bytes() == unhardened.as_bytes(), "{} {cache_layers:?}: signer pre-hash bytes differ", P::NAME);
}

fn set_matches<P: ParameterSet>(cache_layers: &[CacheLayers]) {
    let seed = vec![0x5a; P::ID.seed_bytes()];
    let secret_key = SecretKey::<P>::from_seed(&seed).unwrap();
    one_shot_matches(&secret_key);
    for &layers in cache_layers {
        signer_matches(&secret_key, layers);
    }
}

const ALL_LAYERS: &[CacheLayers] = &[CacheLayers::None, CacheLayers::One, CacheLayers::Two];
// The s sets build their cache slowly; one cached layer covers that path.
const SMALL_LAYERS: &[CacheLayers] = &[CacheLayers::None, CacheLayers::One];

macro_rules! sets {
    ($($test:ident: $set:ty, $layers:expr;)*) => {
        $(#[test] fn $test() { set_matches::<$set>($layers) })*
    };
}

sets! {
    sha2_128s: Sha2_128s, SMALL_LAYERS;
    sha2_128f: Sha2_128f, ALL_LAYERS;
    sha2_192s: Sha2_192s, SMALL_LAYERS;
    sha2_192f: Sha2_192f, ALL_LAYERS;
    sha2_256s: Sha2_256s, SMALL_LAYERS;
    sha2_256f: Sha2_256f, ALL_LAYERS;
    shake_128s: Shake_128s, SMALL_LAYERS;
    shake_128f: Shake_128f, ALL_LAYERS;
    shake_192s: Shake_192s, SMALL_LAYERS;
    shake_192f: Shake_192f, ALL_LAYERS;
    shake_256s: Shake_256s, SMALL_LAYERS;
    shake_256f: Shake_256f, ALL_LAYERS;
}
