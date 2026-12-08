//! Round trips for all twelve sets, every misuse case the types do not
//! already rule out at compile time (those are compile_fail doctests in
//! lib.rs), and cross-checks against the C ABI called directly.
use fastslhdsa::*;
use fastslhdsa_sys as sys;

const CONTEXT_BYTES_MAX: usize = 255;

fn round_trip<P: ParameterSet>() {
    let id = P::ID;
    assert_eq!(library_sizes(id), [id.public_key_bytes(), id.secret_key_bytes(), id.seed_bytes(), id.signature_bytes()]);
    assert_eq!(<P::SignatureArray as ByteArray>::LEN, id.signature_bytes());
    assert_eq!(<P::PublicKeyArray as ByteArray>::LEN, id.public_key_bytes());
    assert_eq!(<P::SecretKeyArray as ByteArray>::LEN, id.secret_key_bytes());
    assert_eq!(<P::SeedArray as ByteArray>::LEN, id.seed_bytes());
    assert_eq!(ParameterSetId::from_name(P::NAME), Some(id));
    let (public_key, secret_key) = keygen::<P>().unwrap();
    let signature = sign(&secret_key, b"round trip").unwrap();
    assert!(verify(&public_key, b"round trip", &signature));
    assert!(!verify(&public_key, b"round trip!", &signature));
    let signature = secret_key.sign_prehash_with_context(b"round trip", PreHash::Shake256, b"ctx").unwrap();
    assert!(public_key.verify_prehash_with_context(b"round trip", PreHash::Shake256, b"ctx", &signature).unwrap());
    let signer =
        Signer::with_options(&secret_key, SignerOptions { threads: Threads::ONE, cache_layers: CacheLayers::None }).unwrap();
    let signature = signer.sign_deterministic(b"round trip").unwrap();
    assert_eq!(signature, secret_key.sign_deterministic(b"round trip").unwrap());
    assert!(verify(&public_key, b"round trip", &signature));
    signer.close().unwrap();
}

macro_rules! round_trips {
    ($($name:ident: $set:ty;)*) => {$(
        #[test]
        fn $name() { round_trip::<$set>() }
    )*};
}

round_trips! {
    round_trip_sha2_128s: Sha2_128s;
    round_trip_sha2_128f: Sha2_128f;
    round_trip_sha2_192s: Sha2_192s;
    round_trip_sha2_192f: Sha2_192f;
    round_trip_sha2_256s: Sha2_256s;
    round_trip_sha2_256f: Sha2_256f;
    round_trip_shake_128s: Shake_128s;
    round_trip_shake_128f: Shake_128f;
    round_trip_shake_192s: Shake_192s;
    round_trip_shake_192f: Shake_192f;
    round_trip_shake_256s: Shake_256s;
    round_trip_shake_256f: Shake_256f;
}

type Set = Sha2_128s;

fn key() -> SecretKey<Set> {
    SecretKey::<Set>::generate().unwrap()
}

#[test]
fn wrong_lengths_are_typed_errors() {
    let secret_key = key();
    let exported = secret_key.export_bytes();
    for length in [0, 31, 33, 64] {
        assert_eq!(PublicKey::<Set>::from_bytes(&vec![0; length]).unwrap_err().kind(), ErrorKind::BadLength, "{length}");
    }
    for length in [0, 32, 63, 65, 128] {
        assert_eq!(
            SecretKey::<Set>::from_bytes(&exported.expose().repeat(2)[..length]).unwrap_err().kind(),
            ErrorKind::BadLength
        );
    }
    for length in [0, 47, 49] {
        assert_eq!(SecretKey::<Set>::from_seed(&vec![7; length]).unwrap_err().kind(), ErrorKind::BadLength);
    }
    let signature = secret_key.sign(b"m").unwrap();
    let bytes = signature.as_bytes();
    assert_eq!(Signature::<Set>::from_bytes(&bytes[1..]).unwrap_err().kind(), ErrorKind::BadLength);
    assert_eq!(Signature::<Set>::from_bytes(&[bytes, &[0]].concat()).unwrap_err().kind(), ErrorKind::BadLength);
    let error = PublicKey::<Set>::from_bytes(&[]).unwrap_err();
    assert_eq!(error.status(), sys::FASTSLHDSA_ERR_BAD_LENGTH);
    assert!(error.to_string().contains(error.message()));
}

#[test]
fn wrong_length_signature_bytes_verify_false() {
    let secret_key = key();
    let public_key = secret_key.public_key();
    let signature = secret_key.sign(b"m").unwrap();
    let bytes = signature.as_bytes();
    assert!(public_key.verify_bytes(b"m", b"", bytes).unwrap());
    assert!(!public_key.verify_bytes(b"m", b"", &bytes[..bytes.len() - 1]).unwrap());
    assert!(!public_key.verify_bytes(b"m", b"", &[bytes, &[0]].concat()).unwrap());
    assert!(!public_key.verify_bytes(b"m", b"", &[]).unwrap());
}

#[test]
fn inconsistent_secret_key_is_rejected() {
    let exported = key().export_bytes();
    let mut bytes = exported.expose().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1; // PK.root no longer matches.
    assert_eq!(SecretKey::<Set>::from_bytes(&bytes).unwrap_err().kind(), ErrorKind::KeyInconsistent);
    bytes[last] ^= 1;
    bytes[0] ^= 1; // SK.seed no longer matches PK.root.
    assert_eq!(SecretKey::<Set>::from_bytes(&bytes).unwrap_err().kind(), ErrorKind::KeyInconsistent);
}

#[test]
fn over_long_context_raises_everywhere() {
    let secret_key = key();
    let public_key = secret_key.public_key();
    let longest = [1u8; CONTEXT_BYTES_MAX];
    let too_long = [1u8; CONTEXT_BYTES_MAX + 1];
    let signature = secret_key.sign_with_context(b"m", &longest).unwrap();
    assert!(public_key.verify_with_context(b"m", &longest, &signature).unwrap());
    assert_eq!(secret_key.sign_with_context(b"m", &too_long).unwrap_err().kind(), ErrorKind::ContextTooLong);
    assert_eq!(secret_key.sign_deterministic_with_context(b"m", &too_long).unwrap_err().kind(), ErrorKind::ContextTooLong);
    assert_eq!(
        secret_key.sign_prehash_with_context(b"m", PreHash::Sha2_256, &too_long).unwrap_err().kind(),
        ErrorKind::ContextTooLong
    );
    assert_eq!(public_key.verify_with_context(b"m", &too_long, &signature).unwrap_err().kind(), ErrorKind::ContextTooLong);
    assert_eq!(public_key.verify_bytes(b"m", &too_long, signature.as_bytes()).unwrap_err().kind(), ErrorKind::ContextTooLong);
    assert_eq!(
        public_key.verify_prehash_with_context(b"m", PreHash::Sha2_256, &too_long, &signature).unwrap_err().kind(),
        ErrorKind::ContextTooLong
    );
    let signer =
        Signer::with_options(&secret_key, SignerOptions { threads: Threads::ONE, cache_layers: CacheLayers::None }).unwrap();
    assert_eq!(signer.sign_with_context(b"m", &too_long).unwrap_err().kind(), ErrorKind::ContextTooLong);
}

#[test]
fn tampering_fails_verification() {
    let secret_key = key();
    let public_key = secret_key.public_key();
    let signature = secret_key.sign_with_context(b"message", b"context").unwrap();
    assert!(public_key.verify_with_context(b"message", b"context", &signature).unwrap());
    assert!(!public_key.verify_with_context(b"messagf", b"context", &signature).unwrap());
    assert!(!public_key.verify_with_context(b"message", b"contexu", &signature).unwrap());
    assert!(!public_key.verify_with_context(b"message", b"", &signature).unwrap());
    assert!(!public_key.verify(b"message", &signature));
    for index in [0, 16, 3000, signature.as_bytes().len() - 1] {
        let mut bytes = signature.as_bytes().to_vec();
        bytes[index] ^= 0x80;
        let tampered = Signature::<Set>::from_bytes(&bytes).unwrap();
        assert!(!public_key.verify_with_context(b"message", b"context", &tampered).unwrap(), "byte {index}");
    }
    let other = key();
    assert!(!other.public_key().verify_with_context(b"message", b"context", &signature).unwrap());
    let prehashed = secret_key.sign_prehash(b"message", PreHash::Sha2_256).unwrap();
    assert!(public_key.verify_prehash(b"message", PreHash::Sha2_256, &prehashed));
    assert!(!public_key.verify_prehash(b"message", PreHash::Sha2_512, &prehashed));
    assert!(!public_key.verify(b"message", &prehashed), "a pre-hash signature is not a pure one");
}

#[test]
fn hedged_signatures_differ_and_verify_deterministic_ones_repeat() {
    let secret_key = key();
    let public_key = secret_key.public_key();
    let first = secret_key.sign(b"m").unwrap();
    let second = secret_key.sign(b"m").unwrap();
    assert_ne!(first, second);
    assert!(public_key.verify(b"m", &first) && public_key.verify(b"m", &second));
    assert_eq!(secret_key.sign_deterministic(b"m").unwrap(), secret_key.sign_deterministic(b"m").unwrap());
    let signer = Signer::new(&secret_key).unwrap();
    let (third, fourth) = (signer.sign(b"m").unwrap(), signer.sign(b"m").unwrap());
    assert_ne!(third, fourth);
    assert!(public_key.verify(b"m", &third) && public_key.verify(b"m", &fourth));
    assert_eq!(signer.sign_deterministic(b"m").unwrap(), secret_key.sign_deterministic(b"m").unwrap());
    assert_eq!(
        signer.sign_prehash_deterministic(b"m", PreHash::Sha3_256).unwrap(),
        secret_key.sign_prehash_deterministic(b"m", PreHash::Sha3_256).unwrap()
    );
}

#[test]
fn secrets_are_redacted() {
    let secret_key = key();
    let exported = secret_key.export_bytes();
    let hex: String = exported.expose().iter().map(|byte| format!("{byte:02x}")).collect();
    let signer =
        Signer::with_options(&secret_key, SignerOptions { threads: Threads::ONE, cache_layers: CacheLayers::None }).unwrap();
    for text in [format!("{secret_key:?}"), format!("{secret_key:#?}"), format!("{exported:?}"), format!("{signer:?}")] {
        assert!(text.contains("redacted"), "{text}");
        assert!(!text.contains(&hex[..16]) && !text.contains(&hex[..16].to_uppercase()), "{text}");
    }
    assert!(format!("{:?}", secret_key.public_key()).contains(&hex[hex.len() - 64..]), "the public key is printable");
}

#[test]
fn signer_is_safe_to_share_between_threads() {
    let secret_key = key();
    let public_key = *secret_key.public_key();
    let signer = Signer::with_options(
        &secret_key,
        SignerOptions { threads: Threads::Count(2.try_into().unwrap()), cache_layers: CacheLayers::Two },
    )
    .unwrap();
    const THREADS: usize = 4;
    const SIGNATURES_PER_THREAD: usize = 3;
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let signer = &signer;
            scope.spawn(move || {
                for index in 0..SIGNATURES_PER_THREAD {
                    let message = format!("thread {thread} message {index}");
                    let signature = signer.sign(message.as_bytes()).expect("serialised calls never see BUSY");
                    assert!(public_key.verify(message.as_bytes(), &signature));
                }
            });
        }
    });
    let moved = std::thread::spawn(move || signer.sign(b"moved").map(|signature| (signature, signer))).join().unwrap().unwrap();
    assert!(public_key.verify(b"moved", &moved.0));
}

#[test]
fn signer_options_are_checked_by_the_library() {
    let secret_key = key();
    let too_many = Threads::Count((sys::FASTSLHDSA_THREADS_MAX + 1).try_into().unwrap());
    let error =
        Signer::with_options(&secret_key, SignerOptions { threads: too_many, cache_layers: CacheLayers::None }).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BadThreadCount);
    let most = Threads::Count(sys::FASTSLHDSA_THREADS_MAX.try_into().unwrap());
    let signer = Signer::with_options(&secret_key, SignerOptions { threads: most, cache_layers: CacheLayers::None }).unwrap();
    assert!(secret_key.public_key().verify(b"m", &signer.sign(b"m").unwrap()));
    drop(signer); // Drop destroys like close.
}

#[test]
fn errors_are_std_errors_with_the_library_status_string() {
    fn takes_std_error(_: &dyn std::error::Error) {}
    let error = Signature::<Set>::from_bytes(&[]).unwrap_err();
    takes_std_error(&error);
    // SAFETY: integer in, static string out.
    let message = unsafe { std::ffi::CStr::from_ptr(sys::fastslhdsa_status_string(sys::FASTSLHDSA_ERR_BAD_LENGTH)) };
    assert_eq!(error.message(), message.to_str().unwrap());
    assert!(format!("{error:?}").contains("BadLength"));
}

#[test]
fn library_metadata() {
    check_abi().unwrap();
    assert_eq!(ABI_VERSION, sys::FASTSLHDSA_ABI_VERSION);
    assert!(!library_version().is_empty());
    assert!(
        ["avx512_sha", "avx512", "sha_ni", "avx2", "sha3", "sha2", "portable", "target"].contains(&cpu_variant()),
        "{}",
        cpu_variant()
    );
    assert_eq!(ParameterSetId::ALL.len(), 12);
    for (index, set) in ParameterSetId::ALL.into_iter().enumerate() {
        // SAFETY: integer in, static string or NULL out.
        let name = unsafe { std::ffi::CStr::from_ptr(sys::fastslhdsa_param_name(index as i32 + 1)) };
        assert_eq!(set.name(), name.to_str().unwrap());
    }
    for function in PreHash::ALL {
        assert_eq!(PreHash::from_name(function.name()), Some(function));
    }
}

/// A signature of the binding verifies with the C ABI called directly, and
/// one of the C ABI with the binding; deterministic bytes agree.
#[test]
fn cross_check_with_the_c_library() {
    let secret_key = key();
    let public_key = *secret_key.public_key();
    let exported = secret_key.export_bytes();
    let (message, context) = (b"cross check", b"ctx");
    let signature = secret_key.sign_with_context(message, context).unwrap();
    // SAFETY: valid buffers of the stated lengths.
    let status = unsafe {
        sys::fastslhdsa_verify(
            sys::FASTSLHDSA_SHA2_128S,
            public_key.as_bytes().as_ptr(),
            public_key.as_bytes().len(),
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context.len(),
            signature.as_bytes().as_ptr(),
            signature.as_bytes().len(),
        )
    };
    assert_eq!(status, sys::FASTSLHDSA_OK);
    let mut c_signature = vec![0u8; sys::FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
    let mut length = 0usize;
    // SAFETY: valid buffers of the stated lengths.
    let status = unsafe {
        sys::fastslhdsa_sign_deterministic(
            sys::FASTSLHDSA_SHA2_128S,
            exported.expose().as_ptr(),
            exported.expose().len(),
            message.as_ptr(),
            message.len(),
            context.as_ptr(),
            context.len(),
            c_signature.as_mut_ptr(),
            c_signature.len(),
            &mut length,
        )
    };
    assert_eq!(status, sys::FASTSLHDSA_OK);
    assert_eq!(length, c_signature.len());
    let parsed = Signature::<Set>::from_bytes(&c_signature).unwrap();
    assert!(public_key.verify_with_context(message, context, &parsed).unwrap());
    assert_eq!(parsed, secret_key.sign_deterministic_with_context(message, context).unwrap());
}
