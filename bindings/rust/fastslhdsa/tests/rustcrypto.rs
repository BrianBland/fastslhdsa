//! The RustCrypto `signature` traits (feature `signature`).
use fastslhdsa::signature::{Keypair, SignatureEncoding, Verifier};
use fastslhdsa::{SecretKey, Sha2_128f, Signature, Signer};

fn sign_and_verify<S, V>(signer: &S, message: &[u8]) -> bool
where
    S: fastslhdsa::signature::Signer<Signature<Sha2_128f>> + Keypair<VerifyingKey = V>,
    V: Verifier<Signature<Sha2_128f>>,
{
    let signature = signer.try_sign(message).unwrap();
    signer.verifying_key().verify(message, &signature).is_ok() && signer.verifying_key().verify(b"other", &signature).is_err()
}

#[test]
fn secret_key_and_signer_drop_into_generic_code() {
    let secret_key = SecretKey::<Sha2_128f>::generate().unwrap();
    assert!(sign_and_verify(&secret_key, b"generic"));
    let signer = Signer::new(&secret_key).unwrap();
    assert!(sign_and_verify(&signer, b"generic"));
    let signature = fastslhdsa::signature::Signer::sign(&signer, b"encoded");
    let encoded = signature.to_vec();
    assert_eq!(signature.encoded_len(), encoded.len());
    let decoded = Signature::<Sha2_128f>::try_from(&encoded[..]).unwrap();
    assert!(Verifier::verify(&secret_key.verifying_key(), b"encoded", &decoded).is_ok());
}
