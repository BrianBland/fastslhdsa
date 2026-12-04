//! Key generation, one-shot and Signer signing, and verification.
//! Run with `cargo run --release --example quickstart`.
use fastslhdsa::{PreHash, SecretKey, Sha2_128s, Signer};

fn main() -> Result<(), fastslhdsa::Error> {
    let secret_key = SecretKey::<Sha2_128s>::generate()?;
    let public_key = *secret_key.public_key();

    let signature = secret_key.sign(b"hello")?;
    assert!(public_key.verify(b"hello", &signature));
    assert!(!public_key.verify(b"hullo", &signature));

    let signature = secret_key.sign_with_context(b"hello", b"my-app v1")?;
    assert!(public_key.verify_with_context(b"hello", b"my-app v1", &signature)?);

    let signer = Signer::new(&secret_key)?;
    for message in [&b"one"[..], b"two", b"three"] {
        let signature = signer.sign(message)?;
        assert!(public_key.verify(message, &signature));
    }
    let signature = signer.sign_prehash(b"a long document", PreHash::Sha2_256)?;
    assert!(public_key.verify_prehash(b"a long document", PreHash::Sha2_256, &signature));
    signer.close()?;

    println!("{} signatures of {} bytes verify; key {:?}", 5, signature.as_bytes().len(), secret_key);
    println!("library {} on the {} code path", fastslhdsa::library_version(), fastslhdsa::cpu_variant());
    Ok(())
}
