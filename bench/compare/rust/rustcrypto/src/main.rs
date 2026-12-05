// RustCrypto slh-dsa: try_sign_with_context with a fresh opt_rand (hedged).
#[path = "../../common.rs"]
mod common;
use common::*;
use signature::Verifier;
use slh_dsa::{Sha2_128s, SigningKey};

const SEED_PART_BYTES: usize = 16;

fn keygen() -> SigningKey<Sha2_128s> {
    SigningKey::<Sha2_128s>::slh_keygen_internal(
        &random_bytes::<SEED_PART_BYTES>(),
        &random_bytes::<SEED_PART_BYTES>(),
        &random_bytes::<SEED_PART_BYTES>(),
    )
}

fn main() {
    let (keygen_runs, sign_runs, verify_runs) =
        (runs_from_env("KEYGEN_RUNS"), runs_from_env("SIGN_RUNS"), runs_from_env("VERIFY_RUNS"));
    let message = message();
    let _ = keygen();
    let (keygen_samples, _) = time_runs(keygen_runs, keygen);
    let signing_key = keygen();
    let verifying_key = signing_key.as_ref().clone();
    let sign = || {
        let opt_rand = random_bytes::<SEED_PART_BYTES>();
        signing_key.try_sign_with_context(&message, &[], Some(&opt_rand)).expect("sign")
    };
    let _ = sign();
    let (sign_samples, signature) = time_runs(sign_runs, sign);
    assert_eq!(signature.to_bytes().len(), 7856);
    let mut verify_ok = verifying_key.verify(&message, &signature).is_ok();
    let (verify, _) = time_runs(verify_runs, || {
        verify_ok &= verifying_key.verify(&message, &signature).is_ok();
    });
    let mut other_message = message;
    other_message[0] ^= 1;
    let tamper_rejected = verifying_key.verify(&other_message, &signature).is_err();
    report(&keygen_samples, &sign_samples, &verify, verify_ok, tamper_rejected);
}
