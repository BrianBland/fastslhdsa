// fips205 crate: try_sign(message, ctx, hedged = true); keygen from OS randomness.
#[path = "../../common.rs"]
mod common;
use common::*;
use fips205::slh_dsa_sha2_128s as set;
use fips205::traits::{Signer, Verifier};

fn main() {
    let (keygen_runs, sign_runs, verify_runs) =
        (runs_from_env("KEYGEN_RUNS"), runs_from_env("SIGN_RUNS"), runs_from_env("VERIFY_RUNS"));
    let message = message();
    let _ = set::try_keygen().expect("keygen");
    let (keygen, _) = time_runs(keygen_runs, || set::try_keygen().expect("keygen"));
    let (public_key, secret_key) = set::try_keygen().expect("keygen");
    let sign = || secret_key.try_sign(&message, &[], true).expect("sign");
    let _ = sign();
    let (sign_samples, signature) = time_runs(sign_runs, sign);
    let mut verify_ok = public_key.verify(&message, &signature, &[]);
    let (verify, _) = time_runs(verify_runs, || {
        verify_ok &= public_key.verify(&message, &signature, &[]);
    });
    let mut tampered = signature;
    tampered[100] ^= 1;
    let tamper_rejected = !public_key.verify(&message, &tampered, &[]);
    report(&keygen, &sign_samples, &verify, verify_ok, tamper_rejected);
}
