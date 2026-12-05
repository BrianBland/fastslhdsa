// conduition slh-experiments: slh_dsa_sign_pure with a fresh addrnd (hedged).
// MODE=cached precomputes the root XMSS tree untimed. The multithread feature
// spawns its own threads per layer (no thread-count knob; taskset bounds them).
#[path = "../../common.rs"]
mod common;
use common::*;
use slh_experiments::gpu::NoGpu;
use slh_experiments::slh_dsa_sha2_128s::*;

const SEED_PART_BYTES: usize = 16;

fn derive() -> SlhSecretKey {
    SlhSecretKey::derive_without_cache(
        random_bytes::<SEED_PART_BYTES>(),
        random_bytes::<SEED_PART_BYTES>(),
        random_bytes::<SEED_PART_BYTES>(),
        NoGpu,
    )
}

fn main() {
    let cached_mode = match std::env::var("MODE").expect("MODE is not set").as_str() {
        "plain" => false,
        "cached" => true,
        other => panic!("unknown MODE {other}"),
    };
    let (keygen_runs, sign_runs, verify_runs) =
        (runs_from_env("KEYGEN_RUNS"), runs_from_env("SIGN_RUNS"), runs_from_env("VERIFY_RUNS"));
    let message = message();
    let _ = derive();
    let (keygen, _) = time_runs(keygen_runs, || derive().pubkey().to_bytes());
    let mut secret_key = derive();
    if cached_mode {
        secret_key.precompute_root_tree(NoGpu);
    }
    assert_eq!(secret_key.has_cached_root_tree(), cached_mode);
    let public_key = secret_key.pubkey();
    let sign = || {
        let addrnd = random_bytes::<SEED_PART_BYTES>();
        slh_dsa_signature_serialize(&slh_dsa_sign_pure(&message, b"", &secret_key, Some(&addrnd), NoGpu))
    };
    let _ = sign();
    let (sign_samples, signature) = time_runs(sign_runs, sign);
    let verify_bytes = |bytes: &[u8; 7856]| {
        slh_dsa_verify_pure(&message, &slh_dsa_signature_deserialize(bytes), b"", &public_key)
    };
    let mut verify_ok = verify_bytes(&signature);
    let (verify, _) = time_runs(verify_runs, || {
        verify_ok &= verify_bytes(&signature);
    });
    let mut tampered = signature;
    tampered[100] ^= 1;
    let tamper_rejected = !verify_bytes(&tampered);
    report(&keygen, &sign_samples, &verify, verify_ok, tamper_rejected);
}
