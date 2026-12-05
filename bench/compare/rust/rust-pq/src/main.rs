// rust-pq slhdsa: hedged sign (api::sign, fresh addrnd) or, with MODE=cached,
// sign_cached on a top-tree cache built untimed. The parallel feature makes the
// library sign on a pool of available_parallelism threads (set by taskset).
#[path = "../../common.rs"]
mod common;
use common::*;
use slhdsa::cache::sha2_128s as cached;
use slhdsa::sha2_128s::{api, params::*};

fn main() {
    let cached_mode = match std::env::var("MODE").expect("MODE is not set").as_str() {
        "plain" => false,
        "cached" => true,
        other => panic!("unknown MODE {other}"),
    };
    let (keygen_runs, sign_runs, verify_runs) =
        (runs_from_env("KEYGEN_RUNS"), runs_from_env("SIGN_RUNS"), runs_from_env("VERIFY_RUNS"));
    let message = message();
    let mut secret_key = [0u8; SK_BYTES];
    let mut public_key = [0u8; PK_BYTES];
    api::keygen(&random_bytes::<SEED_BYTES>(), &mut secret_key, &mut public_key);
    let (keygen, _) = time_runs(keygen_runs, || {
        api::keygen(&random_bytes::<SEED_BYTES>(), &mut secret_key, &mut public_key);
    });
    let cache = if cached_mode {
        Some(cached::keygen_with_cache(&random_bytes::<SEED_BYTES>(), &mut secret_key, &mut public_key))
    } else {
        api::keygen(&random_bytes::<SEED_BYTES>(), &mut secret_key, &mut public_key);
        None
    };
    let sign = || -> Vec<u8> {
        let addrnd = random_bytes::<N>();
        match &cache {
            None => api::sign(&message, b"", &secret_key, &addrnd).expect("sign"),
            Some(cache) => cached::sign_cached(&message, b"", &secret_key, &addrnd, cache).expect("sign"),
        }
    };
    let _ = sign();
    let (sign_samples, signature) = time_runs(sign_runs, sign);
    let mut verify_ok = api::verify(&message, &signature, b"", &public_key);
    let (verify, _) = time_runs(verify_runs, || {
        verify_ok &= api::verify(&message, &signature, b"", &public_key);
    });
    let mut tampered = signature.clone();
    tampered[100] ^= 1;
    let tamper_rejected = !api::verify(&message, &tampered, b"", &public_key);
    report(&keygen, &sign_samples, &verify, verify_ok, tamper_rejected);
}
