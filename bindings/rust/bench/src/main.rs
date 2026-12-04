//! SLH-DSA-SHA2-128s latency through the Rust binding against the C ABI
//! called directly, measured interleaved (A, B, A, B, ...) so machine load
//! hits both sides alike. Usage:
//!   cargo run --release -p fastslhdsa-bench [--features rustcrypto] -- [rounds]
//! Pin single-thread runs with taskset.
use std::hint::black_box;
use std::time::Instant;

use fastslhdsa::{CacheLayers, SecretKey, Sha2_128s, Signer, SignerOptions, Threads};
use fastslhdsa_sys as sys;

const PARAM: i32 = sys::FASTSLHDSA_SHA2_128S;
const SIGNATURE_BYTES: usize = sys::FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES;
const MESSAGE: &[u8] = b"fastslhdsa binding benchmark message";
const VERIFY_ROUNDS_PER_ROUND: usize = 20;

fn time_ms(work: &mut dyn FnMut()) -> f64 {
    let start = Instant::now();
    work();
    start.elapsed().as_secs_f64() * 1e3
}

struct Stats {
    median: f64,
    min: f64,
}

fn stats(mut samples: Vec<f64>) -> Stats {
    samples.sort_by(f64::total_cmp);
    Stats { median: samples[samples.len() / 2], min: samples[0] }
}

/// Alternates `c` and `rust` for `rounds` rounds and prints both.
fn interleaved(name: &str, rounds: usize, c: &mut dyn FnMut(), rust: &mut dyn FnMut()) {
    c();
    rust(); // Warm up.
    let (mut c_samples, mut rust_samples) = (Vec::new(), Vec::new());
    for round in 0..rounds {
        if round % 2 == 0 {
            c_samples.push(time_ms(c));
            rust_samples.push(time_ms(rust));
        } else {
            rust_samples.push(time_ms(rust));
            c_samples.push(time_ms(c));
        }
    }
    let (c_stats, rust_stats) = (stats(c_samples), stats(rust_samples));
    println!(
        "{name:<34} C median {:8.3} ms min {:8.3} | Rust median {:8.3} ms min {:8.3} | overhead median {:+6.2}% min {:+6.2}%",
        c_stats.median,
        c_stats.min,
        rust_stats.median,
        rust_stats.min,
        (rust_stats.median / c_stats.median - 1.0) * 100.0,
        (rust_stats.min / c_stats.min - 1.0) * 100.0
    );
}

fn c_sign(sk: &[u8], signature: &mut [u8]) {
    let mut length = 0usize;
    // SAFETY: buffers of the stated lengths.
    let status = unsafe {
        sys::fastslhdsa_sign(
            PARAM,
            sk.as_ptr(),
            sk.len(),
            MESSAGE.as_ptr(),
            MESSAGE.len(),
            std::ptr::null(),
            0,
            signature.as_mut_ptr(),
            signature.len(),
            &mut length,
        )
    };
    assert_eq!(status, sys::FASTSLHDSA_OK);
}

/// A raw C signer, destroyed and freed on drop.
struct CSigner {
    memory: Vec<u8>,
}

impl CSigner {
    fn new(sk: &[u8], threads: u32) -> CSigner {
        // SAFETY: integers only.
        let size = unsafe { sys::fastslhdsa_signer_size(PARAM, 2) };
        let mut signer = CSigner { memory: vec![0u8; size] };
        // SAFETY: memory of `size` bytes that stays put until drop.
        let status = unsafe { sys::fastslhdsa_signer_init(signer.raw(), size, PARAM, sk.as_ptr(), sk.len(), threads, 2) };
        assert_eq!(status, sys::FASTSLHDSA_OK);
        signer
    }
    fn raw(&mut self) -> *mut sys::c_void {
        self.memory.as_mut_ptr().cast()
    }
    fn sign(&mut self, signature: &mut [u8]) {
        let mut length = 0usize;
        // SAFETY: a live signer; buffers of the stated lengths.
        let status = unsafe {
            sys::fastslhdsa_signer_sign(
                self.raw(),
                MESSAGE.as_ptr(),
                MESSAGE.len(),
                std::ptr::null(),
                0,
                signature.as_mut_ptr(),
                signature.len(),
                &mut length,
            )
        };
        assert_eq!(status, sys::FASTSLHDSA_OK);
    }
}

impl Drop for CSigner {
    fn drop(&mut self) {
        // SAFETY: a live signer.
        assert_eq!(unsafe { sys::fastslhdsa_signer_destroy(self.raw()) }, sys::FASTSLHDSA_OK);
    }
}

fn main() {
    let rounds: usize = std::env::args().nth(1).map_or(15, |text| text.parse().expect("rounds is a number"));
    println!(
        "fastslhdsa {} ({}), SLH-DSA-SHA2-128s, {rounds} interleaved rounds",
        fastslhdsa::library_version(),
        fastslhdsa::cpu_variant()
    );
    let secret_key = SecretKey::<Sha2_128s>::generate().unwrap();
    let exported = secret_key.export_bytes();
    let sk = exported.expose();
    let public_key = *secret_key.public_key();
    let mut buffer = vec![0u8; SIGNATURE_BYTES];

    interleaved("sign one-shot", rounds, &mut || c_sign(sk, &mut buffer.clone()), &mut || {
        black_box(secret_key.sign(MESSAGE).unwrap());
    });
    for threads in [1u32, 4] {
        let mut c_signer = CSigner::new(sk, threads);
        let options = SignerOptions { threads: Threads::Count(threads.try_into().unwrap()), cache_layers: CacheLayers::Two };
        let signer = Signer::with_options(&secret_key, options).unwrap();
        interleaved(&format!("sign Signer, {threads} thread(s)"), rounds, &mut || c_signer.sign(&mut buffer), &mut || {
            black_box(signer.sign(MESSAGE).unwrap());
        });
    }
    let signature = secret_key.sign(MESSAGE).unwrap();
    let bytes = signature.as_bytes().to_vec();
    let pk = public_key.as_bytes().to_vec();
    let c_verify = &mut || {
        for _ in 0..VERIFY_ROUNDS_PER_ROUND {
            // SAFETY: buffers of the stated lengths.
            let status = unsafe {
                sys::fastslhdsa_verify(
                    PARAM,
                    pk.as_ptr(),
                    pk.len(),
                    MESSAGE.as_ptr(),
                    MESSAGE.len(),
                    std::ptr::null(),
                    0,
                    bytes.as_ptr(),
                    bytes.len(),
                )
            };
            assert_eq!(status, sys::FASTSLHDSA_OK);
        }
    };
    let rust_verify = &mut || {
        for _ in 0..VERIFY_ROUNDS_PER_ROUND {
            assert!(public_key.verify(MESSAGE, &signature));
        }
    };
    interleaved(&format!("verify x{VERIFY_ROUNDS_PER_ROUND}"), rounds, c_verify, rust_verify);
    #[cfg(feature = "rustcrypto")]
    rustcrypto::compare(rounds, sk, &signature);
}

#[cfg(feature = "rustcrypto")]
mod rustcrypto {
    use super::*;
    use slh_dsa::signature::{Keypair as _, Signer as _, Verifier as _};

    /// The slh-dsa crate (deterministic signing) against this crate's
    /// deterministic one-shot signing, same key.
    pub fn compare(rounds: usize, sk: &[u8], _signature: &fastslhdsa::Signature<Sha2_128s>) {
        const N: usize = 16;
        let key = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&sk[..N], &sk[N..2 * N], &sk[2 * N..3 * N]);
        let ours = SecretKey::<Sha2_128s>::from_bytes(sk).unwrap();
        let theirs_signature = key.sign(MESSAGE);
        let our_signature = ours.sign_deterministic(MESSAGE).unwrap();
        assert_eq!(theirs_signature.to_bytes().as_slice(), our_signature.as_bytes(), "both implement FIPS 205");
        let rounds = rounds.min(5);
        interleaved(
            "sign deterministic (C = slh-dsa)",
            rounds,
            &mut || {
                black_box(key.sign(MESSAGE));
            },
            &mut || {
                black_box(ours.sign_deterministic(MESSAGE).unwrap());
            },
        );
        let verifying_key = key.verifying_key();
        let public_key = *ours.public_key();
        interleaved(
            "verify (C = slh-dsa)",
            rounds,
            &mut || {
                verifying_key.verify(MESSAGE, &theirs_signature).unwrap();
            },
            &mut || {
                assert!(public_key.verify(MESSAGE, &our_signature));
            },
        );
    }
}
