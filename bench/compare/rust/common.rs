// Shared timing for the Rust drivers of bench/compare: wall clock per call,
// every sample printed as one JSON line in the format of c/harness.c.
#![allow(dead_code)]
use std::time::Instant;

pub const MESSAGE_BYTES: usize = 32;
const RUNS_MAX: usize = 100_000;

pub fn runs_from_env(name: &str) -> usize {
    let text = std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let runs: usize = text.parse().unwrap_or_else(|_| panic!("{name}={text} is not a number"));
    assert!(runs > 0 && runs <= RUNS_MAX, "{name}={runs} out of range");
    runs
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let written = unsafe { libc::getrandom(out.as_mut_ptr().cast(), N, 0) };
    assert_eq!(written, N as isize, "getrandom failed");
    out
}

pub fn message() -> [u8; MESSAGE_BYTES] {
    std::array::from_fn(|index| (index * 7 + 1) as u8)
}

pub fn time_runs<T>(runs: usize, mut operation: impl FnMut() -> T) -> (Vec<f64>, T) {
    let mut samples = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs {
        let start = Instant::now();
        let result = std::hint::black_box(operation());
        samples.push(start.elapsed().as_nanos() as f64 / 1e6);
        last = Some(result);
    }
    (samples, last.expect("runs is positive"))
}

fn samples_json(samples: &[f64]) -> String {
    let parts: Vec<String> = samples.iter().map(|sample| format!("{sample:.6}")).collect();
    format!("[{}]", parts.join(","))
}

pub fn report(keygen: &[f64], sign: &[f64], verify: &[f64], verify_ok: bool, tamper_rejected: bool) {
    println!(
        "{{\"keygen_ms\":{},\"sign_ms\":{},\"verify_ms\":{},\"verify_ok\":{},\"tamper_rejected\":{}}}",
        samples_json(keygen), samples_json(sign), samples_json(verify), verify_ok, tamper_rejected
    );
    assert!(verify_ok && tamper_rejected, "signature check failed");
}
