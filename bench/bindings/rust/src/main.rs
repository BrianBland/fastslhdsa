//! Rust binding benchmark harness: prints one JSON Lines result per
//! (parameter set, scenario) as bench/run expects. Configured through the
//! FASTSLHDSA_BENCH_* environment variables.
use std::hint::black_box;
use std::num::NonZeroU32;
use std::time::Instant;

use fastslhdsa::{
    CacheLayers, ParameterSet, SecretKey, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake_128f,
    Shake_128s, Shake_192f, Shake_192s, Shake_256f, Shake_256s, Signer, SignerOptions, Threads,
};

const LANGUAGE: &str = "Rust";
const MESSAGE_BYTES: usize = 32;
const WARMUP_CALLS: usize = 3;
const VERIFY_RUNS_FACTOR: usize = 10;
const THREADS_MAX: u32 = 16;
const DEFAULT_SCENARIOS: &str = "keygen,sign,signer_1,signer_4,verify";
const DEFAULT_SETS: &str = "SLH-DSA-SHA2-128s";
const DEFAULT_RUNS: usize = 15;
const MILLISECONDS_PER_SECOND: f64 = 1e3;
const ALL_SETS: [&str; 12] = [
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

struct Config {
    scenarios: Vec<String>,
    sets: Vec<String>,
    runs: usize,
    threads_all: u32,
    platform: String,
    cpu: String,
    cores: u64,
    commit: String,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|value| !value.is_empty()).unwrap_or_else(|| default.to_string())
}

fn env_number<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name).ok().filter(|value| !value.is_empty()) {
        None => default,
        Some(text) => text.parse().unwrap_or_else(|_| fail(&format!("{name} must be a non-negative integer, got '{text}'"))),
    }
}

fn split_list(text: &str) -> Vec<String> {
    text.split(',').map(str::trim).filter(|item| !item.is_empty()).map(str::to_string).collect()
}

fn expand_sets(sets: Vec<String>) -> Vec<String> {
    if sets.len() == 1 && sets[0] == "all" {
        return ALL_SETS.iter().map(|name| name.to_string()).collect();
    }
    sets
}

fn fail(message: &str) -> ! {
    eprintln!("bench/bindings/rust: {message}");
    std::process::exit(1);
}

fn config_from_env() -> Config {
    let config = Config {
        scenarios: split_list(&env_or("FASTSLHDSA_BENCH_SCENARIOS", DEFAULT_SCENARIOS)),
        sets: expand_sets(split_list(&env_or("FASTSLHDSA_BENCH_SETS", DEFAULT_SETS))),
        runs: env_number("FASTSLHDSA_BENCH_RUNS", DEFAULT_RUNS),
        threads_all: env_number("FASTSLHDSA_BENCH_THREADS_ALL", 0),
        platform: env_or("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
        cpu: env_or("FASTSLHDSA_BENCH_CPU", "unknown"),
        cores: env_number("FASTSLHDSA_BENCH_CORES", 0),
        commit: env_or("FASTSLHDSA_BENCH_COMMIT", "unknown"),
    };
    if config.runs == 0 {
        fail("FASTSLHDSA_BENCH_RUNS must be at least 1");
    }
    if config.scenarios.is_empty() || config.sets.is_empty() {
        fail("FASTSLHDSA_BENCH_SCENARIOS and FASTSLHDSA_BENCH_SETS must name at least one item");
    }
    config
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn report(config: &Config, set: &str, scenario: &str, mut samples: Vec<f64>) {
    assert!(!samples.is_empty());
    samples.sort_by(f64::total_cmp);
    let median = samples[samples.len() / 2];
    let min = samples[0];
    assert!(min.is_finite() && min >= 0.0);
    assert!(median >= min);
    println!(
        "{{\"language\":{},\"platform\":{},\"cpu\":{},\"cores\":{},\"library_commit\":{},\"parameter_set\":{},\"scenario\":{},\"runs\":{},\"median_ms\":{:?},\"min_ms\":{:?}}}",
        json_string(LANGUAGE),
        json_string(&config.platform),
        json_string(&config.cpu),
        config.cores,
        json_string(&config.commit),
        json_string(set),
        json_string(scenario),
        samples.len(),
        median,
        min
    );
}

/// Warms up, then times exactly one call per run; returns milliseconds.
fn time_runs<R>(runs: usize, operation: &mut dyn FnMut() -> R) -> Vec<f64> {
    for _ in 0..WARMUP_CALLS {
        black_box(operation());
    }
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let result = operation();
        let elapsed = start.elapsed();
        black_box(result);
        samples.push(elapsed.as_secs_f64() * MILLISECONDS_PER_SECOND);
    }
    assert_eq!(samples.len(), runs);
    samples
}

fn message() -> [u8; MESSAGE_BYTES] {
    core::array::from_fn(|index| index as u8)
}

fn signer_threads(config: &Config, scenario: &str) -> Option<u32> {
    let threads = match scenario.strip_prefix("signer_")? {
        "all" => config.threads_all,
        count => count.parse().unwrap_or_else(|_| fail(&format!("unknown scenario '{scenario}'"))),
    };
    if threads == 0 || threads > THREADS_MAX {
        fail(&format!("{scenario} needs 1..={THREADS_MAX} threads, got {threads} (set FASTSLHDSA_BENCH_THREADS_ALL)"));
    }
    Some(threads)
}

fn bench_signer<P: ParameterSet>(config: &Config, scenario: &str, threads: u32, secret_key: &SecretKey<P>) {
    let message = message();
    let count = NonZeroU32::new(threads).expect("threads checked non-zero");
    let options = SignerOptions { threads: Threads::Count(count), cache_layers: CacheLayers::Two };
    let signer = Signer::with_options(secret_key, options).unwrap_or_else(|error| fail(&format!("Signer: {error}")));
    let mut last = None;
    let samples = time_runs(config.runs, &mut || last = Some(signer.sign(&message).expect("signer sign")));
    let signature = last.expect("at least one timed run");
    assert!(signer.public_key().verify(&message, &signature), "{scenario}: last signature does not verify");
    report(config, P::NAME, scenario, samples);
}

fn bench_set<P: ParameterSet>(config: &Config) {
    let message = message();
    let (public_key, secret_key) = fastslhdsa::keygen::<P>().unwrap_or_else(|error| fail(&format!("keygen: {error}")));
    for scenario in &config.scenarios {
        match scenario.as_str() {
            "keygen" => {
                let samples = time_runs(config.runs, &mut || fastslhdsa::keygen::<P>().expect("keygen"));
                report(config, P::NAME, scenario, samples);
            }
            "sign" => {
                let mut last = None;
                let samples = time_runs(config.runs, &mut || last = Some(secret_key.sign(&message).expect("sign")));
                let signature = last.expect("at least one timed run");
                assert!(public_key.verify(&message, &signature), "sign: last signature does not verify");
                report(config, P::NAME, scenario, samples);
            }
            "verify" => {
                let signature = secret_key.sign(&message).expect("sign");
                let runs = config.runs * VERIFY_RUNS_FACTOR;
                let samples = time_runs(runs, &mut || assert!(public_key.verify(&message, &signature), "verify failed"));
                report(config, P::NAME, scenario, samples);
            }
            other => match signer_threads(config, other) {
                Some(threads) => bench_signer(config, other, threads, &secret_key),
                None => fail(&format!("unknown scenario '{other}'")),
            },
        }
    }
}

fn bench_named_set(config: &Config, name: &str) {
    match name {
        "SLH-DSA-SHA2-128s" => bench_set::<Sha2_128s>(config),
        "SLH-DSA-SHA2-128f" => bench_set::<Sha2_128f>(config),
        "SLH-DSA-SHA2-192s" => bench_set::<Sha2_192s>(config),
        "SLH-DSA-SHA2-192f" => bench_set::<Sha2_192f>(config),
        "SLH-DSA-SHA2-256s" => bench_set::<Sha2_256s>(config),
        "SLH-DSA-SHA2-256f" => bench_set::<Sha2_256f>(config),
        "SLH-DSA-SHAKE-128s" => bench_set::<Shake_128s>(config),
        "SLH-DSA-SHAKE-128f" => bench_set::<Shake_128f>(config),
        "SLH-DSA-SHAKE-192s" => bench_set::<Shake_192s>(config),
        "SLH-DSA-SHAKE-192f" => bench_set::<Shake_192f>(config),
        "SLH-DSA-SHAKE-256s" => bench_set::<Shake_256s>(config),
        "SLH-DSA-SHAKE-256f" => bench_set::<Shake_256f>(config),
        other => fail(&format!("unknown parameter set '{other}'")),
    }
}

fn main() {
    let config = config_from_env();
    for set in &config.sets {
        bench_named_set(&config, set);
    }
}
