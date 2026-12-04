//! NIST ACVP vectors (vectors/acvp of the repository) through the safe API:
//! keyGen, deterministic sigGen (bytes must match), sigVer (verdict must
//! match), for all twelve parameter sets. The C ABI exposes the external
//! interface only (pure and pre-hash, with context), so internal-interface
//! groups are skipped; hedged sigGen groups (whose randomness cannot be
//! injected) are checked by verifying the expected signature instead.
//!
//! Every keyGen and sigVer case runs for every set, and every sigGen case for
//! SLH-DSA-SHA2-128s; the other sets sign the first
//! `SIGGEN_CASES_PER_GROUP` cases of each group unless `FASTSLHDSA_ACVP=full`.
//!
//! The vectors directory is `FASTSLHDSA_VECTORS` or the repository's.
use std::path::PathBuf;

use fastslhdsa::*;
use serde_json::Value;

const SIGGEN_CASES_PER_GROUP: usize = 2;

/// sigGen cases per group for set `P`: all for SHA2-128s or a full run.
fn siggen_cases<P: ParameterSet>() -> usize {
    let full = std::env::var("FASTSLHDSA_ACVP").is_ok_and(|mode| mode == "full");
    if full || P::ID == ParameterSetId::Sha2_128s {
        usize::MAX
    } else {
        SIGGEN_CASES_PER_GROUP
    }
}

fn vectors_dir() -> PathBuf {
    let dir = match std::env::var_os("FASTSLHDSA_VECTORS") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors"),
    };
    assert!(
        dir.join("acvp").is_dir(),
        "no ACVP vectors at {}; set FASTSLHDSA_VECTORS to the repository's vectors/ directory",
        dir.display()
    );
    dir
}

fn load(mode: &str, set: &str) -> Value {
    let path = vectors_dir().join("acvp").join(mode).join(format!("{set}.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).expect("valid JSON")
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex string");
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex digit")).collect()
}

fn field(test: &Value, name: &str) -> Vec<u8> {
    test.get(name).map(hex).unwrap_or_default()
}

fn groups(document: &Value) -> impl Iterator<Item = &Value> {
    document["testGroups"].as_array().expect("testGroups").iter()
}

fn tests(group: &Value) -> impl Iterator<Item = &Value> {
    group["tests"].as_array().expect("tests").iter()
}

fn external(group: &Value) -> bool {
    group["signatureInterface"] == "external"
}

fn prehash_of(group: &Value, test: &Value) -> Option<PreHash> {
    match group["preHash"].as_str().expect("preHash") {
        "pure" => None,
        "preHash" => {
            let name = test["hashAlg"].as_str().expect("hashAlg");
            Some(PreHash::from_name(name).unwrap_or_else(|| panic!("unknown hashAlg {name}")))
        }
        other => panic!("unexpected preHash {other}"),
    }
}

fn keygen_vectors<P: ParameterSet>() {
    let document = load("keyGen", P::NAME);
    let mut checked = 0;
    for test in groups(&document).flat_map(tests) {
        let seed = [field(test, "skSeed"), field(test, "skPrf"), field(test, "pkSeed")].concat();
        let (public_key, secret_key) = keygen_from_seed::<P>(&seed).unwrap();
        assert_eq!(public_key.as_bytes(), &field(test, "pk")[..], "tcId {}", test["tcId"]);
        assert_eq!(secret_key.export_bytes().expose(), &field(test, "sk")[..], "tcId {}", test["tcId"]);
        let imported = SecretKey::<P>::from_bytes(&field(test, "sk")).unwrap();
        assert_eq!(imported.public_key(), &public_key);
        checked += 1;
    }
    assert!(checked > 0, "no keyGen vectors for {}", P::NAME);
}

fn sign_vector<P: ParameterSet>(
    secret_key: &SecretKey<P>,
    prehash: Option<PreHash>,
    message: &[u8],
    context: &[u8],
) -> Signature<P> {
    match prehash {
        None => secret_key.sign_deterministic_with_context(message, context),
        Some(function) => secret_key.sign_prehash_deterministic_with_context(message, function, context),
    }
    .unwrap()
}

fn verify_vector<P: ParameterSet>(
    public_key: &PublicKey<P>,
    prehash: Option<PreHash>,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    match prehash {
        None => public_key.verify_bytes(message, context, signature),
        Some(function) => public_key.verify_prehash_bytes(message, function, context, signature),
    }
    .unwrap()
}

fn siggen_vectors<P: ParameterSet>() {
    let document = load("sigGen", P::NAME);
    let (mut deterministic, mut hedged) = (0, 0);
    for group in groups(&document).filter(|group| external(group)) {
        for test in tests(group).take(siggen_cases::<P>()) {
            let prehash = prehash_of(group, test);
            let (message, context, expected) = (field(test, "message"), field(test, "context"), field(test, "signature"));
            let secret_key = SecretKey::<P>::from_bytes(&field(test, "sk")).unwrap();
            assert_eq!(secret_key.public_key().as_bytes(), &field(test, "pk")[..]);
            if group["deterministic"] == true {
                let signature = sign_vector(&secret_key, prehash, &message, &context);
                assert!(signature.as_bytes() == &expected[..], "{} tcId {}: signature differs", P::NAME, test["tcId"]);
                deterministic += 1;
            } else {
                assert!(verify_vector(secret_key.public_key(), prehash, &message, &context, &expected), "tcId {}", test["tcId"]);
                hedged += 1;
            }
        }
    }
    assert!(deterministic > 0 && hedged > 0, "{}: {deterministic} deterministic, {hedged} hedged", P::NAME);
}

fn sigver_vectors<P: ParameterSet>() {
    let document = load("sigVer", P::NAME);
    let mut checked = 0;
    for group in groups(&document).filter(|group| external(group)) {
        for test in tests(group) {
            let prehash = prehash_of(group, test);
            let public_key = PublicKey::<P>::from_bytes(&field(test, "pk")).unwrap();
            let verdict =
                verify_vector(&public_key, prehash, &field(test, "message"), &field(test, "context"), &field(test, "signature"));
            let expected = match &test["testPassed"] {
                Value::Bool(passed) => *passed,
                Value::String(text) => text.eq_ignore_ascii_case("true"),
                other => panic!("testPassed {other}"),
            };
            assert_eq!(verdict, expected, "{} tcId {} ({})", P::NAME, test["tcId"], test["reason"]);
            checked += 1;
        }
    }
    assert!(checked > 0);
}

/// The deterministic pure vectors of the set again through a [`Signer`].
fn signer_vectors<P: ParameterSet>() {
    let document = load("sigGen", P::NAME);
    for group in groups(&document).filter(|group| external(group) && group["deterministic"] == true) {
        for test in tests(group).take(siggen_cases::<P>()) {
            let secret_key = SecretKey::<P>::from_bytes(&field(test, "sk")).unwrap();
            let signer = Signer::new(&secret_key).unwrap();
            let (message, context) = (field(test, "message"), field(test, "context"));
            let signature = match prehash_of(group, test) {
                None => signer.sign_deterministic_with_context(&message, &context),
                Some(function) => signer.sign_prehash_deterministic_with_context(&message, function, &context),
            }
            .unwrap();
            assert!(signature.as_bytes() == &field(test, "signature")[..], "tcId {}", test["tcId"]);
        }
    }
}

macro_rules! acvp {
    ($($module:ident: $set:ty;)*) => {$(
        mod $module {
            use super::*;
            #[test]
            fn key_gen() { keygen_vectors::<$set>() }
            #[test]
            fn sig_gen() { siggen_vectors::<$set>() }
            #[test]
            fn sig_ver() { sigver_vectors::<$set>() }
        }
    )*};
}

acvp! {
    sha2_128s: Sha2_128s;
    sha2_128f: Sha2_128f;
    sha2_192s: Sha2_192s;
    sha2_192f: Sha2_192f;
    sha2_256s: Sha2_256s;
    sha2_256f: Sha2_256f;
    shake_128s: Shake_128s;
    shake_128f: Shake_128f;
    shake_192s: Shake_192s;
    shake_192f: Shake_192f;
    shake_256s: Shake_256s;
    shake_256f: Shake_256f;
}

#[test]
fn sha2_128s_sig_gen_through_signer() {
    signer_vectors::<Sha2_128s>();
}

#[test]
fn sha2_128f_sig_gen_through_signer() {
    signer_vectors::<Sha2_128f>();
}
