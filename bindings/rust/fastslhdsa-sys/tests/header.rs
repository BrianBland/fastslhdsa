//! The declarations of this crate equal the C header's: every function with
//! its argument and return types, and every integer constant.
use std::collections::BTreeMap;

fn header() -> String {
    let path = env!("FASTSLHDSA_HEADER");
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

/// The Rust spelling of a C type of the header.
fn rust_type(c_type: &str) -> String {
    let normalized = c_type.split_whitespace().collect::<Vec<_>>().join(" ").replace(" *", "*");
    let rust = match normalized.as_str() {
        "int32_t" => "i32",
        "uint32_t" => "u32",
        "size_t" => "usize",
        "void" => "()",
        "const char*" => "*const c_char",
        "const uint8_t*" => "*const u8",
        "uint8_t*" => "*mut u8",
        "void*" => "*mut c_void",
        "size_t*" => "*mut usize",
        other => panic!("header type '{other}' has no mapping in this test"),
    };
    rust.to_string()
}

fn squash(text: &str) -> String {
    text.chars().filter(|character| !character.is_whitespace()).collect()
}

/// name -> (argument types, return type) of every FASTSLHDSA_API function.
fn header_functions(text: &str) -> BTreeMap<String, (Vec<String>, String)> {
    let mut functions = BTreeMap::new();
    for chunk in text.split("\nFASTSLHDSA_API ").skip(1) {
        let declaration = &chunk[..chunk.find(';').expect("declaration ends with ;")];
        let open = declaration.find('(').unwrap();
        let close = declaration.rfind(')').unwrap();
        let head = declaration[..open].trim();
        let name_start =
            head.rfind(|character: char| !(character.is_alphanumeric() || character == '_')).map_or(0, |index| index + 1);
        let name = head[name_start..].to_string();
        let return_type = rust_type(&head[..name_start]);
        let arguments = declaration[open + 1..close].trim();
        let argument_types = if arguments == "void" {
            Vec::new()
        } else {
            arguments
                .split(',')
                .map(|argument| {
                    let argument = argument.trim();
                    let split = argument.rfind(|character: char| !(character.is_alphanumeric() || character == '_')).unwrap();
                    rust_type(&argument[..=split])
                })
                .collect()
        };
        functions.insert(name, (argument_types, return_type));
    }
    functions
}

#[test]
fn every_function_matches_the_header() {
    let expected = header_functions(&header());
    assert!(expected.len() >= 30, "parsed only {} functions", expected.len());
    let declared: BTreeMap<_, _> = fastslhdsa_sys::FUNCTIONS
        .iter()
        .map(|(name, arguments, ret)| (name.to_string(), (arguments.iter().map(|a| squash(a)).collect::<Vec<_>>(), squash(ret))))
        .collect();
    assert_eq!(expected.keys().collect::<Vec<_>>(), declared.keys().collect::<Vec<_>>(), "function names differ from the header");
    for (name, (arguments, ret)) in &expected {
        let squashed: Vec<String> = arguments.iter().map(|a| squash(a)).collect();
        assert_eq!(declared[name], (squashed, squash(ret)), "{name} differs from the header");
    }
}

#[test]
fn every_constant_matches_the_header() {
    let mut expected = BTreeMap::new();
    for line in header().lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("#define") {
            continue;
        }
        let (Some(name), Some(value)) = (words.next(), words.next()) else { continue };
        if let Ok(number) = value.trim_matches(|c| c == '(' || c == ')').parse::<i64>() {
            expected.insert(name.to_string(), number);
        }
    }
    let declared: BTreeMap<String, i64> =
        fastslhdsa_sys::CONSTANTS.iter().map(|(name, value)| (name.to_string(), *value)).collect();
    assert_eq!(expected, declared);
}

#[test]
fn the_linked_library_speaks_this_abi() {
    // SAFETY: integers only.
    let status = unsafe { fastslhdsa_sys::fastslhdsa_check_abi(fastslhdsa_sys::FASTSLHDSA_ABI_VERSION) };
    assert_eq!(status, fastslhdsa_sys::FASTSLHDSA_OK);
    // SAFETY: integers only.
    assert_eq!(
        unsafe { fastslhdsa_sys::fastslhdsa_check_abi(fastslhdsa_sys::FASTSLHDSA_ABI_VERSION + 1) },
        fastslhdsa_sys::FASTSLHDSA_ERR_ABI_MISMATCH
    );
}

#[test]
fn signer_after_destroy_is_a_bad_handle_and_concurrent_calls_are_busy() {
    use fastslhdsa_sys::*;
    let param = FASTSLHDSA_SHA2_128F;
    let mut pk = [0u8; FASTSLHDSA_SHA2_128F_PUBLIC_KEY_BYTES];
    let mut sk = [0u8; FASTSLHDSA_SHA2_128F_SECRET_KEY_BYTES];
    // SAFETY: buffers of the stated lengths.
    unsafe {
        assert_eq!(fastslhdsa_keygen(param, pk.as_mut_ptr(), pk.len(), sk.as_mut_ptr(), sk.len()), FASTSLHDSA_OK);
        let size = fastslhdsa_signer_size(param, 0);
        let mut memory = vec![0u8; size];
        let signer = memory.as_mut_ptr().cast::<c_void>();
        assert_eq!(fastslhdsa_signer_init(signer, size, param, sk.as_ptr(), sk.len(), 1, 0), FASTSLHDSA_OK);
        let address = signer as usize;
        let sign = move || {
            let mut sig = vec![0u8; FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES];
            let mut len = 0usize;
            let mut busy = 0usize;
            const SIGNATURES: usize = 20;
            for _ in 0..SIGNATURES {
                let status = fastslhdsa_signer_sign(
                    address as *mut c_void,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    sig.as_mut_ptr(),
                    sig.len(),
                    &mut len,
                );
                assert!(status == FASTSLHDSA_OK || status == FASTSLHDSA_ERR_BUSY, "status {status}");
                busy += usize::from(status == FASTSLHDSA_ERR_BUSY);
            }
            busy
        };
        let busy_seen = std::thread::scope(|scope| {
            let other = scope.spawn(sign);
            sign() + other.join().unwrap()
        }) > 0;
        assert!(busy_seen, "a call during signing never reported BUSY");
        assert_eq!(fastslhdsa_signer_destroy(signer), FASTSLHDSA_OK);
        let mut key = [0u8; FASTSLHDSA_SHA2_128F_PUBLIC_KEY_BYTES];
        assert_eq!(fastslhdsa_signer_public_key(signer, key.as_mut_ptr(), key.len()), FASTSLHDSA_ERR_BAD_HANDLE);
        assert_eq!(fastslhdsa_signer_destroy(signer), FASTSLHDSA_ERR_BAD_HANDLE);
        assert!(memory.iter().all(|byte| *byte == 0), "destroy left signer memory behind");
    }
}
