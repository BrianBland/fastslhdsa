/* Compiled with -std=c99 / -std=c++17 -Wall -Wextra -Werror -pedantic: the
 * header must be clean C and C++, and every declaration must be usable. */
#include "fastslhdsa.h"

typedef void (*any_function)(void);

int fastslhdsa_header_check(void);

int fastslhdsa_header_check(void) {
    volatile any_function functions[] = {
        (any_function)fastslhdsa_abi_version,
        (any_function)fastslhdsa_check_abi,
        (any_function)fastslhdsa_version,
        (any_function)fastslhdsa_status_string,
        (any_function)fastslhdsa_cpu_variant,
        (any_function)fastslhdsa_param_name,
        (any_function)fastslhdsa_param_from_name,
        (any_function)fastslhdsa_public_key_bytes,
        (any_function)fastslhdsa_secret_key_bytes,
        (any_function)fastslhdsa_signature_bytes,
        (any_function)fastslhdsa_seed_bytes,
        (any_function)fastslhdsa_zeroize,
        (any_function)fastslhdsa_keygen,
        (any_function)fastslhdsa_keygen_from_seed,
        (any_function)fastslhdsa_public_key_from_secret_key,
        (any_function)fastslhdsa_sign,
        (any_function)fastslhdsa_sign_deterministic,
        (any_function)fastslhdsa_sign_prehash,
        (any_function)fastslhdsa_sign_prehash_deterministic,
        (any_function)fastslhdsa_sign_unhardened,
        (any_function)fastslhdsa_sign_deterministic_unhardened,
        (any_function)fastslhdsa_sign_prehash_unhardened,
        (any_function)fastslhdsa_sign_prehash_deterministic_unhardened,
        (any_function)fastslhdsa_verify,
        (any_function)fastslhdsa_verify_prehash,
        (any_function)fastslhdsa_signer_size,
        (any_function)fastslhdsa_signer_align,
        (any_function)fastslhdsa_signer_init,
        (any_function)fastslhdsa_signer_sign,
        (any_function)fastslhdsa_signer_sign_deterministic,
        (any_function)fastslhdsa_signer_sign_prehash,
        (any_function)fastslhdsa_signer_sign_prehash_deterministic,
        (any_function)fastslhdsa_signer_sign_unhardened,
        (any_function)fastslhdsa_signer_sign_deterministic_unhardened,
        (any_function)fastslhdsa_signer_sign_prehash_unhardened,
        (any_function)fastslhdsa_signer_sign_prehash_deterministic_unhardened,
        (any_function)fastslhdsa_signer_public_key,
        (any_function)fastslhdsa_signer_destroy,
    };
    unsigned char static_signature[FASTSLHDSA_SIGNATURE_BYTES_MAX];
    unsigned char static_signer[FASTSLHDSA_SHA2_128S_SIGNER_BYTES_2];
    (void)static_signature;
    (void)static_signer;
    return (int)(sizeof(functions) / sizeof(functions[0])) + FASTSLHDSA_OK + FASTSLHDSA_ABI_VERSION;
}
