// BoringSSL SLHDSA_SHA2_128S_*; signing is hedged (RAND_bytes).
#include <openssl/slhdsa.h>

#include "driver.h"

const size_t b_public_key_bytes = SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES;
const size_t b_secret_key_bytes = SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES;
const size_t b_signature_bytes = SLHDSA_SHA2_128S_SIGNATURE_BYTES;

int b_init(void) { return 0; }
int b_keygen(uint8_t *public_key, uint8_t *secret_key) { SLHDSA_SHA2_128S_generate_key(public_key, secret_key); return 0; }
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)public_key;
    *signature_len = b_signature_bytes;
    return SLHDSA_SHA2_128S_sign(signature, secret_key, message, message_len, NULL, 0) != 1;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    return SLHDSA_SHA2_128S_verify(signature, signature_len, public_key, message, message_len, NULL, 0) != 1;
}
void b_finish(void) {}
