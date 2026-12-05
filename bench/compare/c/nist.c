// NIST-API (crypto_sign_*) implementations: PQClean and the SPHINCS+ submission.
// Their signing draws optrand from randombytes (randomized). PREFIX(x) names the API.
#include "api.h"
#include "driver.h"

#ifndef PREFIX
#define PREFIX(name) name
#endif
const size_t b_public_key_bytes = PREFIX(CRYPTO_PUBLICKEYBYTES);
const size_t b_secret_key_bytes = PREFIX(CRYPTO_SECRETKEYBYTES);
const size_t b_signature_bytes = PREFIX(CRYPTO_BYTES);

int b_init(void) { return 0; }
int b_keygen(uint8_t *public_key, uint8_t *secret_key) { return PREFIX(crypto_sign_keypair)(public_key, secret_key); }
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)public_key;
    return PREFIX(crypto_sign_signature)(signature, signature_len, message, message_len, secret_key);
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    return PREFIX(crypto_sign_verify)(signature, signature_len, message, message_len, public_key);
}
void b_finish(void) {}
