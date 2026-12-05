// liboqs OQS_SIG slh_dsa_pure_sha2_128s (empty context).
#include <oqs/oqs.h>

#include "driver.h"

const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
static OQS_SIG *scheme;

int b_init(void) {
    scheme = OQS_SIG_slh_dsa_pure_sha2_128s_new();
    return scheme == NULL || scheme->length_public_key != b_public_key_bytes ||
           scheme->length_secret_key != b_secret_key_bytes || scheme->length_signature != b_signature_bytes;
}
int b_keygen(uint8_t *public_key, uint8_t *secret_key) { return OQS_SIG_keypair(scheme, public_key, secret_key) != OQS_SUCCESS; }
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)public_key;
    return OQS_SIG_sign(scheme, signature, signature_len, message, message_len, secret_key) != OQS_SUCCESS;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    return OQS_SIG_verify(scheme, message, message_len, signature, signature_len, public_key) != OQS_SUCCESS;
}
void b_finish(void) { OQS_SIG_free(scheme); }
