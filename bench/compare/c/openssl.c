// OpenSSL EVP SLH-DSA-SHA2-128s; hedged (the provider's default).
#include <openssl/evp.h>
#include <stdlib.h>

#include "driver.h"

#define ALGORITHM "SLH-DSA-SHA2-128s"
const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
static EVP_PKEY *key;
static EVP_SIGNATURE *algorithm;

int b_init(void) { algorithm = EVP_SIGNATURE_fetch(NULL, ALGORITHM, NULL); return algorithm == NULL; }
int b_keygen(uint8_t *public_key, uint8_t *secret_key) {
    EVP_PKEY_free(key);
    key = EVP_PKEY_Q_keygen(NULL, NULL, ALGORITHM);
    if (key == NULL) return 1;
    size_t length = b_public_key_bytes;
    if (!EVP_PKEY_get_raw_public_key(key, public_key, &length)) return 1;
    length = b_secret_key_bytes;
    return !EVP_PKEY_get_raw_private_key(key, secret_key, &length);
}
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)secret_key; (void)public_key;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    const int ok = EVP_PKEY_sign_message_init(context, algorithm, NULL) == 1 &&
                   EVP_PKEY_sign(context, signature, signature_len, message, message_len) == 1;
    EVP_PKEY_CTX_free(context);
    return !ok;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    (void)public_key;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    const int ok = EVP_PKEY_verify_message_init(context, algorithm, NULL) == 1 &&
                   EVP_PKEY_verify(context, signature, signature_len, message, message_len) == 1;
    EVP_PKEY_CTX_free(context);
    return !ok;
}
void b_finish(void) {}
