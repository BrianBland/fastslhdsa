// Botan through its C FFI; SLH-DSA signing is randomized (hedged) by default.
#include <botan/ffi.h>
#include <string.h>

#include "driver.h"

const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
static botan_rng_t rng;
static botan_privkey_t key;
static botan_pubkey_t public_handle;

static int copy_public(botan_view_ctx context, const uint8_t *data, size_t length) {
    if (length != b_public_key_bytes) return -1;
    memcpy(context, data, length);
    return 0;
}
int b_init(void) { return botan_rng_init(&rng, "system"); }
int b_keygen(uint8_t *public_key, uint8_t *secret_key) {
    (void)secret_key;
    if (key) { botan_privkey_destroy(key); botan_pubkey_destroy(public_handle); }
    if (botan_privkey_create(&key, "SLH-DSA", "SLH-DSA-SHA2-128s", rng)) return 1;
    if (botan_privkey_export_pubkey(&public_handle, key)) return 1;
    return botan_pubkey_view_raw(public_handle, public_key, copy_public);
}
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)secret_key; (void)public_key;
    botan_pk_op_sign_t operation;
    if (botan_pk_op_sign_create(&operation, key, "", 0)) return 1;
    const int status = botan_pk_op_sign_update(operation, message, message_len) ||
                       botan_pk_op_sign_finish(operation, rng, signature, signature_len);
    botan_pk_op_sign_destroy(operation);
    return status;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    (void)public_key;
    botan_pk_op_verify_t operation;
    if (botan_pk_op_verify_create(&operation, public_handle, "", 0)) return 1;
    const int status = botan_pk_op_verify_update(operation, message, message_len) ||
                       botan_pk_op_verify_finish(operation, signature, signature_len);
    botan_pk_op_verify_destroy(operation);
    return status;
}
void b_finish(void) {}
