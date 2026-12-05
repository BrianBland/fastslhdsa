// Interface between bench/compare/c/harness.c and one library's driver.
// Every function returns 0 on success. Signing is hedged where the library offers it.
#ifndef COMPARE_DRIVER_H
#define COMPARE_DRIVER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
extern const size_t b_public_key_bytes, b_secret_key_bytes, b_signature_bytes;
int b_init(void);
int b_keygen(uint8_t *public_key, uint8_t *secret_key);
/* Untimed setup between keygen and signing (a signer handle, a cache). */
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key);
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key);
/* 0 only for a valid signature. */
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key);
void b_finish(void);
#ifdef __cplusplus
}
#endif
#endif
