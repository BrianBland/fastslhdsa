// slhdsa-c: slh_sign with a fresh 16-byte addrnd from getrandom (hedged).
#include <sys/random.h>

#include "driver.h"
#include "slh_dsa.h"

const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
enum { addrnd_bytes = 16 };
static const slh_param_t *parameters = &slh_dsa_sha2_128s;

static int random_bytes(uint8_t *out, size_t length) { return getrandom(out, length, 0) == (ssize_t)length ? 0 : -1; }
int b_init(void) {
    return !(slh_pk_sz(parameters) == b_public_key_bytes && slh_sk_sz(parameters) == b_secret_key_bytes &&
             slh_sig_sz(parameters) == b_signature_bytes);
}
int b_keygen(uint8_t *public_key, uint8_t *secret_key) { return slh_keygen(secret_key, public_key, random_bytes, parameters); }
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)public_key;
    uint8_t addrnd[addrnd_bytes];
    if (random_bytes(addrnd, addrnd_bytes) != 0) return 1;
    *signature_len = slh_sign(signature, message, message_len, NULL, 0, secret_key, addrnd, parameters);
    return *signature_len != b_signature_bytes;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    return slh_verify(message, message_len, signature, signature_len, NULL, 0, public_key, parameters) != 1;
}
void b_finish(void) {}
