// Fluhrer parallel-sphincsplus, slh_dsa::key_sha2_128s. Signing is randomized
// (a getrandom random_function); THREADS sets set_num_thread (1 = sequential).
#include <sys/random.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "api.h"
#include "driver.h"

const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
static slh_dsa::key_sha2_128s key;

static slh_dsa::success_flag random_bytes(void *target, size_t length) {
    return getrandom(target, length, 0) == (ssize_t)length;
}
int b_init(void) {
    const char *text = getenv("THREADS");
    if (text == nullptr) { fprintf(stderr, "fluhrer driver: THREADS is not set\n"); return 1; }
    const int threads = atoi(text);
    if (threads < 1 || threads > 16) { fprintf(stderr, "fluhrer driver: THREADS=%s out of range\n", text); return 1; }
    key.set_num_thread(threads);
    return key.len_signature() != b_signature_bytes;
}
int b_keygen(uint8_t *public_key, uint8_t *secret_key) {
    if (!key.generate_key_pair(random_bytes)) return 1;
    memcpy(public_key, key.get_public_key(), b_public_key_bytes);
    memset(secret_key, 0, b_secret_key_bytes);
    return 0;
}
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)secret_key; (void)public_key;
    *signature_len = b_signature_bytes;
    return !key.sign(signature, b_signature_bytes, message, message_len, nullptr, 0, random_bytes);
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    (void)public_key;
    return !key.verify(signature, signature_len, message, message_len);
}
void b_finish(void) {}
