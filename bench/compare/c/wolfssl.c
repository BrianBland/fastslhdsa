// wolfSSL wc_SlhDsaKey; hedged signing with a WC_RNG.
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>

#include "driver.h"

const size_t b_public_key_bytes = 32, b_secret_key_bytes = 64, b_signature_bytes = 7856;
static WC_RNG rng;
static SlhDsaKey key;
static int key_live;

int b_init(void) { return wc_InitRng(&rng); }
int b_keygen(uint8_t *public_key, uint8_t *secret_key) {
    if (key_live) wc_SlhDsaKey_Free(&key);
    key_live = 1;
    if (wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID)) return 1;
    if (wc_SlhDsaKey_MakeKey(&key, &rng)) return 1;
    word32 length = (word32)b_public_key_bytes;
    if (wc_SlhDsaKey_ExportPublic(&key, public_key, &length)) return 1;
    length = (word32)b_secret_key_bytes;
    return wc_SlhDsaKey_ExportPrivate(&key, secret_key, &length) != 0;
}
int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) { (void)public_key; (void)secret_key; return 0; }
int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)secret_key; (void)public_key;
    word32 length = (word32)*signature_len;
    const int status = wc_SlhDsaKey_Sign(&key, NULL, 0, message, (word32)message_len, signature, &length, &rng);
    *signature_len = length;
    return status != 0;
}
int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    (void)public_key;
    return wc_SlhDsaKey_Verify(&key, NULL, 0, message, (word32)message_len, signature, (word32)signature_len) != 0;
}
void b_finish(void) {}
