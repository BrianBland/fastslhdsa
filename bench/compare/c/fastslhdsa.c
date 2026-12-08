// fastslhdsa through its C ABI. MODE=oneshot times fastslhdsa_sign;
// MODE=signer times fastslhdsa_signer_sign on a signer of THREADS threads and
// CACHE_LAYERS cached layers, built untimed by b_sign_prepare. HARDENING=unhardened
// times the *_unhardened functions instead (no signing self-checks); unset or
// HARDENING=hardened times the default, hardened ones.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver.h"
#include "fastslhdsa.h"

#define PARAM FASTSLHDSA_SHA2_128S
const size_t b_public_key_bytes = FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES;
const size_t b_secret_key_bytes = FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES;
const size_t b_signature_bytes = FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES;

static int signer_mode;
static int unhardened;
static uint32_t thread_count;
static int32_t cache_layers;
static void *signer_memory;

static int required_int(const char *name, int low, int high, int *out) {
    const char *text = getenv(name);
    if (text == NULL) { fprintf(stderr, "fastslhdsa driver: %s is not set\n", name); return 1; }
    const int value = atoi(text);
    if (value < low || value > high) { fprintf(stderr, "fastslhdsa driver: %s=%s out of range\n", name, text); return 1; }
    *out = value;
    return 0;
}

static int read_hardening(void) {
    const char *text = getenv("HARDENING");
    if (text == NULL || strcmp(text, "hardened") == 0) return 0;
    if (strcmp(text, "unhardened") == 0) { unhardened = 1; return 0; }
    fprintf(stderr, "fastslhdsa driver: unknown HARDENING %s\n", text);
    return 1;
}

int b_init(void) {
    if (fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) return 1;
    if (read_hardening()) return 1;
    const char *mode = getenv("MODE");
    if (mode == NULL) { fprintf(stderr, "fastslhdsa driver: MODE is not set\n"); return 1; }
    if (strcmp(mode, "oneshot") == 0) { signer_mode = 0; return 0; }
    if (strcmp(mode, "signer") != 0) { fprintf(stderr, "fastslhdsa driver: unknown MODE %s\n", mode); return 1; }
    signer_mode = 1;
    int threads = 0, layers = 0;
    if (required_int("THREADS", 1, FASTSLHDSA_THREADS_MAX, &threads)) return 1;
    if (required_int("CACHE_LAYERS", 0, FASTSLHDSA_CACHE_LAYERS_MAX, &layers)) return 1;
    thread_count = (uint32_t)threads;
    cache_layers = layers;
    fprintf(stderr, "fastslhdsa %s, cpu variant %s\n", fastslhdsa_version(), fastslhdsa_cpu_variant());
    return 0;
}

int b_keygen(uint8_t *public_key, uint8_t *secret_key) {
    return fastslhdsa_keygen(PARAM, public_key, b_public_key_bytes, secret_key, b_secret_key_bytes) != FASTSLHDSA_OK;
}

int b_sign_prepare(const uint8_t *public_key, const uint8_t *secret_key) {
    (void)public_key;
    if (!signer_mode) return 0;
    const size_t size = fastslhdsa_signer_size(PARAM, cache_layers);
    if (size == 0) return 1;
    signer_memory = malloc(size);
    if (signer_memory == NULL) return 1;
    const int32_t status =
        fastslhdsa_signer_init(signer_memory, size, PARAM, secret_key, b_secret_key_bytes, thread_count, cache_layers);
    if (status != FASTSLHDSA_OK) fprintf(stderr, "signer_init: %s\n", fastslhdsa_status_string(status));
    return status != FASTSLHDSA_OK;
}

int b_sign(uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len,
           const uint8_t *secret_key, const uint8_t *public_key) {
    (void)public_key;
    const size_t capacity = *signature_len;
    if (signer_mode) {
        if (unhardened)
            return fastslhdsa_signer_sign_unhardened(signer_memory, message, message_len, NULL, 0, signature, capacity,
                                                     signature_len) != FASTSLHDSA_OK;
        return fastslhdsa_signer_sign(signer_memory, message, message_len, NULL, 0, signature, capacity, signature_len) !=
               FASTSLHDSA_OK;
    }
    if (unhardened)
        return fastslhdsa_sign_unhardened(PARAM, secret_key, b_secret_key_bytes, message, message_len, NULL, 0, signature,
                                          capacity, signature_len) != FASTSLHDSA_OK;
    return fastslhdsa_sign(PARAM, secret_key, b_secret_key_bytes, message, message_len, NULL, 0, signature, capacity,
                           signature_len) != FASTSLHDSA_OK;
}

int b_verify(const uint8_t *signature, size_t signature_len, const uint8_t *message, size_t message_len,
             const uint8_t *public_key) {
    return fastslhdsa_verify(PARAM, public_key, b_public_key_bytes, message, message_len, NULL, 0, signature,
                             signature_len) != FASTSLHDSA_OK;
}

void b_finish(void) {
    if (signer_memory == NULL) return;
    if (fastslhdsa_signer_destroy(signer_memory) != FASTSLHDSA_OK) { fprintf(stderr, "signer_destroy failed\n"); exit(1); }
    free(signer_memory);
    signer_memory = NULL;
}
