/*
 * Latency of SLH-DSA-SHA2-128s through the C ABI, the baseline of the Java
 * binding's Bench: cbench <sign|signer1|signer4|verify> <iterations>.
 * Prints "operation median_us min_us" after one untimed warm-up call.
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fastslhdsa.h"

#define PARAM FASTSLHDSA_SHA2_128S
#define PK_BYTES FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES
#define SK_BYTES FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES
#define SEED_BYTES FASTSLHDSA_SHA2_128S_SEED_BYTES
#define SIG_BYTES FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES
#define MESSAGE_BYTES 32
#define ITERATIONS_MAX 100000

static uint8_t pk[PK_BYTES], sk[SK_BYTES], sig[SIG_BYTES], message[MESSAGE_BYTES];
static void *signer;
static long long samples[ITERATIONS_MAX];

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int run(const char *operation) {
    size_t sig_len = 0;
    if (strcmp(operation, "sign") == 0) return fastslhdsa_sign(PARAM, sk, SK_BYTES, message, MESSAGE_BYTES, NULL, 0, sig, SIG_BYTES, &sig_len);
    if (strcmp(operation, "verify") == 0) return fastslhdsa_verify(PARAM, pk, PK_BYTES, message, MESSAGE_BYTES, NULL, 0, sig, SIG_BYTES);
    return fastslhdsa_signer_sign(signer, message, MESSAGE_BYTES, NULL, 0, sig, SIG_BYTES, &sig_len);
}

static int compare(const void *a, const void *b) {
    long long x = *(const long long *)a, y = *(const long long *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    const char *operation = argc > 1 ? argv[1] : "verify";
    int iterations = argc > 2 ? atoi(argv[2]) : 50;
    if (iterations < 1 || iterations > ITERATIONS_MAX) return 2;
    uint8_t seed[SEED_BYTES];
    for (int index = 0; index < SEED_BYTES; index++) seed[index] = (uint8_t)index;
    if (fastslhdsa_keygen_from_seed(PARAM, seed, SEED_BYTES, pk, PK_BYTES, sk, SK_BYTES) != 0) return 2;
    size_t sig_len = 0;
    if (fastslhdsa_sign_deterministic(PARAM, sk, SK_BYTES, message, MESSAGE_BYTES, NULL, 0, sig, SIG_BYTES, &sig_len) != 0) return 2;
    int signer_threads = strcmp(operation, "signer1") == 0 ? 1 : (strcmp(operation, "signer4") == 0 ? 4 : 0);
    if (signer_threads != 0) {
        size_t size = fastslhdsa_signer_size(PARAM, FASTSLHDSA_CACHE_LAYERS_MAX);
        signer = malloc(size);
        if (signer == NULL) return 2;
        if (fastslhdsa_signer_init(signer, size, PARAM, sk, SK_BYTES, (uint32_t)signer_threads, FASTSLHDSA_CACHE_LAYERS_MAX) != 0) return 2;
    }
    if (run(operation) != 0) return 2;
    for (int index = 0; index < iterations; index++) {
        long long start = now_ns();
        if (run(operation) != 0) return 2;
        samples[index] = now_ns() - start;
    }
    qsort(samples, (size_t)iterations, sizeof(samples[0]), compare);
    printf("%s %.1f %.1f\n", operation, samples[iterations / 2] / 1000.0, samples[0] / 1000.0);
    if (signer != NULL && fastslhdsa_signer_destroy(signer) != 0) return 2;
    free(signer);
    return 0;
}
