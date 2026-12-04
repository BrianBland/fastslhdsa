/* The same measurements as bench.mjs, through the C ABI directly. */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fastslhdsa.h"

#define ITERATIONS_MAX 1000

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static uint8_t pk[32], sk[64], msg[32], sig[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
static double times[ITERATIONS_MAX];

typedef int32_t (*Op)(void *);
static int32_t op_sign(void *unused) {
    (void)unused;
    size_t len;
    return fastslhdsa_sign(1, sk, 64, msg, 32, NULL, 0, sig, sizeof sig, &len);
}
static int32_t op_signer(void *signer) {
    size_t len;
    return fastslhdsa_signer_sign(signer, msg, 32, NULL, 0, sig, sizeof sig, &len);
}
static int32_t op_verify(void *unused) {
    (void)unused;
    return fastslhdsa_verify(1, pk, 32, msg, 32, NULL, 0, sig, sizeof sig);
}

static double median(int iterations, Op op, void *arg) {
    for (int i = 0; i < iterations; i++) {
        double started = now_ms();
        if (op(arg) != FASTSLHDSA_OK) exit(3);
        times[i] = now_ms() - started;
    }
    qsort(times, iterations, sizeof times[0], compare);
    return times[iterations / 2];
}

int main(int argc, char **argv) {
    int iterations = argc > 1 ? atoi(argv[1]) : 20;
    if (iterations < 1 || iterations > ITERATIONS_MAX) return 2;
    uint8_t seed[48];
    memset(seed, 1, sizeof seed);
    memset(msg, 7, sizeof msg);
    if (fastslhdsa_keygen_from_seed(1, seed, 48, pk, 32, sk, 64) != FASTSLHDSA_OK) return 3;
    op_sign(NULL);
    printf("{\"backend\":\"c\",\"sign_oneshot_ms\":%.4f", median(iterations, op_sign, NULL));
    const uint32_t thread_counts[] = {1, 4};
    for (int t = 0; t < 2; t++) {
        size_t size = fastslhdsa_signer_size(1, 2);
        void *memory = malloc(size);
        if (fastslhdsa_signer_init(memory, size, 1, sk, 64, thread_counts[t], 2) != FASTSLHDSA_OK) return 3;
        op_signer(memory);
        printf(",\"signer_t%u_ms\":%.4f", thread_counts[t], median(iterations, op_signer, memory));
        fastslhdsa_signer_destroy(memory);
        free(memory);
    }
    op_sign(NULL);
    printf(",\"verify_ms\":%.4f}\n", median(iterations, op_verify, NULL));
    return 0;
}
