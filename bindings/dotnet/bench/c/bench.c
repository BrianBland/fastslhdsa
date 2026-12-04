/* bench <sign|signer1|signer4|verify> <iterations>: median and minimum latency in
 * microseconds of one SLH-DSA-SHA2-128s operation through the C ABI (shared library),
 * the baseline for bindings/dotnet/bench/FastSlhDsa.Bench. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fastslhdsa.h"

#define PARAM FASTSLHDSA_SHA2_128S
#define ITERATIONS_MAX 100000

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static uint8_t pk[FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES];
static uint8_t sk[FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES];
static uint8_t sig[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
static uint8_t out[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
static uint8_t msg[32];
static void *signer;
static int op;

static void check(int32_t status) {
    if (status != FASTSLHDSA_OK) {
        fprintf(stderr, "status %d: %s\n", status, fastslhdsa_status_string(status));
        exit(1);
    }
}

static void run(void) {
    size_t len = 0;
    if (op == 0) check(fastslhdsa_sign(PARAM, sk, sizeof sk, msg, sizeof msg, NULL, 0, out, sizeof out, &len));
    if (op == 1) check(fastslhdsa_signer_sign(signer, msg, sizeof msg, NULL, 0, out, sizeof out, &len));
    if (op == 2) check(fastslhdsa_verify(PARAM, pk, sizeof pk, msg, sizeof msg, NULL, 0, sig, sizeof sig));
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int iterations = atoi(argv[2]);
    if (iterations < 1 || iterations > ITERATIONS_MAX) return 2;
    check(fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION));
    uint8_t seed[FASTSLHDSA_SHA2_128S_SEED_BYTES];
    for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)i;
    check(fastslhdsa_keygen_from_seed(PARAM, seed, sizeof seed, pk, sizeof pk, sk, sizeof sk));
    size_t len = 0;
    check(fastslhdsa_sign_deterministic(PARAM, sk, sizeof sk, msg, sizeof msg, NULL, 0, sig, sizeof sig, &len));
    if (strcmp(argv[1], "sign") == 0) op = 0;
    else if (strcmp(argv[1], "signer1") == 0 || strcmp(argv[1], "signer4") == 0) op = 1;
    else if (strcmp(argv[1], "verify") == 0) op = 2;
    else return 2;
    if (op == 1) {
        uint32_t threads = strcmp(argv[1], "signer4") == 0 ? 4 : 1;
        size_t size = fastslhdsa_signer_size(PARAM, 2);
        signer = malloc(size);
        if (signer == NULL) return 1;
        check(fastslhdsa_signer_init(signer, size, PARAM, sk, sizeof sk, threads, 2));
    }
    int warmup = iterations / 5 < 3 ? 3 : iterations / 5;
    for (int i = 0; i < warmup; i++) run();
    double *samples = malloc(sizeof(double) * (size_t)iterations);
    if (samples == NULL) return 1;
    for (int i = 0; i < iterations; i++) {
        double start = now_us();
        run();
        samples[i] = now_us() - start;
    }
    qsort(samples, (size_t)iterations, sizeof(double), compare);
    printf("c %s median_us=%.1f min_us=%.1f\n", argv[1], samples[iterations / 2], samples[0]);
    if (op == 1) check(fastslhdsa_signer_destroy(signer));
    return 0;
}
