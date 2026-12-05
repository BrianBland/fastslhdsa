// Shared timing harness for the C and C++ drivers of bench/compare.
// A driver supplies the b_* functions. The harness times every call with
// CLOCK_MONOTONIC and prints one JSON line with every sample in milliseconds:
// {"keygen_ms":[...],"sign_ms":[...],"verify_ms":[...],"verify_ok":true,"tamper_rejected":true}
// Environment: KEYGEN_RUNS, SIGN_RUNS, VERIFY_RUNS (required, positive).
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "driver.h"

enum { message_bytes = 32, runs_max = 100000, tamper_offset = 100 };

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

static int runs_from_env(const char *name) {
    const char *text = getenv(name);
    if (text == NULL) {
        fprintf(stderr, "harness: %s is not set\n", name);
        exit(2);
    }
    int runs = atoi(text);
    if (runs <= 0 || runs > runs_max) {
        fprintf(stderr, "harness: %s=%s is out of range\n", name, text);
        exit(2);
    }
    return runs;
}

static void print_samples(const char *name, const double *samples, int count) {
    printf("\"%s\":[", name);
    for (int index = 0; index < count; index++) printf(index ? ",%.6f" : "%.6f", samples[index]);
    printf("],");
}

static void fail(const char *what) {
    fprintf(stderr, "harness: %s failed\n", what);
    exit(1);
}

int main(void) {
    const int keygen_runs = runs_from_env("KEYGEN_RUNS");
    const int sign_runs = runs_from_env("SIGN_RUNS");
    const int verify_runs = runs_from_env("VERIFY_RUNS");
    if (b_init() != 0) fail("init");
    uint8_t *public_key = malloc(b_public_key_bytes);
    uint8_t *secret_key = malloc(b_secret_key_bytes);
    uint8_t *signature = malloc(b_signature_bytes);
    double *keygen_ms = malloc(sizeof(double) * (size_t)keygen_runs);
    double *sign_ms = malloc(sizeof(double) * (size_t)sign_runs);
    double *verify_ms = malloc(sizeof(double) * (size_t)verify_runs);
    if (!public_key || !secret_key || !signature || !keygen_ms || !sign_ms || !verify_ms) fail("malloc");
    uint8_t message[message_bytes];
    for (int index = 0; index < message_bytes; index++) message[index] = (uint8_t)(index * 7 + 1);

    if (b_keygen(public_key, secret_key) != 0) fail("warm-up keygen");
    for (int run = 0; run < keygen_runs; run++) {
        const double start = now_ms();
        if (b_keygen(public_key, secret_key) != 0) fail("keygen");
        keygen_ms[run] = now_ms() - start;
    }
    if (b_sign_prepare(public_key, secret_key) != 0) fail("sign prepare");
    size_t signature_len = b_signature_bytes;
    if (b_sign(signature, &signature_len, message, message_bytes, secret_key, public_key) != 0) fail("warm-up sign");
    for (int run = 0; run < sign_runs; run++) {
        signature_len = b_signature_bytes;
        const double start = now_ms();
        if (b_sign(signature, &signature_len, message, message_bytes, secret_key, public_key) != 0) fail("sign");
        sign_ms[run] = now_ms() - start;
    }
    if (signature_len != b_signature_bytes) fail("signature length");
    int verify_ok = b_verify(signature, signature_len, message, message_bytes, public_key) == 0;
    for (int run = 0; run < verify_runs; run++) {
        const double start = now_ms();
        if (b_verify(signature, signature_len, message, message_bytes, public_key) != 0) verify_ok = 0;
        verify_ms[run] = now_ms() - start;
    }
    signature[tamper_offset] ^= 1;
    const int tamper_rejected = b_verify(signature, signature_len, message, message_bytes, public_key) != 0;
    signature[tamper_offset] ^= 1;
    b_finish();

    printf("{");
    print_samples("keygen_ms", keygen_ms, keygen_runs);
    print_samples("sign_ms", sign_ms, sign_runs);
    print_samples("verify_ms", verify_ms, verify_runs);
    printf("\"verify_ok\":%s,\"tamper_rejected\":%s}\n", verify_ok ? "true" : "false", tamper_rejected ? "true" : "false");
    return verify_ok && tamper_rejected ? 0 : 1;
}
