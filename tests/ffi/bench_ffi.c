/* Timings through the C ABI: one-shot hedged signing, a signer handle on
 * a given thread count and cache depth, and verification.
 *
 * Usage: bench_ffi [param=1] [sign_runs=15] [verify_runs=101] [threads=1] [cache_layers=0]
 * Prints median and fastest milliseconds per operation. */
#define _POSIX_C_SOURCE 200809L
#include "fastslhdsa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { RUNS_MAX = 1001 };

static double now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec * 1e3 + (double)now.tv_nsec / 1e6;
}

/* CPU time of the calling thread: on a machine shared with other work it
 * moves far less than wall time for single-threaded operations. */
static double thread_cpu_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
    return (double)now.tv_sec * 1e3 + (double)now.tv_nsec / 1e6;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void report(const char *name, double *samples, int count) {
    qsort(samples, (size_t)count, sizeof(double), compare);
    printf("%-14s median %9.3f ms  fastest %9.3f ms  (%d runs)\n", name, samples[count / 2], samples[0], count);
}

static double samples[RUNS_MAX];
static double cpu_samples[RUNS_MAX];
static uint8_t signature[FASTSLHDSA_SIGNATURE_BYTES_MAX];
static uint8_t signer_memory[FASTSLHDSA_SIGNER_BYTES_MAX];

static int fail(const char *what, int32_t status) {
    fprintf(stderr, "%s: %s\n", what, fastslhdsa_status_string(status));
    return 1;
}

int main(int argc, char **argv) {
    int32_t param = argc > 1 ? atoi(argv[1]) : FASTSLHDSA_SHA2_128S;
    int sign_runs = argc > 2 ? atoi(argv[2]) : 15;
    int verify_runs = argc > 3 ? atoi(argv[3]) : 101;
    uint32_t threads = argc > 4 ? (uint32_t)atoi(argv[4]) : 1;
    int32_t layers = argc > 5 ? atoi(argv[5]) : 0;
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    uint8_t message[32];
    size_t pk_len = fastslhdsa_public_key_bytes(param), sk_len = fastslhdsa_secret_key_bytes(param), sig_len = 0;
    double start, cpu_start;
    int32_t status;
    int run;
    if (sign_runs < 1 || sign_runs > RUNS_MAX || verify_runs < 1 || verify_runs > RUNS_MAX) return 2;
    memset(message, 0x42, sizeof(message));
    printf("%s, cpu variant %s, signer threads %u, cache layers %d\n", fastslhdsa_param_name(param), fastslhdsa_cpu_variant(),
           threads, layers);
    status = fastslhdsa_keygen(param, pk, pk_len, sk, sk_len);
    if (status != FASTSLHDSA_OK) return fail("keygen", status);
    for (run = 0; run < sign_runs; run++) {
        message[0] = (uint8_t)run;
        start = now_ms();
        cpu_start = thread_cpu_ms();
        status = fastslhdsa_sign(param, sk, sk_len, message, sizeof(message), NULL, 0, signature, sizeof(signature), &sig_len);
        cpu_samples[run] = thread_cpu_ms() - cpu_start;
        samples[run] = now_ms() - start;
        if (status != FASTSLHDSA_OK) return fail("sign", status);
    }
    report("sign", samples, sign_runs);
    report("sign cpu", cpu_samples, sign_runs);
    start = now_ms();
    status = fastslhdsa_signer_init(signer_memory, fastslhdsa_signer_size(param, layers), param, sk, sk_len, threads, layers);
    printf("signer init    %9.3f ms\n", now_ms() - start);
    if (status != FASTSLHDSA_OK) return fail("signer init", status);
    for (run = 0; run < sign_runs; run++) {
        message[0] = (uint8_t)run;
        start = now_ms();
        status = fastslhdsa_signer_sign(signer_memory, message, sizeof(message), NULL, 0, signature, sizeof(signature), &sig_len);
        samples[run] = now_ms() - start;
        if (status != FASTSLHDSA_OK) return fail("signer sign", status);
    }
    report("signer sign", samples, sign_runs);
    status = fastslhdsa_signer_destroy(signer_memory);
    if (status != FASTSLHDSA_OK) return fail("signer destroy", status);
    for (run = 0; run < verify_runs; run++) {
        start = now_ms();
        cpu_start = thread_cpu_ms();
        status = fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), NULL, 0, signature, sig_len);
        cpu_samples[run] = thread_cpu_ms() - cpu_start;
        samples[run] = now_ms() - start;
        if (status != FASTSLHDSA_OK) return fail("verify", status);
    }
    report("verify", samples, verify_runs);
    report("verify cpu", cpu_samples, verify_runs);
    return 0;
}
