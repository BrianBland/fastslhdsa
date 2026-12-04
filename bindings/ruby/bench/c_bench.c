/* Latency of the C API for one operation, the reference for the Ruby
 * binding's overhead (bench/compare.rb). Usage: c_bench <op> <iterations>
 * with op one of sign, signer1, signer4, verify. Prints the median and the
 * minimum in microseconds. Build: zig cc -O2 c_bench.c -I include -L lib -lfastslhdsa */
#include <fastslhdsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SET FASTSLHDSA_SHA2_128S
#define PK_BYTES FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES
#define SK_BYTES FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES
#define SIG_BYTES FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES
#define ITERATIONS_MAX 10000

static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void check(int32_t status) {
    if (status != FASTSLHDSA_OK) {
        fprintf(stderr, "status %d: %s\n", status, fastslhdsa_status_string(status));
        exit(1);
    }
}

int main(int argc, char **argv) {
    static double samples[ITERATIONS_MAX];
    static uint8_t pk[PK_BYTES], sk[SK_BYTES], sig[SIG_BYTES];
    const uint8_t msg[32] = "benchmark message 32 bytes long";
    size_t sig_len = 0;
    if (argc != 3) return 2;
    const char *op = argv[1];
    int iterations = atoi(argv[2]);
    if (iterations < 1 || iterations > ITERATIONS_MAX) return 2;
    check(fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION));
    check(fastslhdsa_keygen(SET, pk, PK_BYTES, sk, SK_BYTES));
    check(fastslhdsa_sign(SET, sk, SK_BYTES, msg, sizeof msg, NULL, 0, sig, SIG_BYTES, &sig_len));
    void *signer = NULL;
    int threads = strcmp(op, "signer1") == 0 ? 1 : strcmp(op, "signer4") == 0 ? 4 : 0;
    if (threads) {
        size_t size = fastslhdsa_signer_size(SET, 2);
        signer = malloc(size);
        check(fastslhdsa_signer_init(signer, size, SET, sk, SK_BYTES, (uint32_t)threads, 2));
    }
    for (int i = 0; i < iterations; i++) {
        double start = now_us();
        if (strcmp(op, "sign") == 0) {
            check(fastslhdsa_sign(SET, sk, SK_BYTES, msg, sizeof msg, NULL, 0, sig, SIG_BYTES, &sig_len));
        } else if (threads) {
            check(fastslhdsa_signer_sign(signer, msg, sizeof msg, NULL, 0, sig, SIG_BYTES, &sig_len));
        } else if (strcmp(op, "verify") == 0) {
            check(fastslhdsa_verify(SET, pk, PK_BYTES, msg, sizeof msg, NULL, 0, sig, SIG_BYTES));
        } else {
            return 2;
        }
        samples[i] = now_us() - start;
    }
    if (signer) {
        check(fastslhdsa_signer_destroy(signer));
        free(signer);
    }
    qsort(samples, (size_t)iterations, sizeof samples[0], compare);
    printf("%.1f %.1f\n", samples[iterations / 2], samples[0]);
    return 0;
}
