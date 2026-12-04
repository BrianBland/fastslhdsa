/* The C API side of the binding's benchmarks: SHA2-128s, 32-byte message.
 *   bench <sign|signer1|signer4|verify> <iterations>
 * prints "<op> <ns per op>" (setup excluded). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "fastslhdsa.h"

#define PARAM FASTSLHDSA_SHA2_128S

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void check(int32_t status, const char *what) {
    if (status != FASTSLHDSA_OK) {
        fprintf(stderr, "%s: %s\n", what, fastslhdsa_status_string(status));
        exit(2);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *op = argv[1];
    long iterations = atol(argv[2]);
    static unsigned char pk[FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES], sk[FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES];
    static unsigned char sig[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES], msg[32];
    size_t sig_len = 0;
    check(fastslhdsa_keygen(PARAM, pk, sizeof pk, sk, sizeof sk), "keygen");
    void *signer = NULL;
    if (strncmp(op, "signer", 6) == 0) {
        uint32_t threads = (uint32_t)atoi(op + 6);
        size_t size = fastslhdsa_signer_size(PARAM, 2);
        signer = malloc(size);
        check(fastslhdsa_signer_init(signer, size, PARAM, sk, sizeof sk, threads, 2), "signer_init");
    }
    check(fastslhdsa_sign(PARAM, sk, sizeof sk, msg, sizeof msg, NULL, 0, sig, sizeof sig, &sig_len), "sign");
    double start = now_ns();
    for (long i = 0; i < iterations; i++) {
        if (strcmp(op, "sign") == 0) {
            check(fastslhdsa_sign(PARAM, sk, sizeof sk, msg, sizeof msg, NULL, 0, sig, sizeof sig, &sig_len), "sign");
        } else if (strcmp(op, "verify") == 0) {
            check(fastslhdsa_verify(PARAM, pk, sizeof pk, msg, sizeof msg, NULL, 0, sig, sig_len), "verify");
        } else if (signer != NULL) {
            check(fastslhdsa_signer_sign(signer, msg, sizeof msg, NULL, 0, sig, sizeof sig, &sig_len), "signer_sign");
        } else {
            return 2;
        }
    }
    double elapsed = now_ns() - start;
    if (signer != NULL) check(fastslhdsa_signer_destroy(signer), "destroy");
    printf("%s %.0f\n", op, elapsed / (double)iterations);
    return 0;
}
