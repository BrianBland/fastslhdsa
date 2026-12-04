/* Times SLH-DSA-SHA2-128s operations through the C ABI, for scripts/bench.py.
 *   bench_c <operation> <iterations>
 * operation: sign | signer1 | signer4 | verify. Prints one line per iteration:
 * nanoseconds. Exits 2 on any failure. */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fastslhdsa.h"

enum { param = FASTSLHDSA_SHA2_128S };

static unsigned char public_key[FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES];
static unsigned char secret_key[FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES];
static unsigned char signature[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
static const unsigned char message[32] = "benchmark message of 32 bytes..";

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int iterations = atoi(argv[2]);
    size_t length = 0;
    if (fastslhdsa_keygen(param, public_key, sizeof public_key, secret_key, sizeof secret_key) != FASTSLHDSA_OK) return 2;
    if (fastslhdsa_sign(param, secret_key, sizeof secret_key, message, sizeof message, NULL, 0, signature, sizeof signature,
                        &length) != FASTSLHDSA_OK)
        return 2;
    void *signer = NULL;
    int threads = strcmp(argv[1], "signer1") == 0 ? 1 : strcmp(argv[1], "signer4") == 0 ? 4 : 0;
    if (threads != 0) {
        size_t size = fastslhdsa_signer_size(param, 2);
        signer = malloc(size);
        if (signer == NULL) return 2;
        if (fastslhdsa_signer_init(signer, size, param, secret_key, sizeof secret_key, (uint32_t)threads, 2) != FASTSLHDSA_OK)
            return 2;
    }
    for (int i = 0; i < iterations; i++) {
        long long start = now_ns();
        int32_t status;
        if (signer != NULL) {
            status = fastslhdsa_signer_sign(signer, message, sizeof message, NULL, 0, signature, sizeof signature, &length);
        } else if (strcmp(argv[1], "sign") == 0) {
            status = fastslhdsa_sign(param, secret_key, sizeof secret_key, message, sizeof message, NULL, 0, signature,
                                     sizeof signature, &length);
        } else if (strcmp(argv[1], "verify") == 0) {
            status = fastslhdsa_verify(param, public_key, sizeof public_key, message, sizeof message, NULL, 0, signature,
                                       sizeof signature);
        } else {
            return 2;
        }
        long long elapsed = now_ns() - start;
        if (status != FASTSLHDSA_OK) return 2;
        printf("%lld\n", elapsed);
    }
    if (signer != NULL && fastslhdsa_signer_destroy(signer) != FASTSLHDSA_OK) return 2;
    free(signer);
    return 0;
}
