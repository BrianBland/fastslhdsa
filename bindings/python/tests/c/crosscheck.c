/* Signs and verifies through the C ABI directly, for the Python cross-check test.
 *   crosscheck sign|sign-deterministic <param> <sk> <msg> <ctx> <sig-out>
 *   crosscheck verify <param> <pk> <msg> <ctx> <sig>     exit 0 valid, 1 invalid
 * Every argument after <param> is a file path. Other failures exit 2. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

enum { file_bytes_max = 1 << 20 };

static unsigned char sk_or_pk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
static unsigned char message[file_bytes_max];
static unsigned char context[file_bytes_max];
static unsigned char signature[FASTSLHDSA_SIGNATURE_BYTES_MAX + 1];

static size_t read_file(const char *path, unsigned char *buffer, size_t capacity) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) exit(2);
    size_t length = fread(buffer, 1, capacity, file);
    if (!feof(file) && fgetc(file) != EOF) exit(2);
    fclose(file);
    return length;
}

int main(int argc, char **argv) {
    if (argc != 7) return 2;
    if (fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) return 2;
    int32_t param = (int32_t)atoi(argv[2]);
    size_t key_length = read_file(argv[3], sk_or_pk, sizeof sk_or_pk);
    size_t message_length = read_file(argv[4], message, sizeof message);
    size_t context_length = read_file(argv[5], context, sizeof context);
    if (strcmp(argv[1], "verify") == 0) {
        size_t signature_length = read_file(argv[6], signature, sizeof signature);
        int32_t status = fastslhdsa_verify(param, sk_or_pk, key_length, message, message_length, context, context_length,
                                           signature, signature_length);
        if (status == FASTSLHDSA_OK) return 0;
        if (status == FASTSLHDSA_ERR_INVALID_SIGNATURE) return 1;
        return 2;
    }
    size_t signature_length = 0;
    int32_t status;
    if (strcmp(argv[1], "sign") == 0) {
        status = fastslhdsa_sign(param, sk_or_pk, key_length, message, message_length, context, context_length, signature,
                                 sizeof signature, &signature_length);
    } else if (strcmp(argv[1], "sign-deterministic") == 0) {
        status = fastslhdsa_sign_deterministic(param, sk_or_pk, key_length, message, message_length, context,
                                               context_length, signature, sizeof signature, &signature_length);
    } else {
        return 2;
    }
    if (status != FASTSLHDSA_OK) return 2;
    FILE *output = fopen(argv[6], "wb");
    if (output == NULL || fwrite(signature, 1, signature_length, output) != signature_length) return 2;
    return fclose(output) == 0 ? 0 : 2;
}
