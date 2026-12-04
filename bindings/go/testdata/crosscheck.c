/* Signs and verifies with the C API directly, for the Go binding's tests.
 *   crosscheck verify <param> <pk> <msg> <ctx> <sig>      exit 0 valid, 1 invalid, 2 error
 *   crosscheck sign <param> <sk> <msg> <ctx> <sig-out>    deterministic; exit 0 or 2
 * Every argument after <param> is a file path. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fastslhdsa.h"

#define FILE_BYTES_MAX (1u << 20)

static unsigned char *read_file(const char *path, size_t *length) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) return NULL;
    unsigned char *data = malloc(FILE_BYTES_MAX);
    if (data == NULL) { fclose(file); return NULL; }
    *length = fread(data, 1, FILE_BYTES_MAX, file);
    fclose(file);
    return data;
}

int main(int argc, char **argv) {
    if (argc != 7 || fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) return 2;
    int32_t param = (int32_t)atoi(argv[2]);
    size_t key_len = 0, msg_len = 0, ctx_len = 0;
    unsigned char *key = read_file(argv[3], &key_len);
    unsigned char *msg = read_file(argv[4], &msg_len);
    unsigned char *ctx = read_file(argv[5], &ctx_len);
    if (key == NULL || msg == NULL || ctx == NULL) return 2;
    if (strcmp(argv[1], "verify") == 0) {
        size_t sig_len = 0;
        unsigned char *sig = read_file(argv[6], &sig_len);
        if (sig == NULL) return 2;
        int32_t status = fastslhdsa_verify(param, key, key_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
        if (status == FASTSLHDSA_OK) return 0;
        if (status == FASTSLHDSA_ERR_INVALID_SIGNATURE) return 1;
        fprintf(stderr, "verify: %s\n", fastslhdsa_status_string(status));
        return 2;
    }
    if (strcmp(argv[1], "sign") == 0) {
        static unsigned char sig[FASTSLHDSA_SIGNATURE_BYTES_MAX];
        size_t sig_len = 0;
        int32_t status = fastslhdsa_sign_deterministic(param, key, key_len, msg, msg_len, ctx, ctx_len, sig, sizeof sig, &sig_len);
        if (status != FASTSLHDSA_OK) {
            fprintf(stderr, "sign: %s\n", fastslhdsa_status_string(status));
            return 2;
        }
        FILE *out = fopen(argv[6], "wb");
        if (out == NULL || fwrite(sig, 1, sig_len, out) != sig_len) return 2;
        return fclose(out) == 0 ? 0 : 2;
    }
    return 2;
}
