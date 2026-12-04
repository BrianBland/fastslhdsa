/*
 * Calls the fastslhdsa C library directly, for the binding's cross-check
 * tests. Arguments and output are lowercase or uppercase hex.
 *   crosscheck sign <param> <sk> <msg> <ctx>         prints a hedged signature
 *   crosscheck verify <param> <pk> <msg> <ctx> <sig> exit 0 valid, 1 invalid
 * Exit status 2 for any other failure.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes hex into a malloc buffer (at least one byte); exits on bad input. */
static uint8_t *decode(const char *hex, size_t *len_out) {
    size_t hex_len = strlen(hex);
    if (hex_len % 2 != 0) exit(2);
    size_t len = hex_len / 2;
    uint8_t *out = (uint8_t *)malloc(len + 1);
    if (out == NULL) exit(2);
    for (size_t index = 0; index < len; index++) {
        int high = hex_value(hex[2 * index]);
        int low = hex_value(hex[2 * index + 1]);
        if (high < 0 || low < 0) exit(2);
        out[index] = (uint8_t)(high * 16 + low);
    }
    *len_out = len;
    return out;
}

int main(int argc, char **argv) {
    if (fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) return 2;
    if (argc == 6 && strcmp(argv[1], "sign") == 0) {
        int32_t param = (int32_t)atoi(argv[2]);
        size_t sk_len, msg_len, ctx_len, sig_len = 0;
        uint8_t *sk = decode(argv[3], &sk_len);
        uint8_t *msg = decode(argv[4], &msg_len);
        uint8_t *ctx = decode(argv[5], &ctx_len);
        size_t capacity = fastslhdsa_signature_bytes(param);
        uint8_t *sig = (uint8_t *)malloc(capacity + 1);
        if (sig == NULL) return 2;
        int32_t status = fastslhdsa_sign(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig, capacity, &sig_len);
        if (status != FASTSLHDSA_OK) {
            fprintf(stderr, "%s\n", fastslhdsa_status_string(status));
            return 2;
        }
        for (size_t index = 0; index < sig_len; index++) printf("%02x", sig[index]);
        printf("\n");
        return 0;
    }
    if (argc == 7 && strcmp(argv[1], "verify") == 0) {
        int32_t param = (int32_t)atoi(argv[2]);
        size_t pk_len, msg_len, ctx_len, sig_len;
        uint8_t *pk = decode(argv[3], &pk_len);
        uint8_t *msg = decode(argv[4], &msg_len);
        uint8_t *ctx = decode(argv[5], &ctx_len);
        uint8_t *sig = decode(argv[6], &sig_len);
        int32_t status = fastslhdsa_verify(param, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
        if (status == FASTSLHDSA_OK) return 0;
        if (status == FASTSLHDSA_ERR_INVALID_SIGNATURE) return 1;
        fprintf(stderr, "%s\n", fastslhdsa_status_string(status));
        return 2;
    }
    fprintf(stderr, "usage: crosscheck sign <param> <sk> <msg> <ctx> | verify <param> <pk> <msg> <ctx> <sig>\n");
    return 2;
}
