/* Signs and verifies through the C ABI directly, for the binding's
 * cross-check test. Usage:
 *   c_helper sign|sign-deterministic <param> <sk hex> <msg hex> <ctx hex>  -> signature hex
 *   c_helper verify <param> <pk hex> <msg hex> <ctx hex> <sig hex>          -> status */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

#define HEX_INPUT_BYTES_MAX 65536

static size_t from_hex(const char *text, uint8_t *out, size_t capacity) {
    size_t len = strlen(text) / 2;
    if (len > capacity) exit(2);
    for (size_t i = 0; i < len; i++) {
        unsigned value;
        if (sscanf(text + 2 * i, "%2x", &value) != 1) exit(2);
        out[i] = (uint8_t)value;
    }
    return len;
}

static uint8_t key[HEX_INPUT_BYTES_MAX], msg[HEX_INPUT_BYTES_MAX], ctx[HEX_INPUT_BYTES_MAX], sig[HEX_INPUT_BYTES_MAX];

int main(int argc, char **argv) {
    if (argc < 6 || fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) return 2;
    int32_t param = atoi(argv[2]);
    size_t key_len = from_hex(argv[3], key, sizeof key);
    size_t msg_len = from_hex(argv[4], msg, sizeof msg);
    size_t ctx_len = from_hex(argv[5], ctx, sizeof ctx);
    if (strcmp(argv[1], "verify") == 0 && argc == 7) {
        size_t sig_len = from_hex(argv[6], sig, sizeof sig);
        printf("%d\n", fastslhdsa_verify(param, key, key_len, msg, msg_len, ctx, ctx_len, sig, sig_len));
        return 0;
    }
    size_t sig_len = 0;
    int32_t status;
    if (strcmp(argv[1], "sign") == 0) {
        status = fastslhdsa_sign(param, key, key_len, msg, msg_len, ctx, ctx_len, sig, sizeof sig, &sig_len);
    } else if (strcmp(argv[1], "sign-deterministic") == 0) {
        status = fastslhdsa_sign_deterministic(param, key, key_len, msg, msg_len, ctx, ctx_len, sig, sizeof sig, &sig_len);
    } else {
        return 2;
    }
    if (status != FASTSLHDSA_OK) return 3;
    for (size_t i = 0; i < sig_len; i++) printf("%02X", sig[i]);
    printf("\n");
    return 0;
}
