/* C ABI tests of fastslhdsa, linked against the static and the shared
 * library: ACVP vectors through the C API, round trips of all twelve
 * parameter sets, every error path with output zeroing, signer handles on 1
 * and 4 threads, concurrent-use detection and a randomized boundary test.
 *
 * Usage: test_ffi <kat file from tools/ffi/katgen.zig> [quick|full] [variant=<name>]
 * quick (emulated targets) round-trips only the fast sets and SHA2-128s;
 * variant= requires that CPU variant to be the one the library picked. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include "fastslhdsa.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <pthread.h>
#define HAVE_THREADS 1
#endif

static int failures = 0;
static int checks = 0;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        checks++;                                                                         \
        if (!(condition)) {                                                               \
            failures++;                                                                   \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
        }                                                                                 \
    } while (0)

#define CHECK_STATUS(expected, call)                                                                    \
    do {                                                                                                \
        int32_t status_ = (call);                                                                       \
        checks++;                                                                                       \
        if (status_ != (expected)) {                                                                    \
            failures++;                                                                                 \
            fprintf(stderr, "%s:%d: %s returned %d (%s), expected %d\n", __FILE__, __LINE__, #call,     \
                    (int)status_, fastslhdsa_status_string(status_), (int)(expected));                  \
        }                                                                                               \
    } while (0)

enum { PARAM_COUNT = 12, PREHASH_COUNT = 12, POISON = 0xA5 };

static int is_zero(const uint8_t *bytes, size_t len) {
    size_t index;
    for (index = 0; index < len; index++) {
        if (bytes[index] != 0) return 0;
    }
    return 1;
}

/* xorshift64*: deterministic randomized inputs. */
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t next_random(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545f4914f6cdd1dull;
}
static void random_bytes(uint8_t *out, size_t len) {
    size_t index;
    for (index = 0; index < len; index++) out[index] = (uint8_t)(next_random() >> 56);
}

static int is_fast_set(int32_t param) { return param % 2 == 0; }

/* ------------------------------------------------------------ KAT file */

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Decodes a hex field ("-" is empty) into out; returns its length or -1. */
static long decode_hex(const char *hex, uint8_t *out, size_t capacity) {
    size_t length = strlen(hex);
    size_t index;
    if (strcmp(hex, "-") == 0) return 0;
    if (length % 2 != 0 || length / 2 > capacity) return -1;
    for (index = 0; index < length / 2; index++) {
        int high = hex_value(hex[2 * index]);
        int low = hex_value(hex[2 * index + 1]);
        if (high < 0 || low < 0) return -1;
        out[index] = (uint8_t)(high * 16 + low);
    }
    return (long)(length / 2);
}

static int32_t prehash_named(const char *name) {
    static const char *const names[PREHASH_COUNT] = {
        "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA2-512/224", "SHA2-512/256",
        "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128",    "SHAKE-256",
    };
    int32_t index;
    if (strcmp(name, "pure") == 0) return 0;
    for (index = 0; index < PREHASH_COUNT; index++) {
        if (strcmp(names[index], name) == 0) return index + 1;
    }
    return -1;
}

enum { LINE_BYTES_MAX = 1 << 22, FIELD_BYTES_MAX = 1 << 21, FIELDS_MAX = 8 };

static char kat_line[LINE_BYTES_MAX];
static uint8_t kat_message[FIELD_BYTES_MAX];
static uint8_t kat_signature[FASTSLHDSA_SIGNATURE_BYTES_MAX];
static uint8_t kat_produced[FASTSLHDSA_SIGNATURE_BYTES_MAX];

static void kat_keygen(int32_t param, char **fields) {
    uint8_t seed[FASTSLHDSA_SEED_BYTES_MAX], sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX], pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    uint8_t out_sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX], out_pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    long seed_len = decode_hex(fields[2], seed, sizeof(seed));
    long sk_len = decode_hex(fields[3], sk, sizeof(sk));
    long pk_len = decode_hex(fields[4], pk, sizeof(pk));
    CHECK(seed_len > 0 && sk_len > 0 && pk_len > 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen_from_seed(param, seed, (size_t)seed_len, out_pk, (size_t)pk_len, out_sk,
                                                            (size_t)sk_len));
    CHECK(memcmp(out_sk, sk, (size_t)sk_len) == 0);
    CHECK(memcmp(out_pk, pk, (size_t)pk_len) == 0);
}

/* The *_unhardened functions give the KAT signature too, one-shot and on the signer. */
static void kat_siggen_unhardened(int32_t param, int32_t prehash, const uint8_t *sk, size_t sk_len, size_t message_len,
                                  const uint8_t *context, size_t context_len, size_t signature_len, void *signer) {
    size_t produced_len = 0;
    memset(kat_produced, 0, sizeof(kat_produced));
    if (prehash == 0) {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic_unhardened(param, sk, sk_len, kat_message, message_len, context,
                                                                             context_len, kat_produced, sizeof(kat_produced),
                                                                             &produced_len));
    } else {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash_deterministic_unhardened(
                                        param, prehash, sk, sk_len, kat_message, message_len, context, context_len,
                                        kat_produced, sizeof(kat_produced), &produced_len));
    }
    CHECK(produced_len == signature_len && memcmp(kat_produced, kat_signature, signature_len) == 0);
    if (signer == NULL) return;
    memset(kat_produced, 0, sizeof(kat_produced));
    if (prehash == 0) {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_deterministic_unhardened(signer, kat_message, message_len, context,
                                                                                    context_len, kat_produced,
                                                                                    sizeof(kat_produced), &produced_len));
    } else {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash_deterministic_unhardened(
                                        signer, prehash, kat_message, message_len, context, context_len, kat_produced,
                                        sizeof(kat_produced), &produced_len));
    }
    CHECK(produced_len == signature_len && memcmp(kat_produced, kat_signature, signature_len) == 0);
}

static void kat_siggen(int32_t param, char **fields, void *signer) {
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX], context[256];
    int32_t prehash = prehash_named(fields[2]);
    long sk_len = decode_hex(fields[3], sk, sizeof(sk));
    long message_len = decode_hex(fields[4], kat_message, sizeof(kat_message));
    long context_len = decode_hex(fields[5], context, sizeof(context));
    long signature_len = decode_hex(fields[6], kat_signature, sizeof(kat_signature));
    size_t produced_len = 0;
    CHECK(prehash >= 0 && sk_len > 0 && message_len >= 0 && context_len >= 0 && signature_len > 0);
    if (prehash == 0) {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, sk, (size_t)sk_len, kat_message, (size_t)message_len,
                                                                  context, (size_t)context_len, kat_produced,
                                                                  sizeof(kat_produced), &produced_len));
    } else {
        CHECK_STATUS(FASTSLHDSA_OK,
                     fastslhdsa_sign_prehash_deterministic(param, prehash, sk, (size_t)sk_len, kat_message,
                                                           (size_t)message_len, context, (size_t)context_len,
                                                           kat_produced, sizeof(kat_produced), &produced_len));
    }
    CHECK(produced_len == (size_t)signature_len);
    CHECK(memcmp(kat_produced, kat_signature, (size_t)signature_len) == 0);
    kat_siggen_unhardened(param, prehash, sk, (size_t)sk_len, (size_t)message_len, context, (size_t)context_len,
                          (size_t)signature_len, signer);
    if (signer == NULL) return;
    if (prehash == 0) {
        CHECK_STATUS(FASTSLHDSA_OK,
                     fastslhdsa_signer_sign_deterministic(signer, kat_message, (size_t)message_len, context,
                                                          (size_t)context_len, kat_produced, sizeof(kat_produced),
                                                          &produced_len));
    } else {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash_deterministic(
                                        signer, prehash, kat_message, (size_t)message_len, context, (size_t)context_len,
                                        kat_produced, sizeof(kat_produced), &produced_len));
    }
    CHECK(memcmp(kat_produced, kat_signature, (size_t)signature_len) == 0);
}

static void kat_sigver(int32_t param, char **fields) {
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], context[256];
    int32_t prehash = prehash_named(fields[2]);
    long pk_len = decode_hex(fields[3], pk, sizeof(pk));
    long message_len = decode_hex(fields[4], kat_message, sizeof(kat_message));
    long context_len = decode_hex(fields[5], context, sizeof(context));
    long signature_len = decode_hex(fields[6], kat_signature, sizeof(kat_signature));
    int32_t expected = strcmp(fields[7], "1") == 0 ? FASTSLHDSA_OK : FASTSLHDSA_ERR_INVALID_SIGNATURE;
    CHECK(prehash >= 0 && pk_len > 0 && message_len >= 0 && context_len >= 0 && signature_len >= 0);
    if (prehash == 0) {
        CHECK_STATUS(expected, fastslhdsa_verify(param, pk, (size_t)pk_len, kat_message, (size_t)message_len, context,
                                                 (size_t)context_len, kat_signature, (size_t)signature_len));
    } else {
        CHECK_STATUS(expected, fastslhdsa_verify_prehash(param, prehash, pk, (size_t)pk_len, kat_message,
                                                         (size_t)message_len, context, (size_t)context_len,
                                                         kat_signature, (size_t)signature_len));
    }
}

/* One signer per key of the SHA2-128s siggen cases: the handle path must
 * give the same deterministic signatures as the one-shot path. */
static uint8_t kat_signer_memory[FASTSLHDSA_SHA2_128S_SIGNER_BYTES_1];
static uint8_t kat_signer_key[FASTSLHDSA_SECRET_KEY_BYTES_MAX];

static void *kat_signer_for(int32_t param, char **fields) {
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    long sk_len = decode_hex(fields[3], sk, sizeof(sk));
    if (param != FASTSLHDSA_SHA2_128S || sk_len != FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES) return NULL;
    if (memcmp(sk, kat_signer_key, (size_t)sk_len) == 0) return kat_signer_memory;
    if (kat_signer_key[0] != 0 || !is_zero(kat_signer_key, sizeof(kat_signer_key))) {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(kat_signer_memory));
    }
    memcpy(kat_signer_key, sk, (size_t)sk_len);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(kat_signer_memory, sizeof(kat_signer_memory), param, sk, (size_t)sk_len,
                                                       2, 1));
    return kat_signer_memory;
}

/* quick: SHA2-128s sigGen only for its first cases, no signer pass (emulation). */
enum { QUICK_SLOW_SIGGEN_CASES = 3 };

static void run_kat(const char *path, int quick) {
    FILE *file = fopen(path, "rb");
    int counts[3] = {0, 0, 0};
    int slow_siggen = 0;
    CHECK(file != NULL);
    if (file == NULL) return;
    while (fgets(kat_line, sizeof(kat_line), file) != NULL) {
        char *fields[FIELDS_MAX];
        int count = 0;
        char *cursor = kat_line;
        int32_t param;
        while (count < FIELDS_MAX) {
            fields[count++] = cursor;
            cursor = strpbrk(cursor, " \n");
            if (cursor == NULL) break;
            if (*cursor == '\n') {
                *cursor = 0;
                break;
            }
            *cursor++ = 0;
        }
        param = fastslhdsa_param_from_name(fields[1], strlen(fields[1]));
        CHECK(param > 0);
        if (param <= 0) continue;
        if (strcmp(fields[0], "keygen") == 0 && count == 5) {
            kat_keygen(param, fields);
            counts[0]++;
        } else if (strcmp(fields[0], "siggen") == 0 && count == 7) {
            if (quick && !is_fast_set(param) && slow_siggen++ >= QUICK_SLOW_SIGGEN_CASES) continue;
            kat_siggen(param, fields, quick ? NULL : kat_signer_for(param, fields));
            counts[1]++;
        } else if (strcmp(fields[0], "sigver") == 0 && count == 8) {
            kat_sigver(param, fields);
            counts[2]++;
        } else {
            CHECK(!"malformed KAT line");
        }
    }
    fclose(file);
    if (!is_zero(kat_signer_key, sizeof(kat_signer_key))) CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(kat_signer_memory));
    CHECK(counts[0] > 0 && counts[1] > 0 && counts[2] > 0);
    printf("kat: %d keygen, %d siggen, %d sigver cases\n", counts[0], counts[1], counts[2]);
}

/* ------------------------------------------------------------ metadata */

static void test_metadata(void) {
    static const size_t pk_bytes[PARAM_COUNT] = {32, 32, 48, 48, 64, 64, 32, 32, 48, 48, 64, 64};
    static const size_t sig_bytes[PARAM_COUNT] = {7856, 17088, 16224, 35664, 29792, 49856,
                                                  7856, 17088, 16224, 35664, 29792, 49856};
    static const size_t signer_bounds[PARAM_COUNT][3] = {
        {FASTSLHDSA_SHA2_128S_SIGNER_BYTES_0, FASTSLHDSA_SHA2_128S_SIGNER_BYTES_1, FASTSLHDSA_SHA2_128S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHA2_128F_SIGNER_BYTES_0, FASTSLHDSA_SHA2_128F_SIGNER_BYTES_1, FASTSLHDSA_SHA2_128F_SIGNER_BYTES_2},
        {FASTSLHDSA_SHA2_192S_SIGNER_BYTES_0, FASTSLHDSA_SHA2_192S_SIGNER_BYTES_1, FASTSLHDSA_SHA2_192S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHA2_192F_SIGNER_BYTES_0, FASTSLHDSA_SHA2_192F_SIGNER_BYTES_1, FASTSLHDSA_SHA2_192F_SIGNER_BYTES_2},
        {FASTSLHDSA_SHA2_256S_SIGNER_BYTES_0, FASTSLHDSA_SHA2_256S_SIGNER_BYTES_1, FASTSLHDSA_SHA2_256S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHA2_256F_SIGNER_BYTES_0, FASTSLHDSA_SHA2_256F_SIGNER_BYTES_1, FASTSLHDSA_SHA2_256F_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_2},
        {FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_0, FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_1, FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_2},
    };
    int32_t param, status, layers;
    CHECK(fastslhdsa_abi_version() == FASTSLHDSA_ABI_VERSION);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION));
    CHECK_STATUS(FASTSLHDSA_ERR_ABI_MISMATCH, fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION + 1));
    CHECK(strcmp(fastslhdsa_version(), FASTSLHDSA_VERSION_STRING) == 0);
    CHECK(fastslhdsa_signer_align() == FASTSLHDSA_SIGNER_ALIGN);
    for (status = -20; status <= 2; status++) CHECK(fastslhdsa_status_string(status) != NULL);
    CHECK(strcmp(fastslhdsa_status_string(FASTSLHDSA_OK), "ok") == 0);
    CHECK(strcmp(fastslhdsa_status_string(1), "unknown status") == 0);
    CHECK(strcmp(fastslhdsa_status_string(FASTSLHDSA_ERR_THREAD_START_FAILED), "unknown status") != 0);
    CHECK(strcmp(fastslhdsa_status_string(FASTSLHDSA_ERR_THREAD_START_FAILED - 1), "unknown status") == 0);
    CHECK(fastslhdsa_cpu_variant() != NULL);
    for (param = 1; param <= PARAM_COUNT; param++) {
        const char *name = fastslhdsa_param_name(param);
        CHECK(name != NULL && strncmp(name, "SLH-DSA-", 8) == 0);
        if (name != NULL) CHECK(fastslhdsa_param_from_name(name, strlen(name)) == param);
        CHECK(fastslhdsa_public_key_bytes(param) == pk_bytes[param - 1]);
        CHECK(fastslhdsa_secret_key_bytes(param) == 2 * pk_bytes[param - 1]);
        CHECK(fastslhdsa_seed_bytes(param) == 3 * pk_bytes[param - 1] / 2);
        CHECK(fastslhdsa_signature_bytes(param) == sig_bytes[param - 1]);
        CHECK(fastslhdsa_signature_bytes(param) <= FASTSLHDSA_SIGNATURE_BYTES_MAX);
        for (layers = 0; layers <= FASTSLHDSA_CACHE_LAYERS_MAX; layers++) {
            size_t size = fastslhdsa_signer_size(param, layers);
            CHECK(size > FASTSLHDSA_SIGNER_ALIGN);
            CHECK(size <= signer_bounds[param - 1][layers]);
            CHECK(size <= FASTSLHDSA_SIGNER_BYTES_MAX);
        }
        CHECK(fastslhdsa_signer_size(param, -1) == 0);
        CHECK(fastslhdsa_signer_size(param, FASTSLHDSA_CACHE_LAYERS_MAX + 1) == 0);
    }
    CHECK(strcmp(fastslhdsa_param_name(FASTSLHDSA_SHA2_128S), "SLH-DSA-SHA2-128s") == 0);
    CHECK(strcmp(fastslhdsa_param_name(FASTSLHDSA_SHAKE_256F), "SLH-DSA-SHAKE-256f") == 0);
    for (param = -2; param <= 0; param++) {
        CHECK(fastslhdsa_param_name(param) == NULL);
        CHECK(fastslhdsa_public_key_bytes(param) == 0 && fastslhdsa_secret_key_bytes(param) == 0);
        CHECK(fastslhdsa_signature_bytes(param) == 0 && fastslhdsa_seed_bytes(param) == 0);
        CHECK(fastslhdsa_signer_size(param, 0) == 0);
    }
    CHECK(fastslhdsa_param_name(PARAM_COUNT + 1) == NULL);
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_param_from_name("SLH-DSA-SHA2-128S", 17));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_param_from_name("SLH-DSA-SHA2-128s", 16));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_param_from_name(NULL, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_param_from_name(NULL, 3));
    {
        uint8_t bytes[16];
        memset(bytes, POISON, sizeof(bytes));
        fastslhdsa_zeroize(bytes, sizeof(bytes));
        CHECK(is_zero(bytes, sizeof(bytes)));
        fastslhdsa_zeroize(NULL, 0);
        fastslhdsa_zeroize(NULL, 99);
    }
}

/* ------------------------------------------------------------ round trips */

static uint8_t sig_a[FASTSLHDSA_SIGNATURE_BYTES_MAX + 64];
static uint8_t sig_b[FASTSLHDSA_SIGNATURE_BYTES_MAX];
static uint8_t sig_c[FASTSLHDSA_SIGNATURE_BYTES_MAX];


static void round_trip(int32_t param) {
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX], derived[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    const uint8_t message[] = "round trip message";
    const uint8_t context[] = "ctx";
    size_t pk_len = fastslhdsa_public_key_bytes(param), sk_len = fastslhdsa_secret_key_bytes(param);
    size_t sig_len = fastslhdsa_signature_bytes(param), len_a = 0, len_b = 0, len_c = 0;
    int32_t prehash = (param - 1) % PREHASH_COUNT + 1;
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen(param, pk, pk_len, sk, sk_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_public_key_from_secret_key(param, sk, sk_len, derived, pk_len));
    CHECK(memcmp(derived, pk, pk_len) == 0);
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign(param, sk, sk_len, message, sizeof(message), context, sizeof(context), sig_a,
                                                sizeof(sig_a), &len_a));
    CHECK(len_a == sig_len);
    CHECK(is_zero(sig_a + sig_len, sizeof(sig_a) - sig_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context), sig_a, len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign(param, sk, sk_len, message, sizeof(message), context, sizeof(context), sig_b,
                                                sizeof(sig_b), &len_b));
    CHECK(memcmp(sig_a, sig_b, sig_len) != 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context), sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, pk, pk_len, message, sizeof(message) - 1, context, sizeof(context), sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context) - 1, sig_b, len_b));
    sig_b[sig_len / 2] ^= 1;
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context), sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, sk, sk_len, message, sizeof(message), NULL, 0, sig_b,
                                                              sizeof(sig_b), &len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, sk, sk_len, message, sizeof(message), NULL, 0, sig_c,
                                                              sizeof(sig_c), &len_c));
    CHECK(len_b == sig_len && len_c == sig_len && memcmp(sig_b, sig_c, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), NULL, 0, sig_b, len_b));
    memset(sig_c, 0, sizeof(sig_c));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic_unhardened(param, sk, sk_len, message, sizeof(message), NULL, 0,
                                                                         sig_c, sizeof(sig_c), &len_c));
    CHECK(len_c == sig_len && memcmp(sig_b, sig_c, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_unhardened(param, sk, sk_len, message, sizeof(message), context, sizeof(context),
                                                           sig_c, sizeof(sig_c), &len_c));
    CHECK(len_c == sig_len && memcmp(sig_b, sig_c, sig_len) != 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context), sig_c, len_c));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash_deterministic(param, prehash, sk, sk_len, message, sizeof(message), context,
                                                                      sizeof(context), sig_b, sizeof(sig_b), &len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash_deterministic_unhardened(param, prehash, sk, sk_len, message,
                                                                                 sizeof(message), context, sizeof(context),
                                                                                 sig_c, sizeof(sig_c), &len_c));
    CHECK(len_b == sig_len && len_c == sig_len && memcmp(sig_b, sig_c, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash_unhardened(param, prehash, sk, sk_len, message, sizeof(message), context,
                                                                   sizeof(context), sig_c, sizeof(sig_c), &len_c));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify_prehash(param, prehash, pk, pk_len, message, sizeof(message), context,
                                                          sizeof(context), sig_c, len_c));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash(param, prehash, sk, sk_len, message, sizeof(message), context,
                                                        sizeof(context), sig_c, sizeof(sig_c), &len_c));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify_prehash(param, prehash, pk, pk_len, message, sizeof(message), context,
                                                          sizeof(context), sig_c, len_c));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), context, sizeof(context), sig_c, len_c));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify_prehash(param, prehash % PREHASH_COUNT + 1, pk, pk_len, message, sizeof(message), context,
                                           sizeof(context), sig_c, len_c));
}

static void test_round_trips(int quick) {
    int32_t param;
    for (param = 1; param <= PARAM_COUNT; param++) {
        if (quick && !is_fast_set(param) && param != FASTSLHDSA_SHA2_128S) continue;
        round_trip(param);
    }
}

/* ------------------------------------------------------------ signer handles */

static uint8_t signer_memory[FASTSLHDSA_SIGNER_BYTES_MAX + 1];

/* Deterministic signatures of a signer on (threads, cache_layers) equal the
 * one-shot ones; hedged ones verify. memory + 1 checks any alignment works. */
static void signer_matches_one_shot(int32_t param, uint32_t threads, int32_t layers) {
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX], signer_pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    uint8_t seed[FASTSLHDSA_SEED_BYTES_MAX];
    const uint8_t message[] = "signer message";
    size_t pk_len = fastslhdsa_public_key_bytes(param), sk_len = fastslhdsa_secret_key_bytes(param);
    size_t sig_len = fastslhdsa_signature_bytes(param), len_a = 0, len_b = 0;
    void *signer = signer_memory + 1;
    size_t size = fastslhdsa_signer_size(param, layers);
    random_bytes(seed, sizeof(seed));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen_from_seed(param, seed, fastslhdsa_seed_bytes(param), pk, pk_len, sk, sk_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(signer, size, param, sk, sk_len, threads, layers));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_public_key(signer, signer_pk, pk_len));
    CHECK(memcmp(signer_pk, pk, pk_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, sk, sk_len, message, sizeof(message), NULL, 0, sig_a,
                                                              sizeof(sig_a), &len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_deterministic(signer, message, sizeof(message), NULL, 0, sig_b,
                                                                     sizeof(sig_b), &len_b));
    CHECK(len_a == sig_len && len_b == sig_len && memcmp(sig_a, sig_b, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash_deterministic(param, FASTSLHDSA_PREHASH_SHA2_256, sk, sk_len, message,
                                                                      sizeof(message), NULL, 0, sig_a, sizeof(sig_a), &len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash_deterministic(signer, FASTSLHDSA_PREHASH_SHA2_256, message,
                                                                             sizeof(message), NULL, 0, sig_b, sizeof(sig_b),
                                                                             &len_b));
    CHECK(memcmp(sig_a, sig_b, sig_len) == 0);
    memset(sig_b, 0, sizeof(sig_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash_deterministic_unhardened(signer, FASTSLHDSA_PREHASH_SHA2_256, message,
                                                                                        sizeof(message), NULL, 0, sig_b,
                                                                                        sizeof(sig_b), &len_b));
    CHECK(len_b == sig_len && memcmp(sig_a, sig_b, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, sk, sk_len, message, sizeof(message), NULL, 0, sig_a,
                                                              sizeof(sig_a), &len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_deterministic_unhardened(signer, message, sizeof(message), NULL, 0, sig_b,
                                                                                sizeof(sig_b), &len_b));
    CHECK(len_b == sig_len && memcmp(sig_a, sig_b, sig_len) == 0);
    CHECK_STATUS(FASTSLHDSA_OK,
                 fastslhdsa_signer_sign_unhardened(signer, message, sizeof(message), NULL, 0, sig_b, sizeof(sig_b), &len_b));
    CHECK(memcmp(sig_a, sig_b, sig_len) != 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), NULL, 0, sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash_unhardened(signer, FASTSLHDSA_PREHASH_SHAKE_256, message,
                                                                          sizeof(message), NULL, 0, sig_b, sizeof(sig_b), &len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify_prehash(param, FASTSLHDSA_PREHASH_SHAKE_256, pk, pk_len, message,
                                                          sizeof(message), NULL, 0, sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign(signer, message, sizeof(message), NULL, 0, sig_a, sizeof(sig_a), &len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign(signer, message, sizeof(message), NULL, 0, sig_b, sizeof(sig_b), &len_b));
    CHECK(memcmp(sig_a, sig_b, sig_len) != 0);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), NULL, 0, sig_a, len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, pk_len, message, sizeof(message), NULL, 0, sig_b, len_b));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign_prehash(signer, FASTSLHDSA_PREHASH_SHAKE_256, message, sizeof(message),
                                                               NULL, 0, sig_a, sizeof(sig_a), &len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify_prehash(param, FASTSLHDSA_PREHASH_SHAKE_256, pk, pk_len, message,
                                                          sizeof(message), NULL, 0, sig_a, len_a));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(signer));
    CHECK(is_zero(signer_memory, size + 1));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_destroy(signer));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE,
                 fastslhdsa_signer_sign(signer, message, sizeof(message), NULL, 0, sig_a, sizeof(sig_a), &len_a));
    CHECK(len_a == 0 && is_zero(sig_a, sizeof(sig_a)));
    memset(sig_a, POISON, sizeof(sig_a));
    len_a = 7;
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE,
                 fastslhdsa_signer_sign_unhardened(signer, message, sizeof(message), NULL, 0, sig_a, sizeof(sig_a), &len_a));
    CHECK(len_a == 0 && is_zero(sig_a, sizeof(sig_a)));
}

static void test_signers(int quick) {
    int32_t param;
    int32_t layers;
    for (layers = 0; layers <= FASTSLHDSA_CACHE_LAYERS_MAX; layers++) {
        signer_matches_one_shot(FASTSLHDSA_SHA2_128S, 1, layers);
        signer_matches_one_shot(FASTSLHDSA_SHA2_128S, 4, layers);
    }
    signer_matches_one_shot(FASTSLHDSA_SHA2_128S, 0, 1);
    for (param = 1; param <= PARAM_COUNT; param++) {
        if (quick && !is_fast_set(param)) continue;
        signer_matches_one_shot(param, 4, is_fast_set(param) ? 2 : 1);
    }
}

/* ------------------------------------------------------------ errors */

static uint8_t err_pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], err_sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
static uint8_t err_sig[FASTSLHDSA_SIGNATURE_BYTES_MAX];

static int is_poison(const uint8_t *bytes, size_t len) {
    size_t index;
    for (index = 0; index < len; index++) {
        if (bytes[index] != POISON) return 0;
    }
    return 1;
}

/* Overlap leaves every buffer untouched; every other error zeroes the outputs. */
static int output_cleared(int32_t status, size_t sig_len, const uint8_t *out, size_t capacity) {
    if (status == FASTSLHDSA_ERR_OVERLAP) return sig_len == 12345 && is_poison(out, capacity);
    return sig_len == 0 && is_zero(out, capacity);
}

/* Signs into a poisoned buffer and expects status with the output zeroed. */
static void expect_sign_error(int32_t expected, int32_t param, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                              const uint8_t *ctx, size_t ctx_len, size_t capacity) {
    size_t sig_len = 12345;
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(expected, fastslhdsa_sign(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_a, capacity, &sig_len));
    CHECK(output_cleared(expected, sig_len, sig_a, capacity));
    sig_len = 12345;
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(expected, fastslhdsa_sign_deterministic(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_a, capacity, &sig_len));
    CHECK(output_cleared(expected, sig_len, sig_a, capacity));
    sig_len = 12345;
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(expected, fastslhdsa_sign_prehash(param, FASTSLHDSA_PREHASH_SHA2_512, sk, sk_len, msg, msg_len, ctx, ctx_len,
                                                   sig_a, capacity, &sig_len));
    CHECK(output_cleared(expected, sig_len, sig_a, capacity));
    sig_len = 12345;
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(expected, fastslhdsa_sign_unhardened(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig_a, capacity, &sig_len));
    CHECK(output_cleared(expected, sig_len, sig_a, capacity));
    sig_len = 12345;
    memset(sig_a, POISON, sizeof(sig_a));
    CHECK_STATUS(expected, fastslhdsa_sign_prehash_deterministic_unhardened(param, FASTSLHDSA_PREHASH_SHA2_512, sk, sk_len, msg,
                                                                            msg_len, ctx, ctx_len, sig_a, capacity, &sig_len));
    CHECK(output_cleared(expected, sig_len, sig_a, capacity));
}

static void test_key_errors(void) {
    const int32_t param = FASTSLHDSA_SHA2_128F;
    uint8_t seed[48], pk[32], sk[64];
    random_bytes(seed, sizeof(seed));
    memset(pk, POISON, sizeof(pk));
    memset(sk, POISON, sizeof(sk));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_keygen(0, pk, 32, sk, 64));
    CHECK(is_zero(pk, 32) && is_zero(sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_keygen(13, pk, 32, sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_keygen(param, pk, 31, sk, 64));
    memset(pk, POISON, sizeof(pk));
    memset(sk, POISON, sizeof(sk));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_keygen(param, pk, 32, sk, 63));
    CHECK(is_zero(pk, 32) && is_zero(sk, 63));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_keygen(param, NULL, 32, sk, 64));
    CHECK(is_zero(sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_keygen(param, pk, 32, NULL, 64));
    {
        uint8_t both[96];
        CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_keygen(param, both, 32, both + 16, 64));
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen(param, both, 32, both + 32, 64));
        CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_keygen_from_seed(param, both + 40, 48, pk, 32, both, 64));
    }
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_keygen_from_seed(param, NULL, 48, pk, 32, sk, 64));
    CHECK(is_zero(pk, 32) && is_zero(sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_keygen_from_seed(param, seed, 47, pk, 32, sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_keygen_from_seed(param, seed, 0, pk, 32, sk, 64));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_keygen_from_seed(param, NULL, 0, pk, 32, sk, 64));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen_from_seed(param, seed, 48, pk, 32, sk, 64));
    memcpy(err_pk, pk, 32);
    memcpy(err_sk, sk, 64);
    memset(pk, POISON, sizeof(pk));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_public_key_from_secret_key(param, sk, 63, pk, 32));
    CHECK(is_zero(pk, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_public_key_from_secret_key(param, sk, 64, pk, 33));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_public_key_from_secret_key(param, NULL, 64, pk, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_public_key_from_secret_key(param, sk, 64, NULL, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_public_key_from_secret_key(-1, sk, 64, pk, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_public_key_from_secret_key(param, sk, 64, sk + 32, 32));
    sk[63] ^= 1;
    memset(pk, POISON, sizeof(pk));
    CHECK_STATUS(FASTSLHDSA_ERR_KEY_INCONSISTENT, fastslhdsa_public_key_from_secret_key(param, sk, 64, pk, 32));
    CHECK(is_zero(pk, 32));
    sk[63] ^= 1;
    sk[0] ^= 1;
    CHECK_STATUS(FASTSLHDSA_ERR_KEY_INCONSISTENT, fastslhdsa_public_key_from_secret_key(param, sk, 64, pk, 32));
    sk[0] ^= 1;
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_public_key_from_secret_key(param, sk, 64, pk, 32));
}

static void test_sign_errors(void) {
    const int32_t param = FASTSLHDSA_SHA2_128F;
    const size_t sig_len = FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES;
    uint8_t context[256], bad_sk[64];
    size_t out_len = 7;
    memset(context, 1, sizeof(context));
    expect_sign_error(FASTSLHDSA_ERR_BAD_PARAM, 0, err_sk, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_BAD_PARAM, 13, err_sk, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_BAD_LENGTH, param, err_sk, 63, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_BAD_LENGTH, param, err_sk, 65, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_BAD_LENGTH, param, NULL, 0, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_NULL_POINTER, param, NULL, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_NULL_POINTER, param, err_sk, 64, NULL, 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_NULL_POINTER, param, err_sk, 64, (const uint8_t *)"m", 1, NULL, 1, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_CONTEXT_TOO_LONG, param, err_sk, 64, (const uint8_t *)"m", 1, context, 256, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_BUFFER_TOO_SMALL, param, err_sk, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len - 1);
    expect_sign_error(FASTSLHDSA_ERR_BUFFER_TOO_SMALL, param, err_sk, 64, (const uint8_t *)"m", 1, NULL, 0, 0);
    memcpy(bad_sk, err_sk, 64);
    bad_sk[40] ^= 0x80;
    expect_sign_error(FASTSLHDSA_ERR_KEY_INCONSISTENT, param, bad_sk, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_OVERLAP, param, sig_a + 100, 64, (const uint8_t *)"m", 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_OVERLAP, param, err_sk, 64, sig_a + sig_len - 1, 1, NULL, 0, sig_len);
    expect_sign_error(FASTSLHDSA_ERR_OVERLAP, param, err_sk, 64, (const uint8_t *)"m", 1, sig_a, 3, sig_len);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign(param, err_sk, 64, NULL, 0, context, 255, err_sig, sizeof(err_sig), &out_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, err_pk, 32, NULL, 0, context, 255, err_sig, out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_sign(param, err_sk, 64, NULL, 0, NULL, 0, NULL, sig_len, &out_len));
    memset(sig_a, POISON, sig_len);
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_sign(param, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, NULL));
    CHECK(is_zero(sig_a, sig_len));
    memset(sig_a, POISON, sig_len);
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_sign(param, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, (size_t *)(void *)(sig_a + 64)));
    CHECK(is_poison(sig_a, sig_len));
    out_len = 9;
    memset(sig_a, POISON, sig_len);
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_sign_prehash(param, 0, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, &out_len));
    CHECK(out_len == 0 && is_zero(sig_a, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_sign_prehash(param, 13, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_sign_prehash_deterministic(param, -5, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, &out_len));
    out_len = 9;
    memset(sig_a, POISON, sig_len);
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_sign_prehash_unhardened(param, 0, err_sk, 64, NULL, 0, NULL, 0, sig_a, sig_len, &out_len));
    CHECK(out_len == 0 && is_zero(sig_a, sig_len));
}

static void test_verify_errors(void) {
    const int32_t param = FASTSLHDSA_SHA2_128F;
    uint8_t context[256];
    size_t sig_len = 0;
    memset(context, 0, sizeof(context));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_deterministic(param, err_sk, 64, (const uint8_t *)"v", 1, NULL, 0, err_sig,
                                                              sizeof(err_sig), &sig_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_verify(0, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(FASTSLHDSA_SHAKE_128F, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_verify(param, err_pk, 31, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_verify(param, err_pk, 64, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_verify(param, NULL, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_verify(param, err_pk, 32, NULL, 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 2, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, NULL, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_CONTEXT_TOO_LONG,
                 fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, context, 256, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE, fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, NULL, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len - 1));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len + 1));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify(param, err_pk, 32, (const uint8_t *)"v", 1, context, 1, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_verify_prehash(param, 0, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_verify_prehash(param, 13, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0, err_sig, sig_len));
    CHECK_STATUS(FASTSLHDSA_ERR_INVALID_SIGNATURE,
                 fastslhdsa_verify_prehash(param, FASTSLHDSA_PREHASH_SHA2_256, err_pk, 32, (const uint8_t *)"v", 1, NULL, 0,
                                           err_sig, sig_len));
}

static uint8_t small_memory[FASTSLHDSA_SHA2_128F_SIGNER_BYTES_2];

static void test_signer_errors(void) {
    const int32_t param = FASTSLHDSA_SHA2_128F;
    size_t size = fastslhdsa_signer_size(param, 0);
    uint8_t pk[32], bad_sk[64];
    size_t out_len = 3;
    const uint8_t message[] = "m";
    memset(small_memory, POISON, sizeof(small_memory));
    CHECK_STATUS(FASTSLHDSA_ERR_BUFFER_TOO_SMALL, fastslhdsa_signer_init(small_memory, size - 1, param, err_sk, 64, 1, 0));
    CHECK(is_zero(small_memory, size - 1));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_init(NULL, size, param, err_sk, 64, 1, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_signer_init(small_memory, size, 0, err_sk, 64, 1, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, 1, -1));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM, fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, 1, 3));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_signer_init(small_memory, size, param, err_sk, 63, 1, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_init(small_memory, size, param, NULL, 64, 1, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_THREAD_COUNT,
                 fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, FASTSLHDSA_THREADS_MAX + 1, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_THREAD_COUNT, fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, 0xffffffffu, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_signer_init(small_memory, size, param, small_memory + 200, 64, 1, 0));
    memcpy(bad_sk, err_sk, 64);
    bad_sk[63] ^= 4;
    memset(small_memory, POISON, sizeof(small_memory));
    CHECK_STATUS(FASTSLHDSA_ERR_KEY_INCONSISTENT, fastslhdsa_signer_init(small_memory, size, param, bad_sk, 64, 4, 0));
    CHECK(is_zero(small_memory, size));
    CHECK_STATUS(FASTSLHDSA_ERR_KEY_INCONSISTENT,
                 fastslhdsa_signer_init(small_memory, fastslhdsa_signer_size(param, 2), param, bad_sk, 64, 4, 2));
    memset(small_memory, 0, sizeof(small_memory));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK(out_len == 0);
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_public_key(small_memory, pk, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_destroy(small_memory));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_destroy(NULL));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_sign(NULL, message, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, 2, 0));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_init(small_memory, size, param, err_sk, 64, 2, 0));
    memset(pk, POISON, sizeof(pk));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_LENGTH, fastslhdsa_signer_public_key(small_memory, pk, 31));
    CHECK(is_zero(pk, 31));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_public_key(small_memory, NULL, 32));
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP, fastslhdsa_signer_public_key(small_memory, small_memory + 300, 32));
    memset(sig_a, POISON, sizeof(sig_a));
    out_len = 5;
    CHECK_STATUS(FASTSLHDSA_ERR_BUFFER_TOO_SMALL,
                 fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, sig_a, FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES - 1, &out_len));
    CHECK(out_len == 0 && is_zero(sig_a, FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES - 1));
    CHECK_STATUS(FASTSLHDSA_ERR_CONTEXT_TOO_LONG,
                 fastslhdsa_signer_sign(small_memory, message, 1, sig_b, 256, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_sign(small_memory, NULL, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, NULL, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_NULL_POINTER, fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, sig_a, sizeof(sig_a), NULL));
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP,
                 fastslhdsa_signer_sign(small_memory, sig_a + 10, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_OVERLAP,
                 fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, small_memory + 64, FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES, &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_signer_sign_prehash(small_memory, 0, message, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_PARAM,
                 fastslhdsa_signer_sign_prehash_deterministic(small_memory, 99, message, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign(small_memory, message, 1, NULL, 0, sig_a, sizeof(sig_a), &out_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, err_pk, 32, message, 1, NULL, 0, sig_a, out_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(small_memory));
    CHECK_STATUS(FASTSLHDSA_ERR_BAD_HANDLE, fastslhdsa_signer_public_key(small_memory, pk, 32));
    CHECK(is_zero(small_memory, sizeof(small_memory)));
}

/* ------------------------------------------------------------ concurrent use */

#if HAVE_THREADS
#include <sched.h>

enum { CONTENDER_SIGNATURES = 2, SPIN_ATTEMPTS_MAX = 100000000 };

typedef struct {
    void *signer;
    volatile int *stop;
    volatile int ok;
    int busy;
    int other;
    uint8_t signature[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
} contender;

/* Signs until stop (or, without stop, CONTENDER_SIGNATURES signatures),
 * counting every status. */
static void *contend(void *argument) {
    contender *self = (contender *)argument;
    size_t len = 0;
    long attempt;
    for (attempt = 0; attempt < SPIN_ATTEMPTS_MAX && *self->stop != 1; attempt++) {
        int32_t status = fastslhdsa_signer_sign(self->signer, (const uint8_t *)"c", 1, NULL, 0, self->signature,
                                                sizeof(self->signature), &len);
        if (status == FASTSLHDSA_OK) self->ok++;
        else if (status == FASTSLHDSA_ERR_BUSY) self->busy++;
        else self->other++;
        if (status == FASTSLHDSA_ERR_BUSY) sched_yield();
        if (*self->stop == 2 && self->ok >= CONTENDER_SIGNATURES) break;
    }
    return NULL;
}

/* While one thread signs on a signer, every other call on it (sign,
 * public key, destroy) returns BUSY instead of racing; two threads signing
 * concurrently each get valid signatures and BUSY returns, never anything else. */
static void test_concurrent_use(void) {
    const int32_t param = FASTSLHDSA_SHA2_128S;
    uint8_t pk[32], sk[64], signer_pk[32], signature[FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES];
    void *signer = signer_memory;
    pthread_t threads[2];
    contender contenders[2];
    volatile int stop = 0;
    int index, busy_sign = 0, busy_key = 0, busy_destroy = 0, busy_total = 0, destroyed = 0;
    long attempt;
    size_t len = 0;
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen(param, pk, 32, sk, 64));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(signer, fastslhdsa_signer_size(param, 0), param, sk, 64, 4, 0));
    memset(&contenders[0], 0, sizeof(contenders[0]));
    contenders[0].signer = signer;
    contenders[0].stop = &stop;
    CHECK(pthread_create(&threads[0], NULL, contend, &contenders[0]) == 0);
    for (attempt = 0; attempt < SPIN_ATTEMPTS_MAX && contenders[0].ok == 0; attempt++) sched_yield();
    for (attempt = 0; attempt < SPIN_ATTEMPTS_MAX && (busy_sign == 0 || busy_key == 0 || busy_destroy == 0); attempt++) {
        int32_t status = fastslhdsa_signer_sign_deterministic(signer, (const uint8_t *)"m", 1, NULL, 0, signature,
                                                              sizeof(signature), &len);
        CHECK(status == FASTSLHDSA_OK || status == FASTSLHDSA_ERR_BUSY);
        if (status == FASTSLHDSA_ERR_BUSY) busy_sign = 1;
        status = fastslhdsa_signer_public_key(signer, signer_pk, sizeof(signer_pk));
        CHECK(status == FASTSLHDSA_OK || status == FASTSLHDSA_ERR_BUSY);
        if (status == FASTSLHDSA_ERR_BUSY) busy_key = 1;
        status = fastslhdsa_signer_destroy(signer);
        if (status == FASTSLHDSA_ERR_BUSY) {
            busy_destroy = 1;
        } else {
            /* Landed between two of the contender's signatures: a legal destroy. */
            CHECK_STATUS(FASTSLHDSA_OK, status);
            destroyed = 1;
            break;
        }
    }
    stop = 1;
    CHECK(pthread_join(threads[0], NULL) == 0);
    CHECK(destroyed || (busy_sign && busy_key && busy_destroy));
    CHECK(contenders[0].other == 0 || destroyed);
    if (!destroyed) CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(signer));

    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(signer, fastslhdsa_signer_size(param, 0), param, sk, 64, 1, 0));
    stop = 2;
    for (index = 0; index < 2; index++) {
        memset(&contenders[index], 0, sizeof(contenders[index]));
        contenders[index].signer = signer;
        contenders[index].stop = &stop;
    }
    for (index = 0; index < 2; index++) CHECK(pthread_create(&threads[index], NULL, contend, &contenders[index]) == 0);
    for (index = 0; index < 2; index++) {
        CHECK(pthread_join(threads[index], NULL) == 0);
        CHECK(contenders[index].other == 0);
        CHECK(contenders[index].ok >= CONTENDER_SIGNATURES);
        busy_total += contenders[index].busy;
    }
    for (index = 0; index < 2; index++) {
        CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify(param, pk, 32, (const uint8_t *)"c", 1, NULL, 0, contenders[index].signature,
                                                      sizeof(contenders[index].signature)));
    }
    CHECK(busy_total >= 1);
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(signer));
    printf("concurrent use: busy on sign %d, public key %d, destroy %d; %d busy returns between two signing threads\n",
           busy_sign, busy_key, busy_destroy, busy_total);
}
#endif

#if HAVE_THREADS
enum { SMALL_STACK_BYTES = 256 * 1024 };

/* docs/ABI.md: every call fits in 256 KiB of the caller's stack. */
static void *sign_on_small_stack(void *argument) {
    int32_t param = *(const int32_t *)argument;
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX], sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    size_t pk_len = fastslhdsa_public_key_bytes(param), sk_len = fastslhdsa_secret_key_bytes(param), len = 0;
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_keygen(param, pk, pk_len, sk, sk_len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign(param, sk, sk_len, (const uint8_t *)"s", 1, NULL, 0, sig_c, sizeof(sig_c), &len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_sign_prehash(param, FASTSLHDSA_PREHASH_SHA2_512, sk, sk_len, (const uint8_t *)"s", 1, NULL,
                                                        0, sig_c, sizeof(sig_c), &len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_verify_prehash(param, FASTSLHDSA_PREHASH_SHA2_512, pk, pk_len, (const uint8_t *)"s", 1,
                                                          NULL, 0, sig_c, len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_init(signer_memory, fastslhdsa_signer_size(param, 1), param, sk, sk_len, 2, 1));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_sign(signer_memory, (const uint8_t *)"s", 1, NULL, 0, sig_c, sizeof(sig_c), &len));
    CHECK_STATUS(FASTSLHDSA_OK, fastslhdsa_signer_destroy(signer_memory));
    return NULL;
}

static void test_small_stack(int quick) {
    int32_t param;
    for (param = 1; param <= PARAM_COUNT; param++) {
        pthread_attr_t attributes;
        pthread_t thread;
        if (quick && !is_fast_set(param)) continue;
        CHECK(pthread_attr_init(&attributes) == 0);
        CHECK(pthread_attr_setstacksize(&attributes, SMALL_STACK_BYTES) == 0);
        CHECK(pthread_create(&thread, &attributes, sign_on_small_stack, &param) == 0);
        CHECK(pthread_join(thread, NULL) == 0);
        pthread_attr_destroy(&attributes);
    }
}
#endif

/* ------------------------------------------------------------ randomized boundary */

static size_t random_length(size_t exact) {
    switch (next_random() % 6) {
    case 0: return 0;
    case 1: return exact - 1;
    case 2: return exact + 1;
    case 3: return (size_t)(next_random() % 512);
    default: return exact;
    }
}

static int32_t random_param(void) {
    uint64_t pick = next_random() % 8;
    if (pick == 0) return (int32_t)(next_random() % 40) - 20;
    return pick < 5 ? FASTSLHDSA_SHA2_128F : FASTSLHDSA_SHAKE_128F;
}

static uint8_t fuzz_buffer[4][FASTSLHDSA_SIGNATURE_BYTES_MAX + 600];

/* Random lengths, NULLs and parameter values at every function: statuses
 * stay in range, verification never accepts a mangled signature, and the
 * process survives (ReleaseSafe would trap on any unchecked access). */
static void test_randomized_boundary(int rounds) {
    int round;
    size_t len;
    int32_t param = FASTSLHDSA_SHA2_128F;
    for (round = 0; round < rounds; round++) {
        int32_t fuzz_param = random_param();
        size_t pk_len = random_length(32), sk_len = random_length(64), sig_len = random_length(FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES);
        size_t msg_len = (size_t)(next_random() % 64), ctx_len = (size_t)(next_random() % 300);
        uint8_t *msg = next_random() % 8 == 0 ? NULL : fuzz_buffer[1];
        uint8_t *ctx = next_random() % 8 == 0 ? NULL : fuzz_buffer[2];
        uint8_t *out = next_random() % 10 == 0 ? NULL : fuzz_buffer[3];
        int32_t status;
        uint64_t which = next_random() % 6;
        random_bytes(fuzz_buffer[0], 600);
        if (next_random() % 2) memcpy(fuzz_buffer[0], err_pk, 32);
        switch (which) {
        case 0:
            status = fastslhdsa_verify(fuzz_param, fuzz_buffer[0], pk_len, msg, msg_len, ctx, ctx_len, fuzz_buffer[3], sig_len);
            CHECK(status != FASTSLHDSA_OK);
            break;
        case 1:
            status = fastslhdsa_verify_prehash(fuzz_param, (int32_t)(next_random() % 16) - 2, fuzz_buffer[0], pk_len, msg, msg_len,
                                               ctx, ctx_len, fuzz_buffer[3], sig_len);
            CHECK(status != FASTSLHDSA_OK);
            break;
        case 2:
            status = fastslhdsa_keygen_from_seed(fuzz_param, fuzz_buffer[0], random_length(48), out, pk_len, fuzz_buffer[2], sk_len);
            CHECK(status <= 0 && status >= FASTSLHDSA_ERR_THREAD_START_FAILED);
            break;
        case 3:
            len = 77;
            memcpy(fuzz_buffer[0], err_sk, 64);
            if (next_random() % 4 == 0) fuzz_buffer[0][next_random() % 64] ^= 1;
            status = fastslhdsa_sign_deterministic(next_random() % 2 ? fuzz_param : 0, fuzz_buffer[0], sk_len, msg, msg_len,
                                                   ctx, ctx_len, out, sig_len, &len);
            CHECK(status <= 0 && status >= FASTSLHDSA_ERR_THREAD_START_FAILED);
            if (status != FASTSLHDSA_OK && out != NULL) CHECK(len == 0 && is_zero(out, sig_len));
            break;
        case 4:
            status = fastslhdsa_public_key_from_secret_key(fuzz_param, fuzz_buffer[0], sk_len, out, pk_len);
            CHECK(status <= 0 && status >= FASTSLHDSA_ERR_THREAD_START_FAILED);
            break;
        default:
            len = 1;
            status = fastslhdsa_signer_sign(next_random() % 2 ? fuzz_buffer[0] : NULL, msg, msg_len, ctx, ctx_len, out, sig_len, &len);
            CHECK(status == FASTSLHDSA_ERR_BAD_HANDLE || status == FASTSLHDSA_ERR_NULL_POINTER);
            break;
        }
    }
    (void)param;
}

#if !defined(_WIN32)
#include <time.h>
static double seconds_now(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}
#define PHASE(call)                                                       \
    do {                                                                  \
        double start_ = seconds_now();                                    \
        call;                                                             \
        printf("phase %-32s %8.2f s\n", #call, seconds_now() - start_); \
        fflush(stdout);                                                   \
    } while (0)
#else
#define PHASE(call) call
#endif

int main(int argc, char **argv) {
    int quick = argc > 2 && strcmp(argv[2], "quick") == 0;
    if (argc < 2) {
        fprintf(stderr, "usage: %s <kat file> [quick]\n", argv[0]);
        return 2;
    }
    printf("cpu variant: %s\n", fastslhdsa_cpu_variant());
    if (argc > 3 && strncmp(argv[3], "variant=", 8) == 0) CHECK(strcmp(fastslhdsa_cpu_variant(), argv[3] + 8) == 0);
    PHASE(test_metadata());
    PHASE(test_key_errors());
    PHASE(test_sign_errors());
    PHASE(test_verify_errors());
    PHASE(test_signer_errors());
    PHASE(test_randomized_boundary(quick ? 200 : 2000));
    PHASE(run_kat(argv[1], quick));
    PHASE(test_round_trips(quick));
    PHASE(test_signers(quick));
#if HAVE_THREADS
    PHASE(test_concurrent_use());
    PHASE(test_small_stack(quick));
#endif
    printf("%d checks, %d failed\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
