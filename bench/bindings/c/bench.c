/*
 * C ABI timings in the JSON Lines format every harness under bench/bindings prints
 * (bench/bindings/README.md): keygen, one-shot hedged sign, signer_T (a signer
 * handle with T threads and cache_layers 2, initialized before timing; signer_all
 * takes T from FASTSLHDSA_BENCH_THREADS_ALL) and verify.
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

enum {
    runs_default = 15,
    runs_max = 2000,
    verify_runs_factor = 10,
    warmup_runs = 3,
    message_bytes = 32,
    cache_layers = 2,
    name_bytes_max = 64,
};

static const char scenarios_default[] = "keygen,sign,signer_1,signer_4,verify";
static const char set_default[] = "SLH-DSA-SHA2-128s";

typedef struct {
    uint32_t runs;
    uint32_t threads_all;
    const char *sets;
    const char *scenarios;
    const char *platform;
    const char *cpu;
    long cores;
    const char *commit;
} Config;

typedef struct {
    int32_t param;
    uint8_t public_key[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    uint8_t secret_key[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    size_t public_key_bytes;
    size_t secret_key_bytes;
} Keys;

static uint8_t message[message_bytes];
static uint8_t signature[FASTSLHDSA_SIGNATURE_BYTES_MAX];
static uint64_t samples[runs_max];
static _Alignas(FASTSLHDSA_SIGNER_ALIGN) uint8_t signer_memory[FASTSLHDSA_SIGNER_BYTES_MAX];

static uint64_t now_nanoseconds(void) {
#if defined(_WIN32)
    LARGE_INTEGER counter, frequency;
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    return (uint64_t)((double)counter.QuadPart * 1e9 / (double)frequency.QuadPart);
#else
    struct timespec spec;
    clock_gettime(CLOCK_MONOTONIC, &spec);
    return (uint64_t)spec.tv_sec * 1000000000u + (uint64_t)spec.tv_nsec;
#endif
}

static void check(int32_t status, const char *what) {
    if (status != FASTSLHDSA_OK) {
        fprintf(stderr, "bench-c: %s: %s\n", what, fastslhdsa_status_string(status));
        exit(1);
    }
}

static const char *environment(const char *name, const char *fallback) {
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0') return fallback;
    return value;
}

static int compare_u64(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

/* Writes s as a JSON string. */
static void print_json_string(const char *s) {
    putchar('"');
    for (; *s != '\0'; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        if ((unsigned char)*s < 0x20) continue;
        putchar(*s);
    }
    putchar('"');
}

static void report(const Config *config, int32_t param, const char *scenario, uint32_t runs) {
    assert(runs >= 1 && runs <= runs_max);
    qsort(samples, runs, sizeof(samples[0]), compare_u64);
    double median_ms = (double)samples[runs / 2] / 1e6, min_ms = (double)samples[0] / 1e6;
    assert(min_ms <= median_ms);
    printf("{\"language\":\"C\",\"platform\":");
    print_json_string(config->platform);
    printf(",\"cpu\":");
    print_json_string(config->cpu);
    printf(",\"cores\":%ld,\"library_commit\":", config->cores);
    print_json_string(config->commit);
    printf(",\"parameter_set\":\"%s\",\"scenario\":\"%s\",\"runs\":%u,\"median_ms\":%.6f,\"min_ms\":%.6f}\n",
           fastslhdsa_param_name(param), scenario, runs, median_ms, min_ms);
    fflush(stdout);
}

static void sign_once(const Keys *keys, void *signer) {
    size_t signature_bytes = 0;
    int32_t status = signer != NULL
                         ? fastslhdsa_signer_sign(signer, message, sizeof message, NULL, 0, signature, sizeof signature, &signature_bytes)
                         : fastslhdsa_sign(keys->param, keys->secret_key, keys->secret_key_bytes, message, sizeof message, NULL, 0,
                                           signature, sizeof signature, &signature_bytes);
    check(status, "sign");
    assert(signature_bytes == fastslhdsa_signature_bytes(keys->param));
}

static void verify_once(const Keys *keys) {
    int32_t status = fastslhdsa_verify(keys->param, keys->public_key, keys->public_key_bytes, message, sizeof message, NULL, 0,
                                       signature, fastslhdsa_signature_bytes(keys->param));
    check(status, "verify");
}

static void time_keygen(const Keys *keys, uint32_t runs) {
    Keys scratch = *keys;
    for (uint32_t run = 0; run < warmup_runs + runs; run++) {
        uint64_t start = now_nanoseconds();
        check(fastslhdsa_keygen(scratch.param, scratch.public_key, scratch.public_key_bytes, scratch.secret_key, scratch.secret_key_bytes),
              "keygen");
        if (run >= warmup_runs) samples[run - warmup_runs] = now_nanoseconds() - start;
    }
    fastslhdsa_zeroize(scratch.secret_key, sizeof scratch.secret_key);
}

static void time_sign(const Keys *keys, void *signer, uint32_t runs) {
    for (uint32_t run = 0; run < warmup_runs + runs; run++) {
        uint64_t start = now_nanoseconds();
        sign_once(keys, signer);
        if (run >= warmup_runs) samples[run - warmup_runs] = now_nanoseconds() - start;
    }
    verify_once(keys);
}

static void time_signer(const Keys *keys, uint32_t threads, uint32_t runs) {
    size_t memory_bytes = fastslhdsa_signer_size(keys->param, cache_layers);
    assert(memory_bytes > 0 && memory_bytes <= sizeof signer_memory);
    check(fastslhdsa_signer_init(signer_memory, memory_bytes, keys->param, keys->secret_key, keys->secret_key_bytes, threads, cache_layers),
          "signer_init");
    time_sign(keys, signer_memory, runs);
    check(fastslhdsa_signer_destroy(signer_memory), "signer_destroy");
}

static void time_verify(const Keys *keys, uint32_t runs) {
    sign_once(keys, NULL);
    for (uint32_t run = 0; run < warmup_runs + runs; run++) {
        uint64_t start = now_nanoseconds();
        verify_once(keys);
        if (run >= warmup_runs) samples[run - warmup_runs] = now_nanoseconds() - start;
    }
}

static void run_scenario(const Config *config, const Keys *keys, const char *scenario) {
    if (strcmp(scenario, "verify") == 0) {
        time_verify(keys, config->runs * verify_runs_factor);
        report(config, keys->param, scenario, config->runs * verify_runs_factor);
        return;
    }
    if (strcmp(scenario, "keygen") == 0) {
        time_keygen(keys, config->runs);
    } else if (strcmp(scenario, "sign") == 0) {
        time_sign(keys, NULL, config->runs);
    } else if (strncmp(scenario, "signer_", 7) == 0) {
        const char *count = scenario + 7;
        uint32_t threads = strcmp(count, "all") == 0 ? config->threads_all : (uint32_t)strtoul(count, NULL, 10);
        if (threads == 0 || threads > FASTSLHDSA_THREADS_MAX) {
            fprintf(stderr, "bench-c: %s: thread count %u outside 1..%d\n", scenario, threads, FASTSLHDSA_THREADS_MAX);
            exit(1);
        }
        time_signer(keys, threads, config->runs);
    } else {
        fprintf(stderr, "bench-c: unknown scenario %s\n", scenario);
        exit(1);
    }
    report(config, keys->param, scenario, config->runs);
}

static int set_wanted(const char *sets, const char *name) {
    if (strcmp(sets, "all") == 0) return 1;
    size_t length = strlen(name);
    for (const char *entry = sets; entry != NULL; entry = strchr(entry, ',')) {
        if (*entry == ',') entry++;
        if (strncmp(entry, name, length) == 0 && (entry[length] == ',' || entry[length] == '\0')) return 1;
    }
    return 0;
}

static void run_set(const Config *config, int32_t param) {
    Keys keys = {.param = param};
    keys.public_key_bytes = fastslhdsa_public_key_bytes(param);
    keys.secret_key_bytes = fastslhdsa_secret_key_bytes(param);
    check(fastslhdsa_keygen(param, keys.public_key, keys.public_key_bytes, keys.secret_key, keys.secret_key_bytes), "keygen");
    char scenario[name_bytes_max];
    const char *cursor = config->scenarios;
    while (*cursor != '\0') {
        size_t length = strcspn(cursor, ",");
        if (length == 0 || length >= sizeof scenario) {
            fprintf(stderr, "bench-c: bad scenario list %s\n", config->scenarios);
            exit(1);
        }
        memcpy(scenario, cursor, length);
        scenario[length] = '\0';
        run_scenario(config, &keys, scenario);
        cursor += length;
        if (*cursor == ',') cursor++;
    }
    fastslhdsa_zeroize(keys.secret_key, sizeof keys.secret_key);
}

int main(void) {
    check(fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION), "check_abi");
    Config config = {
        .runs = (uint32_t)strtoul(environment("FASTSLHDSA_BENCH_RUNS", "15"), NULL, 10),
        .threads_all = (uint32_t)strtoul(environment("FASTSLHDSA_BENCH_THREADS_ALL", "0"), NULL, 10),
        .sets = environment("FASTSLHDSA_BENCH_SETS", set_default),
        .scenarios = environment("FASTSLHDSA_BENCH_SCENARIOS", scenarios_default),
        .platform = environment("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
        .cpu = environment("FASTSLHDSA_BENCH_CPU", "unknown"),
        .cores = strtol(environment("FASTSLHDSA_BENCH_CORES", "0"), NULL, 10),
        .commit = environment("FASTSLHDSA_BENCH_COMMIT", "unknown"),
    };
    if (config.runs == 0 || config.runs * verify_runs_factor > runs_max) {
        fprintf(stderr, "bench-c: FASTSLHDSA_BENCH_RUNS outside 1..%d\n", runs_max / verify_runs_factor);
        return 1;
    }
    for (uint32_t index = 0; index < message_bytes; index++) message[index] = (uint8_t)index;
    int matched = 0;
    for (int32_t param = FASTSLHDSA_SHA2_128S; param <= FASTSLHDSA_SHAKE_256F; param++) {
        if (!set_wanted(config.sets, fastslhdsa_param_name(param))) continue;
        matched++;
        run_set(&config, param);
    }
    if (matched == 0) {
        fprintf(stderr, "bench-c: no parameter set matches %s\n", config.sets);
        return 1;
    }
    return 0;
}
