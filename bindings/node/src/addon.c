/*
 * Node-API addon over the fastslhdsa C ABI.
 *
 * The addon mirrors the C ABI: every function takes integers and
 * Uint8Arrays and returns the library status. JavaScript (lib/core.mjs)
 * owns the typed API, the error mapping and the argument checks; the addon
 * checks argument types again so that no JavaScript value can make it read
 * or write memory it does not own.
 *
 * Synchronous calls pass the Uint8Array memory straight to the library: no
 * JavaScript runs during the call, so the memory cannot move, be detached or
 * change. Asynchronous calls run on the libuv thread pool and copy every
 * input into native memory first, then copy outputs back on the main thread.
 */
#define NAPI_VERSION 8
#include <node_api.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

/* Signing variants of the sign entry points (internal dispatch only). */
#define MODE_HEDGED 0
#define MODE_DETERMINISTIC 1
/* prehash 0 selects pure SLH-DSA; 1..12 are FASTSLHDSA_PREHASH_*. */
#define PREHASH_PURE 0
#define PREHASH_LAST FASTSLHDSA_PREHASH_SHAKE_256

/* A status the library never returns: the library or the runtime broke its
 * contract (a short signature, an output array resized during async work). */
#define STATUS_BINDING_INVARIANT (-1000)

#define ARGS_MAX 8
#define INPUTS_MAX 4
#define OUTPUTS_MAX 2

/* Tag of the externals that hold a signer, so no other external is taken
 * for one. */
static const napi_type_tag signer_tag = {0x6661737473686c64ULL, 0x7361736967686e72ULL};

typedef struct {
    void *memory;
    size_t memory_len;
    int destroyed;
} Signer;

/* ------------------------------------------------------------ helpers */

static napi_value throw_type(napi_env env, const char *message) {
    napi_throw_type_error(env, "ERR_INVALID_ARG_TYPE", message);
    return NULL;
}

static napi_value throw_memory(napi_env env) {
    napi_throw_error(env, "ERR_OUT_OF_MEMORY", "fastslhdsa: out of native memory");
    return NULL;
}

static int get_args(napi_env env, napi_callback_info info, size_t expected, napi_value *args) {
    size_t count = ARGS_MAX;
    if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok) return 0;
    if (count != expected) {
        throw_type(env, "fastslhdsa native: wrong argument count");
        return 0;
    }
    return 1;
}

static int get_i32(napi_env env, napi_value value, int32_t *out) {
    napi_valuetype type;
    if (napi_typeof(env, value, &type) != napi_ok || type != napi_number) {
        throw_type(env, "fastslhdsa native: expected an integer");
        return 0;
    }
    return napi_get_value_int32(env, value, out) == napi_ok;
}

static int get_bytes(napi_env env, napi_value value, uint8_t **data, size_t *len) {
    bool is_typed = false;
    if (napi_is_typedarray(env, value, &is_typed) != napi_ok || !is_typed) {
        throw_type(env, "fastslhdsa native: expected a Uint8Array");
        return 0;
    }
    napi_typedarray_type type;
    void *raw = NULL;
    if (napi_get_typedarray_info(env, value, &type, len, &raw, NULL, NULL) != napi_ok) return 0;
    if (type != napi_uint8_array) {
        throw_type(env, "fastslhdsa native: expected a Uint8Array");
        return 0;
    }
    *data = *len == 0 ? NULL : (uint8_t *)raw;
    return 1;
}

static napi_value make_i32(napi_env env, int32_t value) {
    napi_value result;
    if (napi_create_int32(env, value, &result) != napi_ok) return NULL;
    return result;
}

static napi_value make_string(napi_env env, const char *value) {
    napi_value result;
    if (napi_create_string_utf8(env, value, NAPI_AUTO_LENGTH, &result) != napi_ok) return NULL;
    return result;
}

static napi_value make_null(napi_env env) {
    napi_value result;
    if (napi_get_null(env, &result) != napi_ok) return NULL;
    return result;
}

static int get_mode(napi_env env, napi_value value, int32_t *mode) {
    if (!get_i32(env, value, mode)) return 0;
    if (*mode != MODE_HEDGED && *mode != MODE_DETERMINISTIC) {
        napi_throw_range_error(env, "ERR_OUT_OF_RANGE", "fastslhdsa native: bad signing mode");
        return 0;
    }
    return 1;
}

static int get_prehash(napi_env env, napi_value value, int32_t *prehash) {
    if (!get_i32(env, value, prehash)) return 0;
    if (*prehash < PREHASH_PURE || *prehash > PREHASH_LAST) {
        napi_throw_range_error(env, "ERR_OUT_OF_RANGE", "fastslhdsa native: bad pre-hash function");
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------ library calls (any thread) */

static int32_t call_sign(int32_t param, int32_t mode, int32_t prehash, const uint8_t *sk, size_t sk_len,
                         const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig,
                         size_t sig_len) {
    size_t written = 0;
    int32_t status;
    if (prehash == PREHASH_PURE) {
        status = mode == MODE_HEDGED
                     ? fastslhdsa_sign(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig, sig_len, &written)
                     : fastslhdsa_sign_deterministic(param, sk, sk_len, msg, msg_len, ctx, ctx_len, sig, sig_len,
                                                     &written);
    } else {
        status = mode == MODE_HEDGED ? fastslhdsa_sign_prehash(param, prehash, sk, sk_len, msg, msg_len, ctx, ctx_len,
                                                               sig, sig_len, &written)
                                     : fastslhdsa_sign_prehash_deterministic(param, prehash, sk, sk_len, msg, msg_len,
                                                                             ctx, ctx_len, sig, sig_len, &written);
    }
    if (status == FASTSLHDSA_OK && written != sig_len) return STATUS_BINDING_INVARIANT;
    return status;
}

static int32_t call_verify(int32_t param, int32_t prehash, const uint8_t *pk, size_t pk_len, const uint8_t *msg,
                           size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len) {
    if (prehash == PREHASH_PURE) {
        return fastslhdsa_verify(param, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
    }
    return fastslhdsa_verify_prehash(param, prehash, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len);
}

static int32_t call_signer_sign(void *memory, int32_t mode, int32_t prehash, const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len, uint8_t *sig, size_t sig_len) {
    size_t written = 0;
    int32_t status;
    if (prehash == PREHASH_PURE) {
        status = mode == MODE_HEDGED
                     ? fastslhdsa_signer_sign(memory, msg, msg_len, ctx, ctx_len, sig, sig_len, &written)
                     : fastslhdsa_signer_sign_deterministic(memory, msg, msg_len, ctx, ctx_len, sig, sig_len, &written);
    } else {
        status = mode == MODE_HEDGED ? fastslhdsa_signer_sign_prehash(memory, prehash, msg, msg_len, ctx, ctx_len, sig,
                                                                      sig_len, &written)
                                     : fastslhdsa_signer_sign_prehash_deterministic(memory, prehash, msg, msg_len, ctx,
                                                                                    ctx_len, sig, sig_len, &written);
    }
    if (status == FASTSLHDSA_OK && written != sig_len) return STATUS_BINDING_INVARIANT;
    return status;
}

/* ------------------------------------------------------------ signer handles */

static void signer_finalize(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    Signer *signer = (Signer *)data;
    if (!signer->destroyed) {
        /* Async work holds a reference to the handle, so nothing can run on
         * the signer once the handle is collected and destroy is never busy
         * here. Were it ever busy, the memory is leaked, never freed under a
         * running thread. */
        if (fastslhdsa_signer_destroy(signer->memory) != FASTSLHDSA_OK) return;
        signer->destroyed = 1;
    }
    free(signer->memory);
    free(signer);
}

static int get_signer(napi_env env, napi_value value, Signer **out) {
    bool tagged = false;
    if (napi_check_object_type_tag(env, value, &signer_tag, &tagged) != napi_ok || !tagged) {
        throw_type(env, "fastslhdsa native: expected a signer handle");
        return 0;
    }
    void *data = NULL;
    if (napi_get_value_external(env, value, &data) != napi_ok) return 0;
    *out = (Signer *)data;
    return 1;
}

/* signerNew(param, cacheLayers) -> handle, or null for an unknown pair.
 * The handle owns fastslhdsa_signer_size bytes of native memory that never
 * move; they are freed only by the handle's finalizer after destroy. */
static napi_value js_signer_new(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param, layers;
    if (!get_args(env, info, 2, args) || !get_i32(env, args[0], &param) || !get_i32(env, args[1], &layers)) return NULL;
    size_t size = fastslhdsa_signer_size(param, layers);
    if (size == 0) return make_null(env);
    Signer *signer = (Signer *)calloc(1, sizeof(Signer));
    void *memory = calloc(1, size);
    if (signer == NULL || memory == NULL) {
        free(signer);
        free(memory);
        return throw_memory(env);
    }
    signer->memory = memory;
    signer->memory_len = size;
    napi_value result;
    if (napi_create_external(env, signer, signer_finalize, NULL, &result) != napi_ok) {
        free(memory);
        free(signer);
        return NULL;
    }
    if (napi_type_tag_object(env, result, &signer_tag) != napi_ok) return NULL;
    return result;
}

/* ------------------------------------------------------------ async work */

enum Op { OP_KEYGEN, OP_SIGN, OP_VERIFY, OP_SIGNER_INIT, OP_SIGNER_SIGN };

typedef struct {
    uint8_t *data;
    size_t len;
} Copy;

typedef struct {
    enum Op op;
    int32_t ints[4];
    Copy inputs[INPUTS_MAX];
    Copy outputs[OUTPUTS_MAX];
    napi_ref output_refs[OUTPUTS_MAX];
    Signer *signer;
    napi_ref signer_ref;
    int32_t status;
    napi_deferred deferred;
    napi_async_work work;
} Job;

/* Inputs may hold a secret key and outputs a fresh one: wipe both. */
static void job_free(napi_env env, Job *job) {
    for (int i = 0; i < INPUTS_MAX; i++) {
        fastslhdsa_zeroize(job->inputs[i].data, job->inputs[i].len);
        free(job->inputs[i].data);
    }
    for (int i = 0; i < OUTPUTS_MAX; i++) {
        fastslhdsa_zeroize(job->outputs[i].data, job->outputs[i].len);
        free(job->outputs[i].data);
        if (job->output_refs[i] != NULL) napi_delete_reference(env, job->output_refs[i]);
    }
    if (job->signer_ref != NULL) napi_delete_reference(env, job->signer_ref);
    if (job->work != NULL) napi_delete_async_work(env, job->work);
    free(job);
}

static napi_value job_fail(napi_env env, Job *job) {
    job_free(env, job);
    return NULL;
}

/* Copies a Uint8Array argument into native memory (one byte at least, so
 * malloc never sees 0; an empty input is passed to the library as NULL). */
static int job_input(napi_env env, Job *job, int index, napi_value value) {
    uint8_t *data;
    size_t len;
    if (!get_bytes(env, value, &data, &len)) return 0;
    job->inputs[index].data = (uint8_t *)malloc(len == 0 ? 1 : len);
    if (job->inputs[index].data == NULL) {
        throw_memory(env);
        return 0;
    }
    if (len != 0) memcpy(job->inputs[index].data, data, len);
    job->inputs[index].len = len;
    return 1;
}

static int job_output(napi_env env, Job *job, int index, napi_value value) {
    uint8_t *data;
    size_t len;
    if (!get_bytes(env, value, &data, &len)) return 0;
    job->outputs[index].data = (uint8_t *)calloc(1, len == 0 ? 1 : len);
    if (job->outputs[index].data == NULL) {
        throw_memory(env);
        return 0;
    }
    job->outputs[index].len = len;
    return napi_create_reference(env, value, 1, &job->output_refs[index]) == napi_ok;
}

static int job_signer(napi_env env, Job *job, napi_value value) {
    if (!get_signer(env, value, &job->signer)) return 0;
    return napi_create_reference(env, value, 1, &job->signer_ref) == napi_ok;
}

#define IN(i) (job->inputs[i].len == 0 ? NULL : job->inputs[i].data), job->inputs[i].len
#define OUT(i) job->outputs[i].data, job->outputs[i].len

static void job_execute(napi_env env, void *data) {
    (void)env;
    Job *job = (Job *)data;
    switch (job->op) {
    case OP_KEYGEN:
        job->status = fastslhdsa_keygen(job->ints[0], OUT(0), OUT(1));
        break;
    case OP_SIGN:
        job->status = call_sign(job->ints[0], job->ints[1], job->ints[2], IN(0), IN(1), IN(2), OUT(0));
        break;
    case OP_VERIFY:
        job->status = call_verify(job->ints[0], job->ints[1], IN(0), IN(1), IN(2), IN(3));
        break;
    case OP_SIGNER_INIT:
        job->status = fastslhdsa_signer_init(job->signer->memory, job->signer->memory_len, job->ints[0], IN(0),
                                             (uint32_t)job->ints[1], job->ints[2]);
        break;
    case OP_SIGNER_SIGN:
        job->status = call_signer_sign(job->signer->memory, job->ints[0], job->ints[1], IN(0), IN(1), OUT(0));
        break;
    }
}

/* Copies the outputs into the caller's Uint8Arrays, which the job keeps
 * referenced. One detached or resized meanwhile fails the whole call. */
static void job_copy_out(napi_env env, Job *job) {
    for (int i = 0; i < OUTPUTS_MAX; i++) {
        if (job->output_refs[i] == NULL) continue;
        napi_value array;
        uint8_t *data = NULL;
        size_t len = 0;
        if (napi_get_reference_value(env, job->output_refs[i], &array) != napi_ok ||
            !get_bytes(env, array, &data, &len) || len != job->outputs[i].len) {
            bool pending = false;
            napi_is_exception_pending(env, &pending);
            if (pending) {
                napi_value ignored;
                napi_get_and_clear_last_exception(env, &ignored);
            }
            job->status = STATUS_BINDING_INVARIANT;
            continue;
        }
        if (len != 0) memcpy(data, job->outputs[i].data, len);
    }
}

static void job_complete(napi_env env, napi_status work_status, void *data) {
    Job *job = (Job *)data;
    if (work_status == napi_ok) {
        job_copy_out(env, job);
    } else {
        job->status = STATUS_BINDING_INVARIANT;
    }
    napi_resolve_deferred(env, job->deferred, make_i32(env, job->status));
    job_free(env, job);
}

static Job *job_new(napi_env env, enum Op op) {
    Job *job = (Job *)calloc(1, sizeof(Job));
    if (job == NULL) {
        throw_memory(env);
        return NULL;
    }
    job->op = op;
    return job;
}

/* Queues the job and returns a promise of its status. */
static napi_value job_start(napi_env env, Job *job) {
    napi_value promise, name;
    if (napi_create_promise(env, &job->deferred, &promise) != napi_ok) return job_fail(env, job);
    if (napi_create_string_utf8(env, "fastslhdsa", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, NULL, name, job_execute, job_complete, job, &job->work) != napi_ok ||
        napi_queue_async_work(env, job->work) != napi_ok) {
        napi_reject_deferred(env, job->deferred, make_string(env, "fastslhdsa: could not queue async work"));
        job_free(env, job);
        return promise;
    }
    return promise;
}

/* ------------------------------------------------------------ metadata */

static napi_value js_abi_version(napi_env env, napi_callback_info info) {
    (void)info;
    return make_i32(env, fastslhdsa_abi_version());
}

static napi_value js_check_abi(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t expected;
    if (!get_args(env, info, 1, args) || !get_i32(env, args[0], &expected)) return NULL;
    return make_i32(env, fastslhdsa_check_abi(expected));
}

static napi_value js_version(napi_env env, napi_callback_info info) {
    (void)info;
    return make_string(env, fastslhdsa_version());
}

static napi_value js_cpu_variant(napi_env env, napi_callback_info info) {
    (void)info;
    return make_string(env, fastslhdsa_cpu_variant());
}

static napi_value js_status_string(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t status;
    if (!get_args(env, info, 1, args) || !get_i32(env, args[0], &status)) return NULL;
    return make_string(env, fastslhdsa_status_string(status));
}

/* paramInfo(param) -> [name, pkBytes, skBytes, sigBytes, seedBytes] or null. */
static napi_value js_param_info(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param;
    if (!get_args(env, info, 1, args) || !get_i32(env, args[0], &param)) return NULL;
    const char *name = fastslhdsa_param_name(param);
    if (name == NULL) return make_null(env);
    napi_value result;
    if (napi_create_array_with_length(env, 5, &result) != napi_ok) return NULL;
    napi_set_element(env, result, 0, make_string(env, name));
    napi_set_element(env, result, 1, make_i32(env, (int32_t)fastslhdsa_public_key_bytes(param)));
    napi_set_element(env, result, 2, make_i32(env, (int32_t)fastslhdsa_secret_key_bytes(param)));
    napi_set_element(env, result, 3, make_i32(env, (int32_t)fastslhdsa_signature_bytes(param)));
    napi_set_element(env, result, 4, make_i32(env, (int32_t)fastslhdsa_seed_bytes(param)));
    return result;
}

/* signerSize(param, cacheLayers) -> bytes (0 for an unknown pair). */
static napi_value js_signer_size(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param, layers;
    if (!get_args(env, info, 2, args) || !get_i32(env, args[0], &param) || !get_i32(env, args[1], &layers)) return NULL;
    napi_value result;
    if (napi_create_double(env, (double)fastslhdsa_signer_size(param, layers), &result) != napi_ok) return NULL;
    return result;
}

static napi_value js_zeroize(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    uint8_t *data;
    size_t len;
    if (!get_args(env, info, 1, args) || !get_bytes(env, args[0], &data, &len)) return NULL;
    fastslhdsa_zeroize(data, len);
    return NULL;
}

/* ------------------------------------------------------------ keys */

/* keygen(param, pkOut, skOut) -> status */
static napi_value js_keygen(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param;
    uint8_t *pk, *sk;
    size_t pk_len, sk_len;
    if (!get_args(env, info, 3, args) || !get_i32(env, args[0], &param) || !get_bytes(env, args[1], &pk, &pk_len) ||
        !get_bytes(env, args[2], &sk, &sk_len))
        return NULL;
    return make_i32(env, fastslhdsa_keygen(param, pk, pk_len, sk, sk_len));
}

static napi_value js_keygen_async(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Job *job;
    if (!get_args(env, info, 3, args) || (job = job_new(env, OP_KEYGEN)) == NULL) return NULL;
    if (!get_i32(env, args[0], &job->ints[0]) || !job_output(env, job, 0, args[1]) || !job_output(env, job, 1, args[2]))
        return job_fail(env, job);
    return job_start(env, job);
}

/* keygenFromSeed(param, seed, pkOut, skOut) -> status */
static napi_value js_keygen_from_seed(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param;
    uint8_t *seed, *pk, *sk;
    size_t seed_len, pk_len, sk_len;
    if (!get_args(env, info, 4, args) || !get_i32(env, args[0], &param) || !get_bytes(env, args[1], &seed, &seed_len) ||
        !get_bytes(env, args[2], &pk, &pk_len) || !get_bytes(env, args[3], &sk, &sk_len))
        return NULL;
    return make_i32(env, fastslhdsa_keygen_from_seed(param, seed, seed_len, pk, pk_len, sk, sk_len));
}

/* publicKeyFromSecretKey(param, sk, pkOut) -> status */
static napi_value js_public_key_from_secret_key(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param;
    uint8_t *sk, *pk;
    size_t sk_len, pk_len;
    if (!get_args(env, info, 3, args) || !get_i32(env, args[0], &param) || !get_bytes(env, args[1], &sk, &sk_len) ||
        !get_bytes(env, args[2], &pk, &pk_len))
        return NULL;
    return make_i32(env, fastslhdsa_public_key_from_secret_key(param, sk, sk_len, pk, pk_len));
}

/* ------------------------------------------------------------ signing and verification */

/* sign(param, mode, prehash, sk, msg, ctx, sigOut) -> status */
static napi_value js_sign(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param, mode, prehash;
    uint8_t *sk, *msg, *ctx, *sig;
    size_t sk_len, msg_len, ctx_len, sig_len;
    if (!get_args(env, info, 7, args) || !get_i32(env, args[0], &param) || !get_mode(env, args[1], &mode) ||
        !get_prehash(env, args[2], &prehash) || !get_bytes(env, args[3], &sk, &sk_len) ||
        !get_bytes(env, args[4], &msg, &msg_len) || !get_bytes(env, args[5], &ctx, &ctx_len) ||
        !get_bytes(env, args[6], &sig, &sig_len))
        return NULL;
    return make_i32(env, call_sign(param, mode, prehash, sk, sk_len, msg, msg_len, ctx, ctx_len, sig, sig_len));
}

static napi_value js_sign_async(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Job *job;
    if (!get_args(env, info, 7, args) || (job = job_new(env, OP_SIGN)) == NULL) return NULL;
    if (!get_i32(env, args[0], &job->ints[0]) || !get_mode(env, args[1], &job->ints[1]) ||
        !get_prehash(env, args[2], &job->ints[2]) || !job_input(env, job, 0, args[3]) ||
        !job_input(env, job, 1, args[4]) || !job_input(env, job, 2, args[5]) || !job_output(env, job, 0, args[6]))
        return job_fail(env, job);
    return job_start(env, job);
}

/* verify(param, prehash, pk, msg, ctx, sig) -> status */
static napi_value js_verify(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    int32_t param, prehash;
    uint8_t *pk, *msg, *ctx, *sig;
    size_t pk_len, msg_len, ctx_len, sig_len;
    if (!get_args(env, info, 6, args) || !get_i32(env, args[0], &param) || !get_prehash(env, args[1], &prehash) ||
        !get_bytes(env, args[2], &pk, &pk_len) || !get_bytes(env, args[3], &msg, &msg_len) ||
        !get_bytes(env, args[4], &ctx, &ctx_len) || !get_bytes(env, args[5], &sig, &sig_len))
        return NULL;
    return make_i32(env, call_verify(param, prehash, pk, pk_len, msg, msg_len, ctx, ctx_len, sig, sig_len));
}

static napi_value js_verify_async(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Job *job;
    if (!get_args(env, info, 6, args) || (job = job_new(env, OP_VERIFY)) == NULL) return NULL;
    if (!get_i32(env, args[0], &job->ints[0]) || !get_prehash(env, args[1], &job->ints[1]) ||
        !job_input(env, job, 0, args[2]) || !job_input(env, job, 1, args[3]) || !job_input(env, job, 2, args[4]) ||
        !job_input(env, job, 3, args[5]))
        return job_fail(env, job);
    return job_start(env, job);
}

/* ------------------------------------------------------------ signer calls */

/* signerInit(handle, param, sk, threads, cacheLayers) -> status */
static napi_value js_signer_init(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Signer *signer;
    int32_t param, threads, layers;
    uint8_t *sk;
    size_t sk_len;
    if (!get_args(env, info, 5, args) || !get_signer(env, args[0], &signer) || !get_i32(env, args[1], &param) ||
        !get_bytes(env, args[2], &sk, &sk_len) || !get_i32(env, args[3], &threads) || !get_i32(env, args[4], &layers))
        return NULL;
    if (signer->destroyed) return make_i32(env, FASTSLHDSA_ERR_BAD_HANDLE);
    if (threads < 0) return make_i32(env, FASTSLHDSA_ERR_BAD_THREAD_COUNT);
    return make_i32(env, fastslhdsa_signer_init(signer->memory, signer->memory_len, param, sk, sk_len,
                                                (uint32_t)threads, layers));
}

static napi_value js_signer_init_async(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Job *job;
    if (!get_args(env, info, 5, args) || (job = job_new(env, OP_SIGNER_INIT)) == NULL) return NULL;
    if (!job_signer(env, job, args[0]) || !get_i32(env, args[1], &job->ints[0]) || !job_input(env, job, 0, args[2]) ||
        !get_i32(env, args[3], &job->ints[1]) || !get_i32(env, args[4], &job->ints[2]))
        return job_fail(env, job);
    if (job->signer->destroyed || job->ints[1] < 0) {
        napi_throw_range_error(env, "ERR_OUT_OF_RANGE", "fastslhdsa native: destroyed signer or negative threads");
        return job_fail(env, job);
    }
    return job_start(env, job);
}

/* signerSign(handle, mode, prehash, msg, ctx, sigOut) -> status */
static napi_value js_signer_sign(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Signer *signer;
    int32_t mode, prehash;
    uint8_t *msg, *ctx, *sig;
    size_t msg_len, ctx_len, sig_len;
    if (!get_args(env, info, 6, args) || !get_signer(env, args[0], &signer) || !get_mode(env, args[1], &mode) ||
        !get_prehash(env, args[2], &prehash) || !get_bytes(env, args[3], &msg, &msg_len) ||
        !get_bytes(env, args[4], &ctx, &ctx_len) || !get_bytes(env, args[5], &sig, &sig_len))
        return NULL;
    if (signer->destroyed) return make_i32(env, FASTSLHDSA_ERR_BAD_HANDLE);
    return make_i32(env, call_signer_sign(signer->memory, mode, prehash, msg, msg_len, ctx, ctx_len, sig, sig_len));
}

static napi_value js_signer_sign_async(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Job *job;
    if (!get_args(env, info, 6, args) || (job = job_new(env, OP_SIGNER_SIGN)) == NULL) return NULL;
    if (!job_signer(env, job, args[0]) || !get_mode(env, args[1], &job->ints[0]) ||
        !get_prehash(env, args[2], &job->ints[1]) || !job_input(env, job, 0, args[3]) ||
        !job_input(env, job, 1, args[4]) || !job_output(env, job, 0, args[5]))
        return job_fail(env, job);
    if (job->signer->destroyed) {
        napi_throw_range_error(env, "ERR_OUT_OF_RANGE", "fastslhdsa native: destroyed signer");
        return job_fail(env, job);
    }
    return job_start(env, job);
}

/* signerPublicKey(handle, pkOut) -> status */
static napi_value js_signer_public_key(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Signer *signer;
    uint8_t *pk;
    size_t pk_len;
    if (!get_args(env, info, 2, args) || !get_signer(env, args[0], &signer) || !get_bytes(env, args[1], &pk, &pk_len))
        return NULL;
    if (signer->destroyed) return make_i32(env, FASTSLHDSA_ERR_BAD_HANDLE);
    return make_i32(env, fastslhdsa_signer_public_key(signer->memory, pk, pk_len));
}

/* signerDestroy(handle) -> status. Joins the threads and zeroizes the
 * memory; the memory itself is freed with the handle. Idempotent. */
static napi_value js_signer_destroy(napi_env env, napi_callback_info info) {
    napi_value args[ARGS_MAX];
    Signer *signer;
    if (!get_args(env, info, 1, args) || !get_signer(env, args[0], &signer)) return NULL;
    if (signer->destroyed) return make_i32(env, FASTSLHDSA_OK);
    int32_t status = fastslhdsa_signer_destroy(signer->memory);
    if (status == FASTSLHDSA_OK) signer->destroyed = 1;
    return make_i32(env, status);
}

/* ------------------------------------------------------------ module */

#define METHOD(name, function) {name, NULL, function, NULL, NULL, NULL, napi_enumerable, NULL}

static napi_value init(napi_env env, napi_value exports) {
    if (fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) != FASTSLHDSA_OK) {
        napi_throw_error(env, "ERR_FASTSLHDSA_ABI",
                         "fastslhdsa: the linked library has a different ABI version than this addon");
        return NULL;
    }
    napi_property_descriptor properties[] = {
        METHOD("abiVersion", js_abi_version),
        METHOD("checkAbi", js_check_abi),
        METHOD("version", js_version),
        METHOD("cpuVariant", js_cpu_variant),
        METHOD("statusString", js_status_string),
        METHOD("paramInfo", js_param_info),
        METHOD("signerSize", js_signer_size),
        METHOD("zeroize", js_zeroize),
        METHOD("keygen", js_keygen),
        METHOD("keygenAsync", js_keygen_async),
        METHOD("keygenFromSeed", js_keygen_from_seed),
        METHOD("publicKeyFromSecretKey", js_public_key_from_secret_key),
        METHOD("sign", js_sign),
        METHOD("signAsync", js_sign_async),
        METHOD("verify", js_verify),
        METHOD("verifyAsync", js_verify_async),
        METHOD("signerNew", js_signer_new),
        METHOD("signerInit", js_signer_init),
        METHOD("signerInitAsync", js_signer_init_async),
        METHOD("signerSign", js_signer_sign),
        METHOD("signerSignAsync", js_signer_sign_async),
        METHOD("signerPublicKey", js_signer_public_key),
        METHOD("signerDestroy", js_signer_destroy),
    };
    if (napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties) != napi_ok)
        return NULL;
    return exports;
}

NAPI_MODULE(fastslhdsa, init)
