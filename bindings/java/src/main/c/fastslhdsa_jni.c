/*
 * JNI glue between io.github.gakonst.fastslhdsa.Native and the fastslhdsa C
 * ABI (include/fastslhdsa.h), linked statically with libfastslhdsa.a into one
 * shared library per target.
 *
 * Every Java array is copied into C memory with Get/SetByteArrayRegion, so
 * the library never sees memory the garbage collector may move. Copies of
 * secret keys and seeds live on the stack and are zeroized before return.
 * Inputs above INPUT_STACK_BYTES are copied into malloc memory. Java checks
 * offsets and lengths first; the glue checks them again and the library
 * checks every length it is given.
 */
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fastslhdsa.h"

/* Bumped together with Native.GLUE_VERSION on any change of the natives. */
#define GLUE_VERSION 1
/* Inputs up to this many bytes are copied to the stack. */
#define INPUT_STACK_BYTES 4096
/* Bits of the mode argument of the sign functions. */
#define MODE_DETERMINISTIC 1
#define MODE_PREHASH 2
#define MODE_ALL (MODE_DETERMINISTIC | MODE_PREHASH)
/* Returned when the glue raised a Java exception; not a library status. */
#define GLUE_EXCEPTION_PENDING (-1000)
/* small_copy results besides a length. */
#define SMALL_COPY_EXCEPTION (-1)
#define SMALL_COPY_TOO_LONG (-2)

#define JNI_NAME(name) Java_io_github_gakonst_fastslhdsa_Native_##name

/* A copy of a Java byte range in C memory. */
typedef struct {
    uint8_t stack[INPUT_STACK_BYTES];
    uint8_t *data;
    size_t len;
    int heap;
} input_copy;

static void throw_named(JNIEnv *env, const char *class_name, const char *message) {
    jclass cls = (*env)->FindClass(env, class_name);
    if (cls != NULL) (*env)->ThrowNew(env, cls, message);
}

/* Copies array[offset, offset + len) into copy: 0 on success, -1 with a
 * pending Java exception. A NULL array is an empty input. */
static int input_copy_init(JNIEnv *env, input_copy *copy, jbyteArray array, jint offset, jint len) {
    copy->data = NULL;
    copy->len = 0;
    copy->heap = 0;
    if (array == NULL) {
        if (len == 0) return 0;
        throw_named(env, "java/lang/IllegalArgumentException", "null input with a nonzero length");
        return -1;
    }
    if (offset < 0 || len < 0 || offset > (*env)->GetArrayLength(env, array) - len) {
        throw_named(env, "java/lang/IndexOutOfBoundsException", "input range outside the array");
        return -1;
    }
    if (len == 0) return 0;
    if ((size_t)len <= sizeof(copy->stack)) {
        copy->data = copy->stack;
    } else {
        copy->data = (uint8_t *)malloc((size_t)len);
        if (copy->data == NULL) {
            throw_named(env, "java/lang/OutOfMemoryError", "fastslhdsa: no memory to copy an input");
            return -1;
        }
        copy->heap = 1;
    }
    (*env)->GetByteArrayRegion(env, array, offset, len, (jbyte *)copy->data);
    copy->len = (size_t)len;
    return (*env)->ExceptionCheck(env) ? -1 : 0;
}

static void input_copy_deinit(input_copy *copy) {
    if (copy->heap) free(copy->data);
    copy->data = NULL;
    copy->len = 0;
    copy->heap = 0;
}

/* Copies a whole key, seed or public key array into buffer[0, capacity).
 * Returns its length, SMALL_COPY_TOO_LONG, or SMALL_COPY_EXCEPTION. */
static jint small_copy(JNIEnv *env, jbyteArray array, uint8_t *buffer, jint capacity) {
    if (array == NULL) {
        throw_named(env, "java/lang/NullPointerException", "fastslhdsa: key bytes");
        return SMALL_COPY_EXCEPTION;
    }
    jint len = (*env)->GetArrayLength(env, array);
    if (len > capacity) return SMALL_COPY_TOO_LONG;
    (*env)->GetByteArrayRegion(env, array, 0, len, (jbyte *)buffer);
    return (*env)->ExceptionCheck(env) ? SMALL_COPY_EXCEPTION : len;
}

/* The status for a negative small_copy result. */
static jint small_copy_status(jint result) {
    return result == SMALL_COPY_TOO_LONG ? FASTSLHDSA_ERR_BAD_LENGTH : GLUE_EXCEPTION_PENDING;
}

JNIEXPORT jint JNICALL JNI_NAME(glueVersion)(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return GLUE_VERSION;
}

JNIEXPORT jint JNICALL JNI_NAME(headerAbiVersion)(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return FASTSLHDSA_ABI_VERSION;
}

JNIEXPORT jint JNICALL JNI_NAME(checkAbi)(JNIEnv *env, jclass cls, jint expected) {
    (void)env;
    (void)cls;
    return fastslhdsa_check_abi(expected);
}

JNIEXPORT jint JNICALL JNI_NAME(abiVersion)(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return fastslhdsa_abi_version();
}

JNIEXPORT jstring JNICALL JNI_NAME(version)(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, fastslhdsa_version());
}

JNIEXPORT jstring JNICALL JNI_NAME(statusString)(JNIEnv *env, jclass cls, jint status) {
    (void)cls;
    return (*env)->NewStringUTF(env, fastslhdsa_status_string(status));
}

JNIEXPORT jstring JNICALL JNI_NAME(cpuVariant)(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, fastslhdsa_cpu_variant());
}

JNIEXPORT jstring JNICALL JNI_NAME(paramName)(JNIEnv *env, jclass cls, jint param) {
    (void)cls;
    const char *name = fastslhdsa_param_name(param);
    return name == NULL ? NULL : (*env)->NewStringUTF(env, name);
}

JNIEXPORT jlong JNICALL JNI_NAME(signatureBytes)(JNIEnv *env, jclass cls, jint param) {
    (void)env;
    (void)cls;
    return (jlong)fastslhdsa_signature_bytes(param);
}

JNIEXPORT jlong JNICALL JNI_NAME(publicKeyBytes)(JNIEnv *env, jclass cls, jint param) {
    (void)env;
    (void)cls;
    return (jlong)fastslhdsa_public_key_bytes(param);
}

JNIEXPORT jlong JNICALL JNI_NAME(secretKeyBytes)(JNIEnv *env, jclass cls, jint param) {
    (void)env;
    (void)cls;
    return (jlong)fastslhdsa_secret_key_bytes(param);
}

JNIEXPORT jlong JNICALL JNI_NAME(seedBytes)(JNIEnv *env, jclass cls, jint param) {
    (void)env;
    (void)cls;
    return (jlong)fastslhdsa_seed_bytes(param);
}

JNIEXPORT jlong JNICALL JNI_NAME(signerBytes)(JNIEnv *env, jclass cls, jint param, jint cache_layers) {
    (void)env;
    (void)cls;
    return (jlong)fastslhdsa_signer_size(param, cache_layers);
}

/* Writes the key pair to pk_out and sk_out (exact lengths); seed NULL draws
 * a random key pair. Stack copies of secrets are zeroized before return. */
static jint keygen_common(JNIEnv *env, jint param, jbyteArray seed, jbyteArray pk_out, jbyteArray sk_out) {
    uint8_t seed_buffer[FASTSLHDSA_SEED_BYTES_MAX];
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    size_t pk_len = fastslhdsa_public_key_bytes(param);
    size_t sk_len = fastslhdsa_secret_key_bytes(param);
    if (pk_len == 0 || sk_len == 0) return FASTSLHDSA_ERR_BAD_PARAM;
    if ((size_t)(*env)->GetArrayLength(env, pk_out) != pk_len) return FASTSLHDSA_ERR_BAD_LENGTH;
    if ((size_t)(*env)->GetArrayLength(env, sk_out) != sk_len) return FASTSLHDSA_ERR_BAD_LENGTH;
    int32_t status;
    if (seed == NULL) {
        status = fastslhdsa_keygen(param, pk, pk_len, sk, sk_len);
    } else {
        jint seed_len = small_copy(env, seed, seed_buffer, FASTSLHDSA_SEED_BYTES_MAX);
        if (seed_len < 0) return small_copy_status(seed_len);
        status = fastslhdsa_keygen_from_seed(param, seed_buffer, (size_t)seed_len, pk, pk_len, sk, sk_len);
        fastslhdsa_zeroize(seed_buffer, sizeof(seed_buffer));
    }
    if (status == FASTSLHDSA_OK) {
        (*env)->SetByteArrayRegion(env, pk_out, 0, (jsize)pk_len, (const jbyte *)pk);
        (*env)->SetByteArrayRegion(env, sk_out, 0, (jsize)sk_len, (const jbyte *)sk);
    }
    fastslhdsa_zeroize(sk, sizeof(sk));
    return status;
}

JNIEXPORT jint JNICALL JNI_NAME(keygen0)(JNIEnv *env, jclass cls, jint param, jbyteArray pk_out, jbyteArray sk_out) {
    (void)cls;
    return keygen_common(env, param, NULL, pk_out, sk_out);
}

JNIEXPORT jint JNICALL JNI_NAME(keygenFromSeed0)(JNIEnv *env, jclass cls, jint param, jbyteArray seed, jbyteArray pk_out,
                                                jbyteArray sk_out) {
    (void)cls;
    if (seed == NULL) {
        throw_named(env, "java/lang/NullPointerException", "fastslhdsa: seed");
        return GLUE_EXCEPTION_PENDING;
    }
    return keygen_common(env, param, seed, pk_out, sk_out);
}

JNIEXPORT jint JNICALL JNI_NAME(publicKeyFromSecretKey0)(JNIEnv *env, jclass cls, jint param, jbyteArray sk_in,
                                                        jbyteArray pk_out) {
    (void)cls;
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    jint pk_len = (*env)->GetArrayLength(env, pk_out);
    if (pk_len > FASTSLHDSA_PUBLIC_KEY_BYTES_MAX) return FASTSLHDSA_ERR_BAD_LENGTH;
    jint sk_len = small_copy(env, sk_in, sk, FASTSLHDSA_SECRET_KEY_BYTES_MAX);
    if (sk_len < 0) return small_copy_status(sk_len);
    int32_t status = fastslhdsa_public_key_from_secret_key(param, sk, (size_t)sk_len, pk, (size_t)pk_len);
    fastslhdsa_zeroize(sk, sizeof(sk));
    if (status == FASTSLHDSA_OK) (*env)->SetByteArrayRegion(env, pk_out, 0, pk_len, (const jbyte *)pk);
    return status;
}

/* The one-shot signing function of mode; sk is validated by the library. */
static int32_t sign_dispatch(jint mode, jint param, jint prehash, const uint8_t *sk, size_t sk_len, const input_copy *message,
                             const input_copy *context, uint8_t *sig, size_t sig_capacity, size_t *sig_len) {
    switch (mode) {
    case 0:
        return fastslhdsa_sign(param, sk, sk_len, message->data, message->len, context->data, context->len, sig,
                               sig_capacity, sig_len);
    case MODE_DETERMINISTIC:
        return fastslhdsa_sign_deterministic(param, sk, sk_len, message->data, message->len, context->data, context->len,
                                             sig, sig_capacity, sig_len);
    case MODE_PREHASH:
        return fastslhdsa_sign_prehash(param, prehash, sk, sk_len, message->data, message->len, context->data,
                                       context->len, sig, sig_capacity, sig_len);
    default:
        return fastslhdsa_sign_prehash_deterministic(param, prehash, sk, sk_len, message->data, message->len,
                                                     context->data, context->len, sig, sig_capacity, sig_len);
    }
}

/* The signer signing function of mode. */
static int32_t signer_dispatch(jint mode, void *signer, jint prehash, const input_copy *message, const input_copy *context,
                               uint8_t *sig, size_t sig_capacity, size_t *sig_len) {
    switch (mode) {
    case 0:
        return fastslhdsa_signer_sign(signer, message->data, message->len, context->data, context->len, sig, sig_capacity,
                                      sig_len);
    case MODE_DETERMINISTIC:
        return fastslhdsa_signer_sign_deterministic(signer, message->data, message->len, context->data, context->len, sig,
                                                    sig_capacity, sig_len);
    case MODE_PREHASH:
        return fastslhdsa_signer_sign_prehash(signer, prehash, message->data, message->len, context->data, context->len,
                                              sig, sig_capacity, sig_len);
    default:
        return fastslhdsa_signer_sign_prehash_deterministic(signer, prehash, message->data, message->len, context->data,
                                                            context->len, sig, sig_capacity, sig_len);
    }
}

/* Signs with the one-shot functions (signer NULL) or a signer handle and
 * copies the signature into sig_out, which must be exactly as long as the
 * signature. */
static jint sign_common(JNIEnv *env, void *signer, jint mode, jint param, jint prehash, const uint8_t *sk, size_t sk_len,
                        jbyteArray msg, jint msg_offset, jint msg_len, jbyteArray ctx, jbyteArray sig_out) {
    if ((mode & ~MODE_ALL) != 0) return FASTSLHDSA_ERR_BAD_PARAM;
    size_t sig_capacity = (size_t)(*env)->GetArrayLength(env, sig_out);
    if (sig_capacity == 0 || sig_capacity > FASTSLHDSA_SIGNATURE_BYTES_MAX) return FASTSLHDSA_ERR_BUFFER_TOO_SMALL;
    uint8_t *sig = (uint8_t *)malloc(sig_capacity);
    if (sig == NULL) {
        throw_named(env, "java/lang/OutOfMemoryError", "fastslhdsa: no memory for the signature");
        return GLUE_EXCEPTION_PENDING;
    }
    input_copy message;
    input_copy context;
    int32_t status = GLUE_EXCEPTION_PENDING;
    if (input_copy_init(env, &message, msg, msg_offset, msg_len) == 0) {
        jint ctx_len = ctx == NULL ? 0 : (*env)->GetArrayLength(env, ctx);
        if (input_copy_init(env, &context, ctx, 0, ctx_len) == 0) {
            size_t sig_len = 0;
            if (signer == NULL) {
                status = sign_dispatch(mode, param, prehash, sk, sk_len, &message, &context, sig, sig_capacity, &sig_len);
            } else {
                status = signer_dispatch(mode, signer, prehash, &message, &context, sig, sig_capacity, &sig_len);
            }
            if (status == FASTSLHDSA_OK && sig_len != sig_capacity) status = FASTSLHDSA_ERR_BAD_LENGTH;
            if (status == FASTSLHDSA_OK) (*env)->SetByteArrayRegion(env, sig_out, 0, (jsize)sig_len, (const jbyte *)sig);
            input_copy_deinit(&context);
        }
        input_copy_deinit(&message);
    }
    free(sig);
    return status;
}

JNIEXPORT jint JNICALL JNI_NAME(sign0)(JNIEnv *env, jclass cls, jint mode, jint param, jint prehash, jbyteArray sk_in,
                                      jbyteArray msg, jint msg_offset, jint msg_len, jbyteArray ctx, jbyteArray sig_out) {
    (void)cls;
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    jint sk_len = small_copy(env, sk_in, sk, FASTSLHDSA_SECRET_KEY_BYTES_MAX);
    if (sk_len < 0) return small_copy_status(sk_len);
    jint status = sign_common(env, NULL, mode, param, prehash, sk, (size_t)sk_len, msg, msg_offset, msg_len, ctx, sig_out);
    fastslhdsa_zeroize(sk, sizeof(sk));
    return status;
}

/* prehash 0 selects pure verification. */
JNIEXPORT jint JNICALL JNI_NAME(verify0)(JNIEnv *env, jclass cls, jint param, jint prehash, jbyteArray pk_in,
                                        jbyteArray msg, jint msg_offset, jint msg_len, jbyteArray ctx, jbyteArray sig_in,
                                        jint sig_offset, jint sig_len) {
    (void)cls;
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    jint pk_len = small_copy(env, pk_in, pk, FASTSLHDSA_PUBLIC_KEY_BYTES_MAX);
    if (pk_len < 0) return small_copy_status(pk_len);
    input_copy message;
    input_copy context;
    input_copy signature;
    int32_t status = GLUE_EXCEPTION_PENDING;
    if (input_copy_init(env, &message, msg, msg_offset, msg_len) != 0) return status;
    jint ctx_len = ctx == NULL ? 0 : (*env)->GetArrayLength(env, ctx);
    if (input_copy_init(env, &context, ctx, 0, ctx_len) == 0) {
        if (input_copy_init(env, &signature, sig_in, sig_offset, sig_len) == 0) {
            if (prehash == 0) {
                status = fastslhdsa_verify(param, pk, (size_t)pk_len, message.data, message.len, context.data, context.len,
                                           signature.data, signature.len);
            } else {
                status = fastslhdsa_verify_prehash(param, prehash, pk, (size_t)pk_len, message.data, message.len,
                                                   context.data, context.len, signature.data, signature.len);
            }
            input_copy_deinit(&signature);
        }
        input_copy_deinit(&context);
    }
    input_copy_deinit(&message);
    return status;
}

/* ------------------------------------------------------------ signer */

/* The signer memory is malloc memory of fastslhdsa_signer_size bytes (the
 * library accepts any alignment). Java serializes every call on one handle
 * with a lock and frees the memory only through signerDestroy. */
JNIEXPORT jlong JNICALL JNI_NAME(signerCreate0)(JNIEnv *env, jclass cls, jint param, jbyteArray sk_in, jint threads,
                                               jint cache_layers, jintArray status_out) {
    (void)cls;
    uint8_t sk[FASTSLHDSA_SECRET_KEY_BYTES_MAX];
    jint status = FASTSLHDSA_ERR_BAD_PARAM;
    void *memory = NULL;
    size_t size = fastslhdsa_signer_size(param, cache_layers);
    if (threads < 0) {
        status = FASTSLHDSA_ERR_BAD_THREAD_COUNT;
    } else if (size != 0) {
        jint sk_len = small_copy(env, sk_in, sk, FASTSLHDSA_SECRET_KEY_BYTES_MAX);
        if (sk_len < 0) {
            status = small_copy_status(sk_len);
        } else {
            memory = malloc(size);
            if (memory == NULL) {
                throw_named(env, "java/lang/OutOfMemoryError", "fastslhdsa: no memory for the signer");
                status = GLUE_EXCEPTION_PENDING;
            } else {
                status = fastslhdsa_signer_init(memory, size, param, sk, (size_t)sk_len, (uint32_t)threads, cache_layers);
                if (status != FASTSLHDSA_OK) {
                    free(memory); /* init zeroed it and left no thread running */
                    memory = NULL;
                }
            }
        }
        fastslhdsa_zeroize(sk, sizeof(sk));
    }
    (*env)->SetIntArrayRegion(env, status_out, 0, 1, &status);
    return (jlong)(intptr_t)memory;
}

JNIEXPORT jint JNICALL JNI_NAME(signerSign)(JNIEnv *env, jclass cls, jlong handle, jint mode, jint prehash,
                                            jbyteArray msg, jint msg_offset, jint msg_len, jbyteArray ctx,
                                            jbyteArray sig_out) {
    (void)cls;
    void *signer = (void *)(intptr_t)handle;
    if (signer == NULL) return FASTSLHDSA_ERR_BAD_HANDLE;
    return sign_common(env, signer, mode, 0, prehash, NULL, 0, msg, msg_offset, msg_len, ctx, sig_out);
}

JNIEXPORT jint JNICALL JNI_NAME(signerPublicKey)(JNIEnv *env, jclass cls, jlong handle, jbyteArray pk_out) {
    (void)cls;
    uint8_t pk[FASTSLHDSA_PUBLIC_KEY_BYTES_MAX];
    void *signer = (void *)(intptr_t)handle;
    if (signer == NULL) return FASTSLHDSA_ERR_BAD_HANDLE;
    jint pk_len = (*env)->GetArrayLength(env, pk_out);
    if (pk_len > FASTSLHDSA_PUBLIC_KEY_BYTES_MAX) return FASTSLHDSA_ERR_BAD_LENGTH;
    int32_t status = fastslhdsa_signer_public_key(signer, pk, (size_t)pk_len);
    if (status == FASTSLHDSA_OK) (*env)->SetByteArrayRegion(env, pk_out, 0, pk_len, (const jbyte *)pk);
    return status;
}

/* Destroys the signer and frees its memory, only once destroy returned OK. */
JNIEXPORT jint JNICALL JNI_NAME(signerDestroy)(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    void *signer = (void *)(intptr_t)handle;
    if (signer == NULL) return FASTSLHDSA_ERR_BAD_HANDLE;
    int32_t status = fastslhdsa_signer_destroy(signer);
    if (status == FASTSLHDSA_OK) free(signer);
    return status;
}
