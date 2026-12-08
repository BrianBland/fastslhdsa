/*
 * fastslhdsa: SLH-DSA (FIPS 205) signatures, C ABI.
 *
 * Contract (docs/ABI.md has the full text for binding authors):
 *  - Every function returning int32_t returns FASTSLHDSA_OK (0) or a negative
 *    FASTSLHDSA_ERR_* status. No function aborts on any argument value.
 *  - The library never allocates. Callers pass every buffer as a pointer and
 *    a length. Input pointers may be NULL only when their length is 0.
 *    Output pointers must never be NULL.
 *  - On any error every output buffer of the call is zeroed (and *sig_len_out
 *    set to 0), so a failed call never leaves partial results behind. The
 *    one exception: outputs must not overlap any other buffer of the call,
 *    and FASTSLHDSA_ERR_OVERLAP leaves every buffer untouched (zeroing would
 *    destroy the overlapped input).
 *  - Signing is hardened by default: every signing function without the
 *    _unhardened suffix computes redundant tree roots and verifies the
 *    signature before release; a self-check failure returns
 *    FASTSLHDSA_ERR_FAULT_DETECTED and no signature. The *_unhardened
 *    functions are an explicit opt-in that skips those self-checks: same
 *    bytes, same argument checks and key validation, but a fault during
 *    signing may release a wrong signature (docs/HARDENING.md).
 *  - Free functions are thread-safe and reentrant. A signer handle may be
 *    used from any thread, one call at a time; a concurrent call returns
 *    FASTSLHDSA_ERR_BUSY.
 *
 * Plain C99, also valid C++. Link the shared library, or the static one with
 * FASTSLHDSA_STATIC defined on Windows.
 */
#ifndef FASTSLHDSA_H
#define FASTSLHDSA_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && !defined(FASTSLHDSA_STATIC)
#define FASTSLHDSA_API __declspec(dllimport)
#else
#define FASTSLHDSA_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------ versions */

#define FASTSLHDSA_VERSION_MAJOR 0
#define FASTSLHDSA_VERSION_MINOR 1
#define FASTSLHDSA_VERSION_PATCH 0
#define FASTSLHDSA_VERSION_STRING "0.1.0"
/* Bumped on any incompatible change of this header. Bindings call
 * fastslhdsa_check_abi(FASTSLHDSA_ABI_VERSION) once at load time. */
#define FASTSLHDSA_ABI_VERSION 1

/* ------------------------------------------------------------ statuses */

#define FASTSLHDSA_OK 0
/* The signature does not verify (also: a signature of the wrong length). */
#define FASTSLHDSA_ERR_INVALID_SIGNATURE (-1)
/* Unknown parameter set, pre-hash function or cache layer count. */
#define FASTSLHDSA_ERR_BAD_PARAM (-2)
/* A key, seed or output length differs from the parameter set's. */
#define FASTSLHDSA_ERR_BAD_LENGTH (-3)
/* A required pointer is NULL (or an input is NULL with a nonzero length). */
#define FASTSLHDSA_ERR_NULL_POINTER (-4)
/* The context is longer than FASTSLHDSA_CONTEXT_BYTES_MAX. */
#define FASTSLHDSA_ERR_CONTEXT_TOO_LONG (-5)
/* The secret key's PK.root does not match SK.seed and PK.seed. */
#define FASTSLHDSA_ERR_KEY_INCONSISTENT (-6)
/* A signing self-check failed (hardware fault or memory corruption). */
#define FASTSLHDSA_ERR_FAULT_DETECTED (-7)
/* The signer's cache failed its check against PK.root. */
#define FASTSLHDSA_ERR_CACHE_MISMATCH (-8)
/* The operating system's random source failed or is missing. */
#define FASTSLHDSA_ERR_RANDOM_UNAVAILABLE (-9)
/* sig_capacity or memory_len is smaller than required. */
#define FASTSLHDSA_ERR_BUFFER_TOO_SMALL (-10)
/* Another call is using this signer right now. */
#define FASTSLHDSA_ERR_BUSY (-11)
/* fastslhdsa_check_abi: the library's ABI version differs. */
#define FASTSLHDSA_ERR_ABI_MISMATCH (-12)
/* The memory holds no initialized signer (or init on a live signer). */
#define FASTSLHDSA_ERR_BAD_HANDLE (-13)
/* An output buffer overlaps another buffer of the call; nothing was written. */
#define FASTSLHDSA_ERR_OVERLAP (-14)
/* thread_count above FASTSLHDSA_THREADS_MAX, or above 1 on wasm32. */
#define FASTSLHDSA_ERR_BAD_THREAD_COUNT (-15)
/* The operating system refused to start the signer's worker threads. */
#define FASTSLHDSA_ERR_THREAD_START_FAILED (-16)

/* ------------------------------------------------------------ parameter sets */

/* Values of the param argument (FIPS 205 table 2). 0 is never valid. */
#define FASTSLHDSA_SHA2_128S 1
#define FASTSLHDSA_SHA2_128F 2
#define FASTSLHDSA_SHA2_192S 3
#define FASTSLHDSA_SHA2_192F 4
#define FASTSLHDSA_SHA2_256S 5
#define FASTSLHDSA_SHA2_256F 6
#define FASTSLHDSA_SHAKE_128S 7
#define FASTSLHDSA_SHAKE_128F 8
#define FASTSLHDSA_SHAKE_192S 9
#define FASTSLHDSA_SHAKE_192F 10
#define FASTSLHDSA_SHAKE_256S 11
#define FASTSLHDSA_SHAKE_256F 12

/* Byte lengths: public key 2n, secret key 4n, seed 3n
 * (SK.seed || SK.prf || PK.seed), signature. */
#define FASTSLHDSA_SHA2_128S_PUBLIC_KEY_BYTES 32
#define FASTSLHDSA_SHA2_128S_SECRET_KEY_BYTES 64
#define FASTSLHDSA_SHA2_128S_SEED_BYTES 48
#define FASTSLHDSA_SHA2_128S_SIGNATURE_BYTES 7856
#define FASTSLHDSA_SHA2_128F_PUBLIC_KEY_BYTES 32
#define FASTSLHDSA_SHA2_128F_SECRET_KEY_BYTES 64
#define FASTSLHDSA_SHA2_128F_SEED_BYTES 48
#define FASTSLHDSA_SHA2_128F_SIGNATURE_BYTES 17088
#define FASTSLHDSA_SHA2_192S_PUBLIC_KEY_BYTES 48
#define FASTSLHDSA_SHA2_192S_SECRET_KEY_BYTES 96
#define FASTSLHDSA_SHA2_192S_SEED_BYTES 72
#define FASTSLHDSA_SHA2_192S_SIGNATURE_BYTES 16224
#define FASTSLHDSA_SHA2_192F_PUBLIC_KEY_BYTES 48
#define FASTSLHDSA_SHA2_192F_SECRET_KEY_BYTES 96
#define FASTSLHDSA_SHA2_192F_SEED_BYTES 72
#define FASTSLHDSA_SHA2_192F_SIGNATURE_BYTES 35664
#define FASTSLHDSA_SHA2_256S_PUBLIC_KEY_BYTES 64
#define FASTSLHDSA_SHA2_256S_SECRET_KEY_BYTES 128
#define FASTSLHDSA_SHA2_256S_SEED_BYTES 96
#define FASTSLHDSA_SHA2_256S_SIGNATURE_BYTES 29792
#define FASTSLHDSA_SHA2_256F_PUBLIC_KEY_BYTES 64
#define FASTSLHDSA_SHA2_256F_SECRET_KEY_BYTES 128
#define FASTSLHDSA_SHA2_256F_SEED_BYTES 96
#define FASTSLHDSA_SHA2_256F_SIGNATURE_BYTES 49856
#define FASTSLHDSA_SHAKE_128S_PUBLIC_KEY_BYTES 32
#define FASTSLHDSA_SHAKE_128S_SECRET_KEY_BYTES 64
#define FASTSLHDSA_SHAKE_128S_SEED_BYTES 48
#define FASTSLHDSA_SHAKE_128S_SIGNATURE_BYTES 7856
#define FASTSLHDSA_SHAKE_128F_PUBLIC_KEY_BYTES 32
#define FASTSLHDSA_SHAKE_128F_SECRET_KEY_BYTES 64
#define FASTSLHDSA_SHAKE_128F_SEED_BYTES 48
#define FASTSLHDSA_SHAKE_128F_SIGNATURE_BYTES 17088
#define FASTSLHDSA_SHAKE_192S_PUBLIC_KEY_BYTES 48
#define FASTSLHDSA_SHAKE_192S_SECRET_KEY_BYTES 96
#define FASTSLHDSA_SHAKE_192S_SEED_BYTES 72
#define FASTSLHDSA_SHAKE_192S_SIGNATURE_BYTES 16224
#define FASTSLHDSA_SHAKE_192F_PUBLIC_KEY_BYTES 48
#define FASTSLHDSA_SHAKE_192F_SECRET_KEY_BYTES 96
#define FASTSLHDSA_SHAKE_192F_SEED_BYTES 72
#define FASTSLHDSA_SHAKE_192F_SIGNATURE_BYTES 35664
#define FASTSLHDSA_SHAKE_256S_PUBLIC_KEY_BYTES 64
#define FASTSLHDSA_SHAKE_256S_SECRET_KEY_BYTES 128
#define FASTSLHDSA_SHAKE_256S_SEED_BYTES 96
#define FASTSLHDSA_SHAKE_256S_SIGNATURE_BYTES 29792
#define FASTSLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES 64
#define FASTSLHDSA_SHAKE_256F_SECRET_KEY_BYTES 128
#define FASTSLHDSA_SHAKE_256F_SEED_BYTES 96
#define FASTSLHDSA_SHAKE_256F_SIGNATURE_BYTES 49856

/* Largest lengths over all parameter sets, for fixed-size buffers. */
#define FASTSLHDSA_PUBLIC_KEY_BYTES_MAX 64
#define FASTSLHDSA_SECRET_KEY_BYTES_MAX 128
#define FASTSLHDSA_SEED_BYTES_MAX 96
#define FASTSLHDSA_SIGNATURE_BYTES_MAX 49856
/* FIPS 205 bound on the context string ctx. */
#define FASTSLHDSA_CONTEXT_BYTES_MAX 255

/* ------------------------------------------------------------ pre-hash functions */

/* Values of the prehash argument of HashSLH-DSA (FIPS 205 section 10.2):
 * the last arc of the function's OID 2.16.840.1.101.3.4.2.x. */
#define FASTSLHDSA_PREHASH_SHA2_256 1
#define FASTSLHDSA_PREHASH_SHA2_384 2
#define FASTSLHDSA_PREHASH_SHA2_512 3
#define FASTSLHDSA_PREHASH_SHA2_224 4
#define FASTSLHDSA_PREHASH_SHA2_512_224 5
#define FASTSLHDSA_PREHASH_SHA2_512_256 6
#define FASTSLHDSA_PREHASH_SHA3_224 7
#define FASTSLHDSA_PREHASH_SHA3_256 8
#define FASTSLHDSA_PREHASH_SHA3_384 9
#define FASTSLHDSA_PREHASH_SHA3_512 10
#define FASTSLHDSA_PREHASH_SHAKE_128 11
#define FASTSLHDSA_PREHASH_SHAKE_256 12

/* ------------------------------------------------------------ signer limits */

/* Top hypertree layers a signer may cache (cache_layers 0..2). */
#define FASTSLHDSA_CACHE_LAYERS_MAX 2
/* Threads a signer may run, the calling thread included. */
#define FASTSLHDSA_THREADS_MAX 16
/* thread_count 0 runs min(logical CPUs, FASTSLHDSA_THREADS_AUTO_MAX). */
#define FASTSLHDSA_THREADS_AUTO_MAX 8
/* Alignment used inside signer memory. Any alignment of the memory the
 * caller passes is accepted: signer sizes include the slack. */
#define FASTSLHDSA_SIGNER_ALIGN 128
/* Upper bounds of fastslhdsa_signer_size(param, cache_layers) on every
 * target, for static buffers. Prefer the function, which is exact. */
/* FASTSLHDSA_<SET>_SIGNER_BYTES_<cache_layers> */
#define FASTSLHDSA_SHA2_128S_SIGNER_BYTES_0 12288
#define FASTSLHDSA_SHA2_128S_SIGNER_BYTES_1 12288
#define FASTSLHDSA_SHA2_128S_SIGNER_BYTES_2 688128
#define FASTSLHDSA_SHA2_128F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHA2_128F_SIGNER_BYTES_1 8192
#define FASTSLHDSA_SHA2_128F_SIGNER_BYTES_2 16384
#define FASTSLHDSA_SHA2_192S_SIGNER_BYTES_0 32768
#define FASTSLHDSA_SHA2_192S_SIGNER_BYTES_1 32768
#define FASTSLHDSA_SHA2_192S_SIGNER_BYTES_2 1290240
#define FASTSLHDSA_SHA2_192F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHA2_192F_SIGNER_BYTES_1 8192
#define FASTSLHDSA_SHA2_192F_SIGNER_BYTES_2 24576
#define FASTSLHDSA_SHA2_256S_SIGNER_BYTES_0 40960
#define FASTSLHDSA_SHA2_256S_SIGNER_BYTES_1 40960
#define FASTSLHDSA_SHA2_256S_SIGNER_BYTES_2 880640
#define FASTSLHDSA_SHA2_256F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHA2_256F_SIGNER_BYTES_1 12288
#define FASTSLHDSA_SHA2_256F_SIGNER_BYTES_2 73728
#define FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_0 12288
#define FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_1 12288
#define FASTSLHDSA_SHAKE_128S_SIGNER_BYTES_2 688128
#define FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_1 8192
#define FASTSLHDSA_SHAKE_128F_SIGNER_BYTES_2 16384
#define FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_0 32768
#define FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_1 32768
#define FASTSLHDSA_SHAKE_192S_SIGNER_BYTES_2 1290240
#define FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_1 8192
#define FASTSLHDSA_SHAKE_192F_SIGNER_BYTES_2 24576
#define FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_0 40960
#define FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_1 40960
#define FASTSLHDSA_SHAKE_256S_SIGNER_BYTES_2 880640
#define FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_0 8192
#define FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_1 12288
#define FASTSLHDSA_SHAKE_256F_SIGNER_BYTES_2 73728
/* Largest of the bounds above. */
#define FASTSLHDSA_SIGNER_BYTES_MAX 1290240

/* ------------------------------------------------------------ metadata */

/* FASTSLHDSA_ABI_VERSION of the loaded library. */
FASTSLHDSA_API int32_t fastslhdsa_abi_version(void);
/* FASTSLHDSA_OK when expected equals the library's ABI version, else
 * FASTSLHDSA_ERR_ABI_MISMATCH. Call with FASTSLHDSA_ABI_VERSION. */
FASTSLHDSA_API int32_t fastslhdsa_check_abi(int32_t expected);
/* "MAJOR.MINOR.PATCH" of the library; static storage, never NULL. */
FASTSLHDSA_API const char *fastslhdsa_version(void);
/* A static English description of a status; never NULL. */
FASTSLHDSA_API const char *fastslhdsa_status_string(int32_t status);
/* Name of the SHA-256 code path picked for this CPU at the first call
 * ("avx512_sha", "avx512", "sha_ni", "avx2", "sha3", "sha2", "portable", or
 * "target" for a build fixed to one CPU); static storage, never NULL. */
FASTSLHDSA_API const char *fastslhdsa_cpu_variant(void);
/* "SLH-DSA-SHA2-128s" and so on, or NULL for an unknown param. */
FASTSLHDSA_API const char *fastslhdsa_param_name(int32_t param);
/* The param whose name is exactly name[0..name_len) (not NUL-terminated),
 * or FASTSLHDSA_ERR_BAD_PARAM. */
FASTSLHDSA_API int32_t fastslhdsa_param_from_name(const char *name, size_t name_len);
/* Byte lengths of a parameter set; 0 for an unknown param. */
FASTSLHDSA_API size_t fastslhdsa_public_key_bytes(int32_t param);
FASTSLHDSA_API size_t fastslhdsa_secret_key_bytes(int32_t param);
FASTSLHDSA_API size_t fastslhdsa_signature_bytes(int32_t param);
FASTSLHDSA_API size_t fastslhdsa_seed_bytes(int32_t param);
/* Overwrites len bytes at ptr with zeros in a way the compiler keeps.
 * NULL is a no-op. */
FASTSLHDSA_API void fastslhdsa_zeroize(void *ptr, size_t len);

/* ------------------------------------------------------------ keys */

/* A fresh key pair from operating system randomness (getrandom, getentropy,
 * BCryptGenRandom, or the wasm32 host's random_fill import). pk_len and
 * sk_len must equal the parameter set's lengths. Fails closed with
 * FASTSLHDSA_ERR_RANDOM_UNAVAILABLE. */
FASTSLHDSA_API int32_t fastslhdsa_keygen(int32_t param, uint8_t *pk_out, size_t pk_len, uint8_t *sk_out, size_t sk_len);
/* slh_keygen_internal: the key pair of seed = SK.seed || SK.prf || PK.seed
 * (3n bytes). Deterministic; for derivation from a master secret and KATs. */
FASTSLHDSA_API int32_t fastslhdsa_keygen_from_seed(int32_t param, const uint8_t *seed, size_t seed_len, uint8_t *pk_out,
                                                   size_t pk_len, uint8_t *sk_out, size_t sk_len);
/* Validates sk (recomputes PK.root) and writes its public key. */
FASTSLHDSA_API int32_t fastslhdsa_public_key_from_secret_key(int32_t param, const uint8_t *sk, size_t sk_len, uint8_t *pk_out,
                                                             size_t pk_len);

/* ------------------------------------------------------------ one-shot signing */

/* slh_sign (FIPS 205 algorithm 22), hedged: n fresh bytes of OS randomness
 * per signature, the FIPS 205 default. The secret key is validated first
 * (PK.root recomputed; FASTSLHDSA_ERR_KEY_INCONSISTENT). ctx may be NULL when
 * ctx_len is 0. sig_capacity must be at least the signature length; on
 * success *sig_len_out is that length and the rest of sig_out is zeroed. */
FASTSLHDSA_API int32_t fastslhdsa_sign(int32_t param, const uint8_t *sk, size_t sk_len, const uint8_t *msg, size_t msg_len,
                                       const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out, size_t sig_capacity,
                                       size_t *sig_len_out);
/* As fastslhdsa_sign with the deterministic variant (opt_rand = PK.seed):
 * the same key, message and context always give the same signature. */
FASTSLHDSA_API int32_t fastslhdsa_sign_deterministic(int32_t param, const uint8_t *sk, size_t sk_len, const uint8_t *msg,
                                                     size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                     size_t sig_capacity, size_t *sig_len_out);
/* hash_slh_sign (algorithm 23), hedged. msg is the MESSAGE: the library
 * computes PH(msg) with the prehash function, so a digest of the wrong
 * length or function cannot be passed. */
FASTSLHDSA_API int32_t fastslhdsa_sign_prehash(int32_t param, int32_t prehash, const uint8_t *sk, size_t sk_len,
                                               const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                                               uint8_t *sig_out, size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_sign_prehash_deterministic(int32_t param, int32_t prehash, const uint8_t *sk, size_t sk_len,
                                                             const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                                             size_t ctx_len, uint8_t *sig_out, size_t sig_capacity,
                                                             size_t *sig_len_out);
/* The four functions above without signing self-checks: no redundant roots,
 * no verification before release. Byte-identical output and the same
 * argument checks and key validation; a fault during signing may release a
 * wrong signature. Opt-in only (docs/HARDENING.md). */
FASTSLHDSA_API int32_t fastslhdsa_sign_unhardened(int32_t param, const uint8_t *sk, size_t sk_len, const uint8_t *msg,
                                                  size_t msg_len, const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                  size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_sign_deterministic_unhardened(int32_t param, const uint8_t *sk, size_t sk_len,
                                                                const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                                                size_t ctx_len, uint8_t *sig_out, size_t sig_capacity,
                                                                size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_sign_prehash_unhardened(int32_t param, int32_t prehash, const uint8_t *sk, size_t sk_len,
                                                          const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                                          size_t ctx_len, uint8_t *sig_out, size_t sig_capacity,
                                                          size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_sign_prehash_deterministic_unhardened(int32_t param, int32_t prehash, const uint8_t *sk,
                                                                        size_t sk_len, const uint8_t *msg, size_t msg_len,
                                                                        const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                                        size_t sig_capacity, size_t *sig_len_out);

/* ------------------------------------------------------------ verification */

/* slh_verify (algorithm 24): FASTSLHDSA_OK only for a valid signature,
 * FASTSLHDSA_ERR_INVALID_SIGNATURE for an invalid one (including one of the
 * wrong length), another negative status for a bad argument. */
FASTSLHDSA_API int32_t fastslhdsa_verify(int32_t param, const uint8_t *pk, size_t pk_len, const uint8_t *msg, size_t msg_len,
                                         const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);
/* hash_slh_verify (algorithm 25); msg is the message, as for signing. */
FASTSLHDSA_API int32_t fastslhdsa_verify_prehash(int32_t param, int32_t prehash, const uint8_t *pk, size_t pk_len,
                                                 const uint8_t *msg, size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                                                 const uint8_t *sig, size_t sig_len);

/* ------------------------------------------------------------ signer handle */

/* Bytes of caller memory a signer of (param, cache_layers) needs, alignment
 * slack included; 0 for an unknown param or cache_layers. */
FASTSLHDSA_API size_t fastslhdsa_signer_size(int32_t param, int32_t cache_layers);
/* FASTSLHDSA_SIGNER_ALIGN. */
FASTSLHDSA_API size_t fastslhdsa_signer_align(void);
/* Initializes a signer in memory[0..memory_len): validates sk, starts
 * thread_count - 1 worker threads (0 = auto, see FASTSLHDSA_THREADS_AUTO_MAX;
 * 1 = no threads) and builds a verified cache of the top cache_layers
 * hypertree layers (0 = none). The memory must stay at the same address,
 * untouched by the caller, until fastslhdsa_signer_destroy returns.
 * Every other signer function takes the same memory pointer as signer.
 * On error the memory is zeroed and no thread is left running. */
FASTSLHDSA_API int32_t fastslhdsa_signer_init(void *memory, size_t memory_len, int32_t param, const uint8_t *sk,
                                              size_t sk_len, uint32_t thread_count, int32_t cache_layers);
/* As fastslhdsa_sign (hedged), on the signer's threads and cache. */
FASTSLHDSA_API int32_t fastslhdsa_signer_sign(void *signer, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                              size_t ctx_len, uint8_t *sig_out, size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_deterministic(void *signer, const uint8_t *msg, size_t msg_len,
                                                            const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                            size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_prehash(void *signer, int32_t prehash, const uint8_t *msg, size_t msg_len,
                                                      const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                      size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_prehash_deterministic(void *signer, int32_t prehash, const uint8_t *msg,
                                                                    size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                                                                    uint8_t *sig_out, size_t sig_capacity,
                                                                    size_t *sig_len_out);
/* The four signer functions above without signing self-checks (as the
 * one-shot *_unhardened functions). The cache was built and checked at
 * fastslhdsa_signer_init either way; this skips the per-signature cached
 * path check, the redundant roots and the final verification. */
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_unhardened(void *signer, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                                                         size_t ctx_len, uint8_t *sig_out, size_t sig_capacity,
                                                         size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_deterministic_unhardened(void *signer, const uint8_t *msg, size_t msg_len,
                                                                       const uint8_t *ctx, size_t ctx_len, uint8_t *sig_out,
                                                                       size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_prehash_unhardened(void *signer, int32_t prehash, const uint8_t *msg,
                                                                 size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                                                                 uint8_t *sig_out, size_t sig_capacity, size_t *sig_len_out);
FASTSLHDSA_API int32_t fastslhdsa_signer_sign_prehash_deterministic_unhardened(void *signer, int32_t prehash,
                                                                               const uint8_t *msg, size_t msg_len,
                                                                               const uint8_t *ctx, size_t ctx_len,
                                                                               uint8_t *sig_out, size_t sig_capacity,
                                                                               size_t *sig_len_out);
/* The signer's public key; pk_len must equal the parameter set's. */
FASTSLHDSA_API int32_t fastslhdsa_signer_public_key(void *signer, uint8_t *pk_out, size_t pk_len);
/* Stops and joins the worker threads and zeroizes the signer's memory
 * (secret key, cache, state). FASTSLHDSA_ERR_BUSY while another call runs
 * on it; afterwards every signer call returns FASTSLHDSA_ERR_BAD_HANDLE. */
FASTSLHDSA_API int32_t fastslhdsa_signer_destroy(void *signer);

#ifdef __cplusplus
}
#endif

#endif /* FASTSLHDSA_H */
