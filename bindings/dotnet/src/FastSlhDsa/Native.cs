using System;
using System.Runtime.InteropServices;

namespace FastSlhDsa;

/// <summary>The C ABI of include/fastslhdsa.h. Pointers are pinned by the callers.</summary>
internal static unsafe partial class Native
{
    internal const string LibraryName = "fastslhdsa";

    /// <summary>FASTSLHDSA_ABI_VERSION this binding was written for.</summary>
    internal const int AbiVersion = 1;

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_check_abi")]
    internal static partial int CheckAbi(int expected);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_abi_version")]
    internal static partial int AbiVersionOfLibrary();

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_version")]
    internal static partial byte* Version();

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_status_string")]
    internal static partial byte* StatusString(int status);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_cpu_variant")]
    internal static partial byte* CpuVariant();

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_param_name")]
    internal static partial byte* ParamName(int param);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_public_key_bytes")]
    internal static partial nuint PublicKeyBytes(int param);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_secret_key_bytes")]
    internal static partial nuint SecretKeyBytes(int param);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signature_bytes")]
    internal static partial nuint SignatureBytes(int param);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_seed_bytes")]
    internal static partial nuint SeedBytes(int param);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_zeroize")]
    internal static partial void Zeroize(void* ptr, nuint len);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_keygen")]
    internal static partial int Keygen(int param, byte* pk, nuint pkLen, SecretKeyHandle sk, nuint skLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_keygen_from_seed")]
    internal static partial int KeygenFromSeed(int param, byte* seed, nuint seedLen, byte* pk, nuint pkLen, SecretKeyHandle sk, nuint skLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_public_key_from_secret_key")]
    internal static partial int PublicKeyFromSecretKey(int param, SecretKeyHandle sk, nuint skLen, byte* pk, nuint pkLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_sign")]
    internal static partial int Sign(int param, SecretKeyHandle sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_sign_deterministic")]
    internal static partial int SignDeterministic(int param, SecretKeyHandle sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_sign_prehash")]
    internal static partial int SignPreHash(int param, int prehash, SecretKeyHandle sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_sign_prehash_deterministic")]
    internal static partial int SignPreHashDeterministic(int param, int prehash, SecretKeyHandle sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_verify")]
    internal static partial int Verify(int param, byte* pk, nuint pkLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_verify_prehash")]
    internal static partial int VerifyPreHash(int param, int prehash, byte* pk, nuint pkLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_size")]
    internal static partial nuint SignerSize(int param, int cacheLayers);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_init")]
    internal static partial int SignerInit(void* memory, nuint memoryLen, int param, SecretKeyHandle sk, nuint skLen, uint threadCount, int cacheLayers);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_sign")]
    internal static partial int SignerSign(SignerHandle signer, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_sign_deterministic")]
    internal static partial int SignerSignDeterministic(SignerHandle signer, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_sign_prehash")]
    internal static partial int SignerSignPreHash(SignerHandle signer, int prehash, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_sign_prehash_deterministic")]
    internal static partial int SignerSignPreHashDeterministic(SignerHandle signer, int prehash, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_public_key")]
    internal static partial int SignerPublicKey(SignerHandle signer, byte* pk, nuint pkLen);

    /// <summary>Takes the raw pointer: only SignerHandle.ReleaseHandle calls it.</summary>
    [LibraryImport(LibraryName, EntryPoint = "fastslhdsa_signer_destroy")]
    internal static partial int SignerDestroy(IntPtr signer);

    internal static string? Utf8(byte* text) => text == null ? null : Marshal.PtrToStringUTF8((IntPtr)text);
}
