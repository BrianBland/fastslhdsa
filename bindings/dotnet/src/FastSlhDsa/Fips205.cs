using System;
using System.Diagnostics;

namespace FastSlhDsa;

/// <summary>
/// SLH-DSA (FIPS 205) key generation, signing and verification. Every function is thread-safe.
/// Signing is hedged (fresh randomness per signature) unless the method name says
/// Deterministic; pre-hash (HashSLH-DSA) methods say PreHash. For many signatures with one
/// key, a <see cref="Signer"/> is much faster.
/// </summary>
public static class Fips205
{
    /// <summary>The recommended parameter set, SLH-DSA-SHA2-128s.</summary>
    public const SlhDsaParameterSet DefaultParameterSet = SlhDsaParameterSet.Sha2_128s;

    /// <summary>A fresh key pair from operating system randomness. The public key is <c>key.PublicKey</c>.</summary>
    /// <exception cref="SlhDsaRandomUnavailableException">The OS random source failed.</exception>
    public static unsafe SecretKey GenerateKey(SlhDsaParameterSet parameterSet = DefaultParameterSet)
    {
        SlhDsaLibrary.EnsureLoaded();
        ParameterSetInfo info = ParameterSetInfo.Of(parameterSet);
        var handle = new SecretKeyHandle(info.SecretKeyBytes);
        try
        {
            byte[] publicKey = new byte[info.PublicKeyBytes];
            fixed (byte* pk = publicKey)
            {
                SlhDsaStatusCodes.ThrowIfError(Native.Keygen((int)parameterSet, pk, (nuint)publicKey.Length, handle, (nuint)handle.Length));
            }
            return SecretKey.Adopt(parameterSet, handle, publicKey);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>The key pair of a 3n-byte seed SK.seed || SK.prf || PK.seed (FIPS 205 slh_keygen_internal). Deterministic.</summary>
    /// <exception cref="SlhDsaArgumentException">The seed is not 3n bytes.</exception>
    public static unsafe SecretKey GenerateKeyFromSeed(SlhDsaParameterSet parameterSet, ReadOnlySpan<byte> seed)
    {
        SlhDsaLibrary.EnsureLoaded();
        ParameterSetInfo info = ParameterSetInfo.Of(parameterSet);
        if (seed.Length != info.SeedBytes)
        {
            throw Errors.BadLength("seed", parameterSet, info.SeedBytes, seed.Length);
        }
        var handle = new SecretKeyHandle(info.SecretKeyBytes);
        try
        {
            byte[] publicKey = new byte[info.PublicKeyBytes];
            fixed (byte* pk = publicKey)
            fixed (byte* s = seed)
            {
                SlhDsaStatusCodes.ThrowIfError(Native.KeygenFromSeed((int)parameterSet, s, (nuint)seed.Length, pk, (nuint)publicKey.Length, handle, (nuint)handle.Length));
            }
            return SecretKey.Adopt(parameterSet, handle, publicKey);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Hedged SLH-DSA signature (the FIPS 205 default) of message under an optional context of at most 255 bytes.</summary>
    /// <exception cref="SlhDsaArgumentException">The context is longer than 255 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key was disposed.</exception>
    public static Signature Sign(SecretKey key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(key, SignMode.Hedged, PreHashNone, message, context);

    /// <summary>Deterministic SLH-DSA signature: the same key, message and context always give the same bytes.</summary>
    public static Signature SignDeterministic(SecretKey key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(key, SignMode.Deterministic, PreHashNone, message, context);

    /// <summary>Hedged HashSLH-DSA signature: the library hashes message with preHash; pass the message, not a digest.</summary>
    public static Signature SignPreHash(SecretKey key, SlhDsaPreHash preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(key, SignMode.Hedged, ParameterSetInfo.CheckPreHash(preHash), message, context);

    /// <summary>Deterministic HashSLH-DSA signature of message.</summary>
    public static Signature SignPreHashDeterministic(SecretKey key, SlhDsaPreHash preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(key, SignMode.Deterministic, ParameterSetInfo.CheckPreHash(preHash), message, context);

    /// <summary>Hedged signature written into destination (at least the signature length); returns the bytes written. No allocation.</summary>
    /// <exception cref="SlhDsaArgumentException">destination is too small, overlaps an input, or the context is too long.</exception>
    public static int SignInto(SecretKey key, ReadOnlySpan<byte> message, Span<byte> destination, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        SlhDsaLibrary.EnsureLoaded();
        return SignCore(key, SignMode.Hedged, PreHashNone, message, context, destination);
    }

    /// <summary>True if signature is a valid SLH-DSA signature of message under publicKey and context; false otherwise.</summary>
    /// <exception cref="SlhDsaArgumentException">The signature's parameter set differs from the key's, or the context is longer than 255 bytes.</exception>
    public static bool Verify(PublicKey publicKey, ReadOnlySpan<byte> message, Signature signature, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        CheckSameSet(publicKey, signature);
        return VerifyCore(publicKey, PreHashNone, message, signature.AsSpan(), context);
    }

    /// <summary>True if signature (raw bytes) verifies; false for an invalid signature, including one of the wrong length.</summary>
    /// <exception cref="SlhDsaArgumentException">The context is longer than 255 bytes.</exception>
    public static bool Verify(PublicKey publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        VerifyCore(publicKey, PreHashNone, message, signature, context);

    /// <summary>True if signature is a valid HashSLH-DSA signature of message (hashed by the library with preHash).</summary>
    public static bool VerifyPreHash(PublicKey publicKey, SlhDsaPreHash preHash, ReadOnlySpan<byte> message, Signature signature, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        CheckSameSet(publicKey, signature);
        return VerifyCore(publicKey, ParameterSetInfo.CheckPreHash(preHash), message, signature.AsSpan(), context);
    }

    /// <summary>True if the raw signature bytes are a valid HashSLH-DSA signature; false for any invalid signature.</summary>
    public static bool VerifyPreHash(PublicKey publicKey, SlhDsaPreHash preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        VerifyCore(publicKey, ParameterSetInfo.CheckPreHash(preHash), message, signature, context);

    internal const int PreHashNone = 0;

    internal enum SignMode
    {
        Hedged,
        Deterministic,
    }

    private static void CheckSameSet(PublicKey publicKey, Signature signature)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.ParameterSet != signature.ParameterSet)
        {
            throw Errors.Mismatch("signature", publicKey.ParameterSet, signature.ParameterSet);
        }
    }

    private static Signature SignToNew(SecretKey key, SignMode mode, int preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(key);
        SlhDsaLibrary.EnsureLoaded();
        byte[] signature = GC.AllocateUninitializedArray<byte>(key.ParameterSet.SignatureBytes());
        int written = SignCore(key, mode, preHash, message, context, signature);
        Debug.Assert(written == signature.Length);
        return Signature.Adopt(key.ParameterSet, signature);
    }

    private static unsafe int SignCore(SecretKey key, SignMode mode, int preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> destination)
    {
        key.ThrowIfDisposed();
        int param = (int)key.ParameterSet;
        var skLen = (nuint)key.Handle.Length;
        nuint written = 0;
        int status;
        fixed (byte* m = message)
        fixed (byte* c = context)
        fixed (byte* s = destination)
        {
            var mLen = (nuint)message.Length;
            var cLen = (nuint)context.Length;
            var sCap = (nuint)destination.Length;
            status = (mode, preHash) switch
            {
                (SignMode.Hedged, PreHashNone) => Native.Sign(param, key.Handle, skLen, m, mLen, c, cLen, s, sCap, &written),
                (SignMode.Deterministic, PreHashNone) => Native.SignDeterministic(param, key.Handle, skLen, m, mLen, c, cLen, s, sCap, &written),
                (SignMode.Hedged, _) => Native.SignPreHash(param, preHash, key.Handle, skLen, m, mLen, c, cLen, s, sCap, &written),
                (SignMode.Deterministic, _) => Native.SignPreHashDeterministic(param, preHash, key.Handle, skLen, m, mLen, c, cLen, s, sCap, &written),
                _ => throw new UnreachableException(),
            };
        }
        SlhDsaStatusCodes.ThrowIfError(status);
        Debug.Assert((int)written == key.ParameterSet.SignatureBytes());
        return (int)written;
    }

    private static unsafe bool VerifyCore(PublicKey publicKey, int preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        SlhDsaLibrary.EnsureLoaded();
        int param = (int)publicKey.ParameterSet;
        ReadOnlySpan<byte> pkBytes = publicKey.AsSpan();
        int status;
        fixed (byte* pk = pkBytes)
        fixed (byte* m = message)
        fixed (byte* c = context)
        fixed (byte* s = signature)
        {
            status = preHash == PreHashNone
                ? Native.Verify(param, pk, (nuint)pkBytes.Length, m, (nuint)message.Length, c, (nuint)context.Length, s, (nuint)signature.Length)
                : Native.VerifyPreHash(param, preHash, pk, (nuint)pkBytes.Length, m, (nuint)message.Length, c, (nuint)context.Length, s, (nuint)signature.Length);
        }
        return status switch
        {
            SlhDsaStatusCodes.Ok => true,
            SlhDsaStatusCodes.InvalidSignature => false,
            _ => throw SlhDsaException.FromStatus(status),
        };
    }
}
