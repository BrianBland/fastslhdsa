using System;
using System.Diagnostics;
using System.Threading;

namespace FastSlhDsa;

/// <summary>
/// The fastest way to sign many messages with one key: holds the validated key, worker
/// threads and a verified cache of the top hypertree layers in native memory. Thread-safe:
/// calls from many threads are serialised by a lock (one signature at a time, each using all
/// the signer's threads). <see cref="Dispose"/> joins the threads and zeroizes everything;
/// it is idempotent, waits for a call in progress, and later calls throw
/// <see cref="ObjectDisposedException"/>.
/// </summary>
public sealed class Signer : IDisposable
{
    /// <summary>Cache layers giving the fastest signing (about 0.5-1.3 MiB for the s sets).</summary>
    public const int DefaultCacheLayers = 2;

    /// <summary>Maximum thread count, the calling thread included.</summary>
    public const int MaxThreads = 16;

    private readonly SignerHandle handle;
    private readonly object gate = new();

    /// <summary>The parameter set of the key.</summary>
    public SlhDsaParameterSet ParameterSet { get; }

    /// <summary>The public key of the signer's key.</summary>
    public PublicKey PublicKey { get; }

    /// <summary>True after <see cref="Dispose"/>.</summary>
    public bool IsDisposed => handle.IsClosed;

    /// <summary>
    /// Creates a signer for key. The signer keeps its own copy of the key; disposing key
    /// afterwards does not affect it. Creating a signer with a cache takes longer than one signature.
    /// </summary>
    /// <param name="key">The secret key (validated again by the library).</param>
    /// <param name="threads">0: min(logical CPUs, 8); 1: no extra thread; at most 16.</param>
    /// <param name="cacheLayers">Top hypertree layers to cache: 0, 1 or 2.</param>
    /// <exception cref="ArgumentOutOfRangeException">threads or cacheLayers is out of range.</exception>
    /// <exception cref="SlhDsaInvalidKeyException">The key is inconsistent.</exception>
    public unsafe Signer(SecretKey key, int threads = 0, int cacheLayers = DefaultCacheLayers)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentOutOfRangeException.ThrowIfNegative(threads);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(threads, MaxThreads);
        ArgumentOutOfRangeException.ThrowIfNegative(cacheLayers);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(cacheLayers, DefaultCacheLayers);
        SlhDsaLibrary.EnsureLoaded();
        key.ThrowIfDisposed();
        ParameterSet = key.ParameterSet;
        nuint size = Native.SignerSize((int)ParameterSet, cacheLayers);
        Debug.Assert(size > 0);
        handle = new SignerHandle(size);
        handle.Initialize(ParameterSet, key, threads, cacheLayers);
        try
        {
            byte[] publicKey = new byte[ParameterSet.PublicKeyBytes()];
            fixed (byte* pk = publicKey)
            {
                SlhDsaStatusCodes.ThrowIfError(Native.SignerPublicKey(handle, pk, (nuint)publicKey.Length));
            }
            PublicKey = PublicKey.Adopt(ParameterSet, publicKey);
            Debug.Assert(PublicKey.Equals(key.PublicKey));
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Hedged signature (the FIPS 205 default) of message with an optional context of at most 255 bytes.</summary>
    public Signature Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(Fips205.SignMode.Hedged, Fips205.PreHashNone, message, context);

    /// <summary>Deterministic signature: the same message and context always give the same bytes.</summary>
    public Signature SignDeterministic(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(Fips205.SignMode.Deterministic, Fips205.PreHashNone, message, context);

    /// <summary>Hedged HashSLH-DSA signature; the library hashes message with preHash.</summary>
    public Signature SignPreHash(SlhDsaPreHash preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(Fips205.SignMode.Hedged, ParameterSetInfo.CheckPreHash(preHash), message, context);

    /// <summary>Deterministic HashSLH-DSA signature.</summary>
    public Signature SignPreHashDeterministic(SlhDsaPreHash preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context = default) =>
        SignToNew(Fips205.SignMode.Deterministic, ParameterSetInfo.CheckPreHash(preHash), message, context);

    /// <summary>Hedged signature into destination (at least the signature length); returns the bytes written. No allocation.</summary>
    public int SignInto(ReadOnlySpan<byte> message, Span<byte> destination, ReadOnlySpan<byte> context = default) =>
        SignCore(Fips205.SignMode.Hedged, Fips205.PreHashNone, message, context, destination);

    /// <summary>Joins the threads and zeroizes the signer. Idempotent.</summary>
    public void Dispose() => handle.Dispose();

    /// <summary>"Signer(SLH-DSA-SHA2-128s)": the key is never shown.</summary>
    public override string ToString() => $"Signer({ParameterSet.Name()}{(IsDisposed ? ", disposed" : "")})";

    private Signature SignToNew(Fips205.SignMode mode, int preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        byte[] signature = GC.AllocateUninitializedArray<byte>(ParameterSet.SignatureBytes());
        int written = SignCore(mode, preHash, message, context, signature);
        Debug.Assert(written == signature.Length);
        return Signature.Adopt(ParameterSet, signature);
    }

    private unsafe int SignCore(Fips205.SignMode mode, int preHash, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> destination)
    {
        nuint written = 0;
        int status;
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(handle.IsClosed, this);
            fixed (byte* m = message)
            fixed (byte* c = context)
            fixed (byte* s = destination)
            {
                var mLen = (nuint)message.Length;
                var cLen = (nuint)context.Length;
                var sCap = (nuint)destination.Length;
                status = (mode, preHash) switch
                {
                    (Fips205.SignMode.Hedged, Fips205.PreHashNone) => Native.SignerSign(handle, m, mLen, c, cLen, s, sCap, &written),
                    (Fips205.SignMode.Deterministic, Fips205.PreHashNone) => Native.SignerSignDeterministic(handle, m, mLen, c, cLen, s, sCap, &written),
                    (Fips205.SignMode.Hedged, _) => Native.SignerSignPreHash(handle, preHash, m, mLen, c, cLen, s, sCap, &written),
                    (Fips205.SignMode.Deterministic, _) => Native.SignerSignPreHashDeterministic(handle, preHash, m, mLen, c, cLen, s, sCap, &written),
                    _ => throw new UnreachableException(),
                };
            }
        }
        SlhDsaStatusCodes.ThrowIfError(status);
        Debug.Assert((int)written == ParameterSet.SignatureBytes());
        return (int)written;
    }
}
