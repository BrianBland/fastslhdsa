using System;
using System.Diagnostics;
using System.Security.Cryptography;

namespace FastSlhDsa;

internal static class Errors
{
    internal static SlhDsaArgumentException BadLength(string what, SlhDsaParameterSet set, int expected, int actual)
    {
        SlhDsaLibrary.EnsureLoaded();
        string library = SlhDsaStatusCodes.Describe((int)SlhDsaStatus.BadLength);
        return new SlhDsaArgumentException(SlhDsaStatus.BadLength,
            $"{library}: a {set.Name()} {what} is {expected} bytes, got {actual} (fastslhdsa status {(int)SlhDsaStatus.BadLength})");
    }

    internal static SlhDsaArgumentException Mismatch(string what, SlhDsaParameterSet expected, SlhDsaParameterSet actual)
    {
        return new SlhDsaArgumentException(SlhDsaStatus.BadParameter,
            $"The {what} is {actual.Name()} but the key is {expected.Name()}.");
    }
}

/// <summary>An SLH-DSA public key: 2n bytes of one parameter set. Immutable.</summary>
[DebuggerDisplay("{ToString(),nq}")]
public sealed class PublicKey : IEquatable<PublicKey>
{
    private readonly byte[] bytes;

    /// <summary>The parameter set of the key.</summary>
    public SlhDsaParameterSet ParameterSet { get; }

    private PublicKey(SlhDsaParameterSet set, byte[] bytes)
    {
        Debug.Assert(bytes.Length == set.PublicKeyBytes());
        ParameterSet = set;
        this.bytes = bytes;
    }

    /// <summary>A public key from its encoding (PK.seed || PK.root).</summary>
    /// <exception cref="SlhDsaArgumentException">The length is not the parameter set's public key length.</exception>
    public static PublicKey FromBytes(SlhDsaParameterSet set, ReadOnlySpan<byte> encoded)
    {
        int expected = set.PublicKeyBytes();
        if (encoded.Length != expected)
        {
            throw Errors.BadLength("public key", set, expected, encoded.Length);
        }
        return new PublicKey(set, encoded.ToArray());
    }

    internal static PublicKey Adopt(SlhDsaParameterSet set, byte[] bytes) => new(set, bytes);

    /// <summary>The encoded key, read-only and without a copy.</summary>
    public ReadOnlySpan<byte> AsSpan() => bytes;

    /// <summary>A copy of the encoded key.</summary>
    public byte[] ToArray() => (byte[])bytes.Clone();

    /// <inheritdoc/>
    public bool Equals(PublicKey? other) => other is not null && other.ParameterSet == ParameterSet && bytes.AsSpan().SequenceEqual(other.bytes);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as PublicKey);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(ParameterSet);
        hash.AddBytes(bytes);
        return hash.ToHashCode();
    }

    /// <summary>"PublicKey(SLH-DSA-SHA2-128s, hex)".</summary>
    public override string ToString() => $"PublicKey({ParameterSet.Name()}, {Convert.ToHexString(bytes)})";
}

/// <summary>An SLH-DSA signature of one parameter set. Immutable.</summary>
[DebuggerDisplay("{ToString(),nq}")]
public sealed class Signature : IEquatable<Signature>
{
    private readonly byte[] bytes;

    /// <summary>The parameter set of the signature.</summary>
    public SlhDsaParameterSet ParameterSet { get; }

    private Signature(SlhDsaParameterSet set, byte[] bytes)
    {
        Debug.Assert(bytes.Length == set.SignatureBytes());
        ParameterSet = set;
        this.bytes = bytes;
    }

    /// <summary>A signature from its encoding. To check bytes of unknown length use the span overload of Verify, which returns false for a wrong length.</summary>
    /// <exception cref="SlhDsaArgumentException">The length is not the parameter set's signature length.</exception>
    public static Signature FromBytes(SlhDsaParameterSet set, ReadOnlySpan<byte> encoded)
    {
        int expected = set.SignatureBytes();
        if (encoded.Length != expected)
        {
            throw Errors.BadLength("signature", set, expected, encoded.Length);
        }
        return new Signature(set, encoded.ToArray());
    }

    internal static Signature Adopt(SlhDsaParameterSet set, byte[] bytes) => new(set, bytes);

    /// <summary>The encoded signature, read-only and without a copy.</summary>
    public ReadOnlySpan<byte> AsSpan() => bytes;

    /// <summary>A copy of the encoded signature.</summary>
    public byte[] ToArray() => (byte[])bytes.Clone();

    /// <summary>Signature length in bytes.</summary>
    public int Length => bytes.Length;

    /// <inheritdoc/>
    public bool Equals(Signature? other) => other is not null && other.ParameterSet == ParameterSet && bytes.AsSpan().SequenceEqual(other.bytes);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as Signature);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(ParameterSet);
        hash.AddBytes(bytes.AsSpan(0, Math.Min(bytes.Length, 64)));
        return hash.ToHashCode();
    }

    /// <summary>"Signature(SLH-DSA-SHA2-128s, 7856 bytes)".</summary>
    public override string ToString() => $"Signature({ParameterSet.Name()}, {bytes.Length} bytes)";
}

/// <summary>
/// An SLH-DSA secret key, validated (its PK.root recomputed) when created. The bytes live in
/// native memory that the garbage collector never moves or copies; <see cref="Dispose"/> (or
/// the finalizer) zeroizes them. <see cref="ToString"/> never shows them: export is explicit,
/// with <see cref="ExportBytes"/> or <see cref="CopyTo"/>.
/// </summary>
[DebuggerDisplay("{ToString(),nq}")]
public sealed class SecretKey : IDisposable
{
    internal SecretKeyHandle Handle { get; }

    /// <summary>The parameter set of the key.</summary>
    public SlhDsaParameterSet ParameterSet { get; }

    /// <summary>The public key of this secret key.</summary>
    public PublicKey PublicKey { get; }

    /// <summary>True after <see cref="Dispose"/>.</summary>
    public bool IsDisposed => Handle.IsClosed;

    private SecretKey(SlhDsaParameterSet set, SecretKeyHandle handle, PublicKey publicKey)
    {
        Debug.Assert(handle.Length == set.SecretKeyBytes());
        Debug.Assert(publicKey.ParameterSet == set);
        ParameterSet = set;
        Handle = handle;
        PublicKey = publicKey;
    }

    /// <summary>A secret key from its encoding (SK.seed || SK.prf || PK.seed || PK.root), checked for consistency.</summary>
    /// <exception cref="SlhDsaArgumentException">The length is not the parameter set's secret key length.</exception>
    /// <exception cref="SlhDsaInvalidKeyException">PK.root does not match SK.seed and PK.seed.</exception>
    public static unsafe SecretKey FromBytes(SlhDsaParameterSet set, ReadOnlySpan<byte> encoded)
    {
        SlhDsaLibrary.EnsureLoaded();
        int expected = set.SecretKeyBytes();
        if (encoded.Length != expected)
        {
            throw Errors.BadLength("secret key", set, expected, encoded.Length);
        }
        var handle = new SecretKeyHandle(expected);
        try
        {
            encoded.CopyTo(handle.Bytes);
            byte[] publicKey = new byte[set.PublicKeyBytes()];
            fixed (byte* pk = publicKey)
            {
                SlhDsaStatusCodes.ThrowIfError(Native.PublicKeyFromSecretKey((int)set, handle, (nuint)expected, pk, (nuint)publicKey.Length));
            }
            return new SecretKey(set, handle, PublicKey.Adopt(set, publicKey));
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Takes ownership of a filled handle and its public key.</summary>
    internal static SecretKey Adopt(SlhDsaParameterSet set, SecretKeyHandle handle, byte[] publicKey) =>
        new(set, handle, PublicKey.Adopt(set, publicKey));

    /// <summary>A copy of the secret key bytes. The caller owns the copy: wipe it with CryptographicOperations.ZeroMemory when done.</summary>
    /// <exception cref="ObjectDisposedException">The key was disposed.</exception>
    public byte[] ExportBytes()
    {
        byte[] copy = new byte[Handle.Length];
        CopyTo(copy);
        return copy;
    }

    /// <summary>Copies the secret key bytes into destination, which must be exactly the secret key length.</summary>
    /// <exception cref="ObjectDisposedException">The key was disposed.</exception>
    /// <exception cref="SlhDsaArgumentException">destination has the wrong length.</exception>
    public void CopyTo(Span<byte> destination)
    {
        if (destination.Length != Handle.Length)
        {
            throw Errors.BadLength("secret key", ParameterSet, Handle.Length, destination.Length);
        }
        bool added = false;
        try
        {
            AddRef(ref added);
            Handle.Bytes.CopyTo(destination);
        }
        finally
        {
            if (added)
            {
                Handle.DangerousRelease();
            }
        }
    }

    private void AddRef(ref bool added)
    {
        ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
        try
        {
            Handle.DangerousAddRef(ref added);
        }
        catch (ObjectDisposedException)
        {
            throw new ObjectDisposedException(nameof(SecretKey));
        }
    }

    internal void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Handle.IsClosed, this);

    /// <summary>Zeroizes and frees the key bytes. Idempotent; a native call in progress finishes first.</summary>
    public void Dispose() => Handle.Dispose();

    /// <summary>Same as <see cref="Dispose"/>.</summary>
    public void Zeroize() => Handle.Dispose();

    /// <summary>"SecretKey(SLH-DSA-SHA2-128s, redacted)": the bytes are never shown.</summary>
    public override string ToString() => $"SecretKey({ParameterSet.Name()}, redacted{(IsDisposed ? ", disposed" : "")})";
}
