using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace FastSlhDsa;

/// <summary>
/// Secret key bytes in native memory: never moved or copied by the garbage collector,
/// reference-counted across native calls, zeroized and freed exactly once on release.
/// </summary>
internal sealed unsafe class SecretKeyHandle : SafeHandle
{
    internal int Length { get; }

    internal SecretKeyHandle(int length) : base(IntPtr.Zero, ownsHandle: true)
    {
        Debug.Assert(length > 0);
        Length = length;
        SetHandle((IntPtr)NativeMemory.AllocZeroed((nuint)length));
        Debug.Assert(!IsInvalid);
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    /// <summary>The bytes; only while the caller holds a reference (DangerousAddRef or a native call).</summary>
    internal Span<byte> Bytes => new((void*)handle, Length);

    protected override bool ReleaseHandle()
    {
        CryptographicOperations.ZeroMemory(new Span<byte>((void*)handle, Length));
        NativeMemory.Free((void*)handle);
        return true;
    }
}

/// <summary>
/// Native memory holding one fastslhdsa signer. Released only when no native call holds it:
/// destroy joins the threads and zeroizes the memory, then the memory is freed. If destroy
/// fails the memory is leaked on purpose rather than freed under running threads.
/// </summary>
internal sealed unsafe class SignerHandle : SafeHandle
{
    private readonly nuint size;
    private bool initialized;

    internal SignerHandle(nuint size) : base(IntPtr.Zero, ownsHandle: true)
    {
        Debug.Assert(size > 0);
        this.size = size;
        SetHandle((IntPtr)NativeMemory.AllocZeroed(size));
        Debug.Assert(!IsInvalid);
    }

    public override bool IsInvalid => handle == IntPtr.Zero;

    /// <summary>fastslhdsa_signer_init on this memory; on failure the memory is released here.</summary>
    internal void Initialize(SlhDsaParameterSet set, SecretKey key, int threads, int cacheLayers)
    {
        Debug.Assert(!initialized);
        Debug.Assert(threads >= 0);
        int status = Native.SignerInit((void*)handle, size, (int)set, key.Handle, (nuint)key.Handle.Length, (uint)threads, cacheLayers);
        if (status != SlhDsaStatusCodes.Ok)
        {
            Dispose();
            throw SlhDsaException.FromStatus(status);
        }
        initialized = true;
    }

    protected override bool ReleaseHandle()
    {
        if (initialized)
        {
            int status = Native.SignerDestroy(handle);
            if (status != SlhDsaStatusCodes.Ok)
            {
                return false;
            }
        }
        else
        {
            CryptographicOperations.ZeroMemory(new Span<byte>((void*)handle, checked((int)size)));
        }
        NativeMemory.Free((void*)handle);
        return true;
    }
}
