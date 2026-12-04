using System;
using System.Security.Cryptography;

namespace FastSlhDsa;

/// <summary>Statuses of the native library (FASTSLHDSA_OK and FASTSLHDSA_ERR_*).</summary>
public enum SlhDsaStatus
{
    /// <summary>Success.</summary>
    Ok = 0,
    /// <summary>The signature does not verify (also: a signature of the wrong length).</summary>
    InvalidSignature = -1,
    /// <summary>Unknown parameter set, pre-hash function or cache layer count.</summary>
    BadParameter = -2,
    /// <summary>A key, seed or output length differs from the parameter set's.</summary>
    BadLength = -3,
    /// <summary>A required pointer is NULL.</summary>
    NullPointer = -4,
    /// <summary>The context is longer than 255 bytes.</summary>
    ContextTooLong = -5,
    /// <summary>The secret key's PK.root does not match SK.seed and PK.seed.</summary>
    KeyInconsistent = -6,
    /// <summary>A signing self-check failed (hardware fault or memory corruption).</summary>
    FaultDetected = -7,
    /// <summary>The signer's cache failed its check against PK.root.</summary>
    CacheMismatch = -8,
    /// <summary>The operating system's random source failed or is missing.</summary>
    RandomUnavailable = -9,
    /// <summary>An output buffer is smaller than required.</summary>
    BufferTooSmall = -10,
    /// <summary>Another call is using the signer right now.</summary>
    Busy = -11,
    /// <summary>The library's ABI version differs.</summary>
    AbiMismatch = -12,
    /// <summary>The signer is closed or was never initialized.</summary>
    BadHandle = -13,
    /// <summary>An output buffer overlaps another buffer of the call; nothing was written.</summary>
    Overlap = -14,
    /// <summary>Thread count above the library's maximum.</summary>
    BadThreadCount = -15,
    /// <summary>The operating system refused to start the signer's worker threads.</summary>
    ThreadStartFailed = -16,
}

internal static class SlhDsaStatusCodes
{
    internal const int Ok = 0;
    internal const int InvalidSignature = -1;

    internal static unsafe string Describe(int status)
    {
        return Native.Utf8(Native.StatusString(status)) ?? $"status {status}";
    }

    /// <summary>Throws the typed exception of a non-OK status.</summary>
    internal static void ThrowIfError(int status)
    {
        if (status != Ok)
        {
            throw SlhDsaException.FromStatus(status);
        }
    }
}

/// <summary>Base of every error FastSlhDsa raises for a non-OK library status.</summary>
public class SlhDsaException : CryptographicException
{
    /// <summary>The library status.</summary>
    public SlhDsaStatus Status { get; }

    /// <summary>Creates an exception for a status with the library's message.</summary>
    public SlhDsaException(SlhDsaStatus status, string message) : base(message)
    {
        Status = status;
    }

    internal static SlhDsaException FromStatus(int status)
    {
        string message = SlhDsaStatusCodes.Describe(status) + $" (fastslhdsa status {status})";
        var typed = (SlhDsaStatus)status;
        return typed switch
        {
            SlhDsaStatus.KeyInconsistent => new SlhDsaInvalidKeyException(typed, message),
            SlhDsaStatus.FaultDetected or SlhDsaStatus.CacheMismatch => new SlhDsaFaultDetectedException(typed, message),
            SlhDsaStatus.RandomUnavailable => new SlhDsaRandomUnavailableException(typed, message),
            SlhDsaStatus.Busy => new SlhDsaBusyException(typed, message),
            SlhDsaStatus.BadHandle => new SlhDsaClosedException(typed, message),
            SlhDsaStatus.ThreadStartFailed => new SlhDsaException(typed, message),
            SlhDsaStatus.AbiMismatch => new SlhDsaLibraryException(message),
            _ => new SlhDsaArgumentException(typed, message),
        };
    }
}

/// <summary>A caller error: wrong key, seed or buffer length, context over 255 bytes, unknown parameter, overlapping buffers, bad thread count.</summary>
public sealed class SlhDsaArgumentException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaArgumentException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>The secret key's bytes are not a consistent SLH-DSA secret key (PK.root does not match).</summary>
public sealed class SlhDsaInvalidKeyException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaInvalidKeyException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>A signing self-check failed and no signature was released. Retrying is allowed; repeated failures mean broken hardware.</summary>
public sealed class SlhDsaFaultDetectedException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaFaultDetectedException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>The operating system's random source failed; there is no fallback.</summary>
public sealed class SlhDsaRandomUnavailableException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaRandomUnavailableException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>A native signer was used by two calls at once. <see cref="Signer"/> serialises its calls, so it never raises this itself.</summary>
public sealed class SlhDsaBusyException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaBusyException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>The native signer is closed.</summary>
public sealed class SlhDsaClosedException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaClosedException(SlhDsaStatus status, string message) : base(status, message) { }
}

/// <summary>The native library could not be used: unsupported platform, missing file or ABI version mismatch.</summary>
public sealed class SlhDsaLibraryException : SlhDsaException
{
    /// <summary>Creates the exception.</summary>
    public SlhDsaLibraryException(string message) : base(SlhDsaStatus.AbiMismatch, message) { }
}
