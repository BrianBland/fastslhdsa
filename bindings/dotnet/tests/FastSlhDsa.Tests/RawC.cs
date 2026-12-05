using System;
using System.Runtime.InteropServices;

namespace FastSlhDsa.Tests;

/// <summary>The C library called directly, without the binding, for cross-checks.</summary>
internal static unsafe partial class RawC
{
    private const string Library = "fastslhdsa";

    // The binding ships the Windows library as fastslhdsa_native.dll: "fastslhdsa" there would
    // find the managed FastSlhDsa.dll, since Windows file names ignore case.
    static RawC()
    {
        NativeLibrary.SetDllImportResolver(typeof(RawC).Assembly, (name, assembly, searchPath) =>
            name == Library && OperatingSystem.IsWindows()
                ? NativeLibrary.Load("fastslhdsa_native", assembly, DllImportSearchPath.AssemblyDirectory)
                : IntPtr.Zero);
    }

    [DllImport(Library, EntryPoint = "fastslhdsa_sign_deterministic")]
    internal static extern int SignDeterministic(int param, byte* sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [DllImport(Library, EntryPoint = "fastslhdsa_sign")]
    internal static extern int Sign(int param, byte* sk, nuint skLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigCapacity, nuint* sigLen);

    [DllImport(Library, EntryPoint = "fastslhdsa_verify")]
    internal static extern int Verify(int param, byte* pk, nuint pkLen, byte* msg, nuint msgLen, byte* ctx, nuint ctxLen, byte* sig, nuint sigLen);

    [DllImport(Library, EntryPoint = "fastslhdsa_keygen")]
    internal static extern int Keygen(int param, byte* pk, nuint pkLen, byte* sk, nuint skLen);

    internal static byte[] SignWithC(int param, byte[] sk, byte[] message, byte[] context, int signatureBytes, bool deterministic)
    {
        byte[] signature = new byte[signatureBytes];
        nuint written = 0;
        fixed (byte* s = sk)
        fixed (byte* m = message)
        fixed (byte* c = context)
        fixed (byte* o = signature)
        {
            int status = deterministic
                ? SignDeterministic(param, s, (nuint)sk.Length, m, (nuint)message.Length, c, (nuint)context.Length, o, (nuint)signature.Length, &written)
                : Sign(param, s, (nuint)sk.Length, m, (nuint)message.Length, c, (nuint)context.Length, o, (nuint)signature.Length, &written);
            Xunit.Assert.Equal(0, status);
        }
        Xunit.Assert.Equal((nuint)signatureBytes, written);
        return signature;
    }

    internal static int VerifyWithC(int param, byte[] pk, byte[] message, byte[] context, byte[] signature)
    {
        fixed (byte* p = pk)
        fixed (byte* m = message)
        fixed (byte* c = context)
        fixed (byte* s = signature)
        {
            return Verify(param, p, (nuint)pk.Length, m, (nuint)message.Length, c, (nuint)context.Length, s, (nuint)signature.Length);
        }
    }
}
