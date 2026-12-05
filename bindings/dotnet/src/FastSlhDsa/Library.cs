using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace FastSlhDsa;

/// <summary>
/// The loaded native fastslhdsa library. Every public entry point of this package calls
/// <see cref="EnsureLoaded"/> first, so a missing library, an unsupported platform or an ABI
/// version mismatch is reported as <see cref="SlhDsaLibraryException"/> with a clear message.
/// </summary>
public static class SlhDsaLibrary
{
    private static readonly object gate = new();
    private static volatile bool loaded;
    private static IntPtr handle;

    /// <summary>The ABI version this binding was written for (FASTSLHDSA_ABI_VERSION).</summary>
    public static int ExpectedAbiVersion => Native.AbiVersion;

    /// <summary>The native library version, "MAJOR.MINOR.PATCH".</summary>
    public static unsafe string Version
    {
        get
        {
            EnsureLoaded();
            return Native.Utf8(Native.Version()) ?? throw new SlhDsaLibraryException("fastslhdsa_version returned NULL");
        }
    }

    /// <summary>The SHA-256 code path the library picked for this CPU (for example "avx512_sha", "sha_ni", "sha2", "portable").</summary>
    public static unsafe string CpuVariant
    {
        get
        {
            EnsureLoaded();
            return Native.Utf8(Native.CpuVariant()) ?? throw new SlhDsaLibraryException("fastslhdsa_cpu_variant returned NULL");
        }
    }

    /// <summary>The runtime identifier whose native library this process loads (for example "linux-x64").</summary>
    public static string RuntimeIdentifier => PlatformRid();

    /// <summary>Loads the native library and checks its ABI version; a no-op after the first success.</summary>
    /// <exception cref="SlhDsaLibraryException">The platform is unsupported, the library is missing, or its ABI version differs.</exception>
    public static void EnsureLoaded()
    {
        if (loaded)
        {
            return;
        }
        lock (gate)
        {
            if (loaded)
            {
                return;
            }
            Load();
            loaded = true;
        }
    }

    private static void Load()
    {
        string rid = PlatformRid();
        handle = OpenLibrary(rid);
        try
        {
            NativeLibrary.SetDllImportResolver(typeof(SlhDsaLibrary).Assembly, Resolve);
        }
        catch (InvalidOperationException)
        {
            // A resolver was set by an earlier Load that failed its ABI check below; it still resolves to the current handle.
        }
        int expected = Native.AbiVersion;
        int status = Native.CheckAbi(expected);
        if (status != SlhDsaStatusCodes.Ok)
        {
            int actual = Native.AbiVersionOfLibrary();
            throw new SlhDsaLibraryException(
                $"The native fastslhdsa library has ABI version {actual}, but this FastSlhDsa package needs ABI version {expected}. Use the native library that ships with this package version.");
        }
        ParameterSetInfo.CheckAgainstLibrary();
    }

    private static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        return libraryName == Native.LibraryName ? handle : IntPtr.Zero;
    }

    private static IntPtr OpenLibrary(string rid)
    {
        Assembly assembly = typeof(SlhDsaLibrary).Assembly;
        // On Windows the native file is fastslhdsa_native.dll: fastslhdsa.dll would name the
        // managed FastSlhDsa.dll, since Windows file names ignore case.
        string name = OperatingSystem.IsWindows() ? "fastslhdsa_native" : Native.LibraryName;
        if (NativeLibrary.TryLoad(name, assembly, DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.SafeDirectories, out IntPtr found))
        {
            return found;
        }
        string file = LibraryFileName();
        string baseDirectory = AppContext.BaseDirectory;
        string[] candidates =
        {
            Path.Combine(baseDirectory, file),
            Path.Combine(baseDirectory, "runtimes", rid, "native", file),
        };
        foreach (string candidate in candidates)
        {
            if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out found))
            {
                return found;
            }
        }
        throw new SlhDsaLibraryException(
            $"The native fastslhdsa library ({file}) for {rid} was not found next to the application or under runtimes/{rid}/native/. " +
            "It ships inside the FastSlhDsa package; a source build puts it in the build output. Searched: " + string.Join(", ", candidates));
    }

    private static string LibraryFileName()
    {
        if (OperatingSystem.IsWindows())
        {
            return "fastslhdsa_native.dll";
        }
        return OperatingSystem.IsMacOS() ? "libfastslhdsa.dylib" : "libfastslhdsa.so";
    }

    /// <summary>The exact runtime identifier of this process; unsupported platforms throw.</summary>
    private static string PlatformRid()
    {
        string arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => throw Unsupported(),
        };
        if (OperatingSystem.IsWindows())
        {
            return "win-" + arch;
        }
        if (OperatingSystem.IsMacOS())
        {
            return "osx-" + arch;
        }
        if (OperatingSystem.IsLinux())
        {
            return (IsMusl() ? "linux-musl-" : "linux-") + arch;
        }
        throw Unsupported();
    }

    private static bool IsMusl()
    {
        // The runtime's own identifier names musl builds (linux-musl-x64); distro builds name the distro (alpine.3.20-x64).
        string runtime = RuntimeInformation.RuntimeIdentifier;
        return runtime.Contains("musl", StringComparison.Ordinal) || runtime.StartsWith("alpine", StringComparison.Ordinal);
    }

    private static SlhDsaLibraryException Unsupported()
    {
        return new SlhDsaLibraryException(
            $"FastSlhDsa has native libraries for linux-x64, linux-arm64, linux-musl-x64, linux-musl-arm64, osx-x64, osx-arm64, win-x64 and win-arm64; this process is {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture} ({RuntimeInformation.RuntimeIdentifier}).");
    }
}
