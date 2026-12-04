using System;
using System.Diagnostics;

namespace FastSlhDsa;

/// <summary>The twelve SLH-DSA parameter sets of FIPS 205 table 2. <see cref="Sha2_128s"/> is the recommended default.</summary>
public enum SlhDsaParameterSet
{
    /// <summary>SLH-DSA-SHA2-128s: small signatures (7856 bytes), category 1. The default.</summary>
    Sha2_128s = 1,
    /// <summary>SLH-DSA-SHA2-128f: fast signing, 17088-byte signatures, category 1.</summary>
    Sha2_128f = 2,
    /// <summary>SLH-DSA-SHA2-192s, category 3.</summary>
    Sha2_192s = 3,
    /// <summary>SLH-DSA-SHA2-192f, category 3.</summary>
    Sha2_192f = 4,
    /// <summary>SLH-DSA-SHA2-256s, category 5.</summary>
    Sha2_256s = 5,
    /// <summary>SLH-DSA-SHA2-256f, category 5.</summary>
    Sha2_256f = 6,
    /// <summary>SLH-DSA-SHAKE-128s, category 1.</summary>
    Shake_128s = 7,
    /// <summary>SLH-DSA-SHAKE-128f, category 1.</summary>
    Shake_128f = 8,
    /// <summary>SLH-DSA-SHAKE-192s, category 3.</summary>
    Shake_192s = 9,
    /// <summary>SLH-DSA-SHAKE-192f, category 3.</summary>
    Shake_192f = 10,
    /// <summary>SLH-DSA-SHAKE-256s, category 5.</summary>
    Shake_256s = 11,
    /// <summary>SLH-DSA-SHAKE-256f, category 5.</summary>
    Shake_256f = 12,
}

/// <summary>The pre-hash functions of HashSLH-DSA (FIPS 205 section 10.2).</summary>
public enum SlhDsaPreHash
{
    /// <summary>SHA-256.</summary>
    Sha2_256 = 1,
    /// <summary>SHA-384.</summary>
    Sha2_384 = 2,
    /// <summary>SHA-512.</summary>
    Sha2_512 = 3,
    /// <summary>SHA-224.</summary>
    Sha2_224 = 4,
    /// <summary>SHA-512/224.</summary>
    Sha2_512_224 = 5,
    /// <summary>SHA-512/256.</summary>
    Sha2_512_256 = 6,
    /// <summary>SHA3-224.</summary>
    Sha3_224 = 7,
    /// <summary>SHA3-256.</summary>
    Sha3_256 = 8,
    /// <summary>SHA3-384.</summary>
    Sha3_384 = 9,
    /// <summary>SHA3-512.</summary>
    Sha3_512 = 10,
    /// <summary>SHAKE128 (256-bit output).</summary>
    Shake_128 = 11,
    /// <summary>SHAKE256 (512-bit output).</summary>
    Shake_256 = 12,
}

/// <summary>Sizes and names of the parameter sets.</summary>
public static class SlhDsaParameterSetExtensions
{
    /// <summary>The FIPS 205 name, for example "SLH-DSA-SHA2-128s".</summary>
    public static string Name(this SlhDsaParameterSet set) => ParameterSetInfo.Of(set).Name;

    /// <summary>Public key length in bytes (2n).</summary>
    public static int PublicKeyBytes(this SlhDsaParameterSet set) => ParameterSetInfo.Of(set).PublicKeyBytes;

    /// <summary>Secret key length in bytes (4n).</summary>
    public static int SecretKeyBytes(this SlhDsaParameterSet set) => ParameterSetInfo.Of(set).SecretKeyBytes;

    /// <summary>Key generation seed length in bytes (3n: SK.seed || SK.prf || PK.seed).</summary>
    public static int SeedBytes(this SlhDsaParameterSet set) => ParameterSetInfo.Of(set).SeedBytes;

    /// <summary>Signature length in bytes.</summary>
    public static int SignatureBytes(this SlhDsaParameterSet set) => ParameterSetInfo.Of(set).SignatureBytes;

    /// <summary>The parameter set of a FIPS 205 name such as "SLH-DSA-SHAKE-256f".</summary>
    /// <exception cref="ArgumentException">The name is not one of the twelve.</exception>
    public static SlhDsaParameterSet FromName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (ParameterSetInfo info in ParameterSetInfo.All)
        {
            if (string.Equals(info.Name, name, StringComparison.Ordinal))
            {
                return info.Set;
            }
        }
        throw new ArgumentException($"'{name}' is not an SLH-DSA parameter set name.", nameof(name));
    }
}

/// <summary>Byte lengths of one parameter set (FIPS 205 table 2: n and the signature length).</summary>
internal sealed record ParameterSetInfo(SlhDsaParameterSet Set, string Name, int N, int SignatureBytes)
{
    internal int PublicKeyBytes => 2 * N;
    internal int SecretKeyBytes => 4 * N;
    internal int SeedBytes => 3 * N;

    internal static readonly ParameterSetInfo[] All =
    {
        new(SlhDsaParameterSet.Sha2_128s, "SLH-DSA-SHA2-128s", 16, 7856),
        new(SlhDsaParameterSet.Sha2_128f, "SLH-DSA-SHA2-128f", 16, 17088),
        new(SlhDsaParameterSet.Sha2_192s, "SLH-DSA-SHA2-192s", 24, 16224),
        new(SlhDsaParameterSet.Sha2_192f, "SLH-DSA-SHA2-192f", 24, 35664),
        new(SlhDsaParameterSet.Sha2_256s, "SLH-DSA-SHA2-256s", 32, 29792),
        new(SlhDsaParameterSet.Sha2_256f, "SLH-DSA-SHA2-256f", 32, 49856),
        new(SlhDsaParameterSet.Shake_128s, "SLH-DSA-SHAKE-128s", 16, 7856),
        new(SlhDsaParameterSet.Shake_128f, "SLH-DSA-SHAKE-128f", 16, 17088),
        new(SlhDsaParameterSet.Shake_192s, "SLH-DSA-SHAKE-192s", 24, 16224),
        new(SlhDsaParameterSet.Shake_192f, "SLH-DSA-SHAKE-192f", 24, 35664),
        new(SlhDsaParameterSet.Shake_256s, "SLH-DSA-SHAKE-256s", 32, 29792),
        new(SlhDsaParameterSet.Shake_256f, "SLH-DSA-SHAKE-256f", 32, 49856),
    };

    /// <summary>The info of a defined parameter set; an undefined enum value (a cast integer) throws.</summary>
    internal static ParameterSetInfo Of(SlhDsaParameterSet set)
    {
        int index = (int)set - 1;
        if ((uint)index >= (uint)All.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(set), set, "Not an SLH-DSA parameter set.");
        }
        ParameterSetInfo info = All[index];
        Debug.Assert(info.Set == set);
        return info;
    }

    internal static int CheckPreHash(SlhDsaPreHash preHash)
    {
        int value = (int)preHash;
        if (value < (int)SlhDsaPreHash.Sha2_256 || value > (int)SlhDsaPreHash.Shake_256)
        {
            throw new ArgumentOutOfRangeException(nameof(preHash), preHash, "Not an SLH-DSA pre-hash function.");
        }
        return value;
    }

    /// <summary>The table above must equal the library's; checked once at load.</summary>
    internal static unsafe void CheckAgainstLibrary()
    {
        foreach (ParameterSetInfo info in All)
        {
            int param = (int)info.Set;
            bool same = (int)Native.PublicKeyBytes(param) == info.PublicKeyBytes
                && (int)Native.SecretKeyBytes(param) == info.SecretKeyBytes
                && (int)Native.SeedBytes(param) == info.SeedBytes
                && (int)Native.SignatureBytes(param) == info.SignatureBytes
                && Native.Utf8(Native.ParamName(param)) == info.Name;
            if (!same)
            {
                throw new SlhDsaLibraryException($"The native library's sizes of {info.Name} differ from this binding's.");
            }
        }
    }
}
