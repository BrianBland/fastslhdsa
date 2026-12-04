using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using FastSlhDsa;

namespace FastSlhDsa.Tests;

/// <summary>The NIST ACVP vectors under the repository's vectors/acvp directory.</summary>
internal static class Vectors
{
    /// <summary>vectors/acvp: FASTSLHDSA_VECTORS_DIR, else the first ancestor of the test binary that has it.</summary>
    internal static string AcvpDirectory { get; } = FindAcvpDirectory();

    private static string FindAcvpDirectory()
    {
        string? configured = Environment.GetEnvironmentVariable("FASTSLHDSA_VECTORS_DIR");
        if (!string.IsNullOrEmpty(configured))
        {
            string acvp = Path.Combine(configured, "acvp");
            return Directory.Exists(acvp) ? acvp : throw new DirectoryNotFoundException($"FASTSLHDSA_VECTORS_DIR={configured} has no acvp directory");
        }
        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string acvp = Path.Combine(dir.FullName, "vectors", "acvp");
            if (Directory.Exists(acvp))
            {
                return acvp;
            }
        }
        throw new DirectoryNotFoundException("vectors/acvp not found above " + AppContext.BaseDirectory + "; set FASTSLHDSA_VECTORS_DIR to the repository's vectors directory");
    }

    internal static IEnumerable<(JsonElement Group, JsonElement Test)> Cases(string mode, SlhDsaParameterSet set)
    {
        string path = Path.Combine(AcvpDirectory, mode, set.Name() + ".json");
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
        var cases = new List<(JsonElement, JsonElement)>();
        foreach (JsonElement group in document.RootElement.GetProperty("testGroups").EnumerateArray())
        {
            foreach (JsonElement test in group.GetProperty("tests").EnumerateArray())
            {
                cases.Add((group.Clone(), test.Clone()));
            }
        }
        return cases;
    }

    internal static byte[] Hex(JsonElement test, string name) =>
        test.TryGetProperty(name, out JsonElement value) ? Convert.FromHexString(value.GetString()!) : Array.Empty<byte>();

    internal static string Text(JsonElement element, string name) => element.GetProperty(name).GetString()!;

    internal static SlhDsaPreHash PreHash(string acvpName) => acvpName switch
    {
        "SHA2-224" => SlhDsaPreHash.Sha2_224,
        "SHA2-256" => SlhDsaPreHash.Sha2_256,
        "SHA2-384" => SlhDsaPreHash.Sha2_384,
        "SHA2-512" => SlhDsaPreHash.Sha2_512,
        "SHA2-512/224" => SlhDsaPreHash.Sha2_512_224,
        "SHA2-512/256" => SlhDsaPreHash.Sha2_512_256,
        "SHA3-224" => SlhDsaPreHash.Sha3_224,
        "SHA3-256" => SlhDsaPreHash.Sha3_256,
        "SHA3-384" => SlhDsaPreHash.Sha3_384,
        "SHA3-512" => SlhDsaPreHash.Sha3_512,
        "SHAKE-128" => SlhDsaPreHash.Shake_128,
        "SHAKE-256" => SlhDsaPreHash.Shake_256,
        _ => throw new ArgumentException("unknown ACVP hashAlg " + acvpName),
    };

    internal static IEnumerable<object[]> AllSets()
    {
        foreach (SlhDsaParameterSet set in Enum.GetValues<SlhDsaParameterSet>())
        {
            yield return new object[] { set };
        }
    }
}
