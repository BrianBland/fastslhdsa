using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using FastSlhDsa;
using Xunit;

namespace FastSlhDsa.Tests;

/// <summary>Conformance vectors of the Lean executable specification (vectors/formal, format in its README).</summary>
public class FormalTests
{
    private static string? FormalDirectory()
    {
        string formal = Path.Combine(Path.GetDirectoryName(Vectors.AcvpDirectory)!, "formal");
        return Directory.Exists(formal) ? formal : null;
    }

    [Fact]
    public void EveryFormalFileConforms()
    {
        string? directory = FormalDirectory();
        Assert.True(directory != null, "vectors/formal is missing");
        int files = 0;
        foreach (SlhDsaParameterSet set in Enum.GetValues<SlhDsaParameterSet>())
        {
            string path = Path.Combine(directory!, set.Name() + ".json");
            if (!File.Exists(path))
            {
                continue; // The generator adds sets over time; every present file is checked.
            }
            using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
            CheckFile(set, document.RootElement);
            files++;
        }
        Assert.True(files > 0);
    }

    private static byte[] Hex(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? Convert.FromHexString(value.GetString()!)
            : Array.Empty<byte>();

    private static bool External(JsonElement test) => test.GetProperty("interface").GetString() is "pure" or "prehash";

    private static SlhDsaPreHash? PreHashOf(JsonElement test) =>
        test.GetProperty("interface").GetString() == "prehash" ? Vectors.PreHash(test.GetProperty("preHash").GetString()!) : null;

    private static void CheckFile(SlhDsaParameterSet set, JsonElement root)
    {
        Assert.Equal(set.Name(), root.GetProperty("parameterSet").GetString());
        JsonElement keyGen = root.GetProperty("keyGen");
        foreach (JsonElement test in keyGen.EnumerateArray())
        {
            byte[] seed = [.. Hex(test, "skSeed"), .. Hex(test, "skPrf"), .. Hex(test, "pkSeed")];
            using SecretKey generated = Fips205.GenerateKeyFromSeed(set, seed);
            Assert.Equal(Hex(test, "sk"), generated.ExportBytes());
            Assert.Equal(Hex(test, "pk"), generated.PublicKey.ToArray());
        }
        using SecretKey key = SecretKey.FromBytes(set, Hex(keyGen[0], "sk"));
        var signatures = new Dictionary<int, byte[]>();
        foreach (JsonElement test in root.GetProperty("sigGen").EnumerateArray())
        {
            int id = test.GetProperty("tcId").GetInt32();
            if (test.TryGetProperty("signature", out JsonElement recorded) && recorded.ValueKind == JsonValueKind.String)
            {
                signatures[id] = Convert.FromHexString(recorded.GetString()!);
            }
            if (External(test))
            {
                CheckSigGen(key, test);
            }
        }
        foreach (JsonElement test in root.GetProperty("sigVer").EnumerateArray())
        {
            if (External(test))
            {
                CheckSigVer(set, test, signatures[test.GetProperty("sigId").GetInt32()]);
            }
        }
    }

    private static void CheckSigGen(SecretKey key, JsonElement test)
    {
        byte[] message = Hex(test, "message");
        byte[] context = Hex(test, "context");
        SlhDsaPreHash? preHash = PreHashOf(test);
        bool deterministic = test.GetProperty("randomness").ValueKind == JsonValueKind.Null;
        if (test.TryGetProperty("error", out JsonElement error) && error.ValueKind == JsonValueKind.String)
        {
            Assert.Equal("context_too_long", error.GetString());
            var raised = Assert.Throws<SlhDsaArgumentException>(() => preHash is { } function
                ? Fips205.SignPreHash(key, function, message, context)
                : Fips205.Sign(key, message, context));
            Assert.Equal(SlhDsaStatus.ContextTooLong, raised.Status);
            return;
        }
        byte[] expected = Hex(test, "signature");
        if (deterministic)
        {
            Signature signature = preHash is { } function
                ? Fips205.SignPreHashDeterministic(key, function, message, context)
                : Fips205.SignDeterministic(key, message, context);
            Assert.Equal(expected, signature.ToArray());
        }
        else
        {
            Assert.True(Verify(key.PublicKey, preHash, message, expected, context));
        }
    }

    private static void CheckSigVer(SlhDsaParameterSet set, JsonElement test, byte[] original)
    {
        byte[] signature = Edit(original, test.GetProperty("signatureEdit"));
        byte[] context = Hex(test, "context");
        PublicKey publicKey = PublicKey.FromBytes(set, Hex(test, "pk"));
        bool valid = test.GetProperty("valid").GetBoolean();
        string label = $"sigVer tcId {test.GetProperty("tcId").GetInt32()} ({test.GetProperty("reason").GetString()})";
        if (context.Length > 255)
        {
            // An over-long context is a caller error, raised rather than reported as false (docs/ABI.md).
            Assert.False(valid, label);
            var raised = Assert.Throws<SlhDsaArgumentException>(() => Verify(publicKey, PreHashOf(test), Hex(test, "message"), signature, context));
            Assert.Equal(SlhDsaStatus.ContextTooLong, raised.Status);
            return;
        }
        Assert.True(valid == Verify(publicKey, PreHashOf(test), Hex(test, "message"), signature, context), label);
    }

    private static bool Verify(PublicKey publicKey, SlhDsaPreHash? preHash, byte[] message, byte[] signature, byte[] context) =>
        preHash is { } function
            ? Fips205.VerifyPreHash(publicKey, function, message, signature, context)
            : Fips205.Verify(publicKey, message, signature, context);

    private static byte[] Edit(byte[] original, JsonElement edit)
    {
        string op = edit.GetProperty("op").GetString()!;
        int index = edit.TryGetProperty("index", out JsonElement value) ? value.GetInt32() : 0;
        byte[] edited = op switch
        {
            "none" => (byte[])original.Clone(),
            "xor01" => (byte[])original.Clone(),
            "truncate" => original[..index],
            "append00" => [.. original, 0],
            _ => throw new ArgumentException("unknown signatureEdit op " + op),
        };
        if (op == "xor01")
        {
            edited[index] ^= 0x01;
        }
        return edited;
    }
}
