using System;
using System.Text.Json;
using FastSlhDsa;
using Xunit;

namespace FastSlhDsa.Tests;

/// <summary>NIST ACVP keyGen, sigGen and sigVer through the binding's public API.</summary>
public class AcvpTests
{
    public static TheoryData<SlhDsaParameterSet> Sets()
    {
        var data = new TheoryData<SlhDsaParameterSet>();
        foreach (SlhDsaParameterSet set in Enum.GetValues<SlhDsaParameterSet>())
        {
            data.Add(set);
        }
        return data;
    }

    /// <summary>Sets whose every sigGen case runs; the others run their first case of each group (signing 256f vectors takes long on a loaded machine).</summary>
    private static bool AllCases(SlhDsaParameterSet set) =>
        set == SlhDsaParameterSet.Sha2_128s || Environment.GetEnvironmentVariable("FASTSLHDSA_KAT") == "full";

    [Theory]
    [MemberData(nameof(Sets))]
    public void KeyGen(SlhDsaParameterSet set)
    {
        int count = 0;
        foreach ((JsonElement _, JsonElement test) in Vectors.Cases("keyGen", set))
        {
            byte[] seed = [.. Vectors.Hex(test, "skSeed"), .. Vectors.Hex(test, "skPrf"), .. Vectors.Hex(test, "pkSeed")];
            using SecretKey key = Fips205.GenerateKeyFromSeed(set, seed);
            Assert.Equal(Vectors.Hex(test, "sk"), key.ExportBytes());
            Assert.Equal(Vectors.Hex(test, "pk"), key.PublicKey.ToArray());
            using SecretKey imported = SecretKey.FromBytes(set, Vectors.Hex(test, "sk"));
            Assert.Equal(key.PublicKey, imported.PublicKey);
            count++;
        }
        Assert.True(count > 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigGen(SlhDsaParameterSet set)
    {
        int deterministic = 0;
        int hedgedChecked = 0;
        int lastGroup = -1;
        foreach ((JsonElement group, JsonElement test) in Vectors.Cases("sigGen", set))
        {
            if (Vectors.Text(group, "signatureInterface") != "external")
            {
                continue; // The C ABI exposes the external interface only.
            }
            int groupId = group.GetProperty("tgId").GetInt32();
            bool first = groupId != lastGroup;
            lastGroup = groupId;
            if (!first && !AllCases(set))
            {
                continue;
            }
            byte[] message = Vectors.Hex(test, "message");
            byte[] context = Vectors.Hex(test, "context");
            byte[] expected = Vectors.Hex(test, "signature");
            bool preHash = Vectors.Text(group, "preHash") == "preHash";
            using SecretKey key = SecretKey.FromBytes(set, Vectors.Hex(test, "sk"));
            Assert.Equal(Vectors.Hex(test, "pk"), key.PublicKey.ToArray());
            SlhDsaPreHash function = preHash ? Vectors.PreHash(Vectors.Text(test, "hashAlg")) : default;
            if (group.GetProperty("deterministic").GetBoolean())
            {
                Signature signature = preHash
                    ? Fips205.SignPreHashDeterministic(key, function, message, context)
                    : Fips205.SignDeterministic(key, message, context);
                Assert.Equal(expected, signature.ToArray());
                deterministic++;
            }
            else
            {
                // The ABI draws its own randomness, so a hedged vector is checked by verifying it.
                bool valid = preHash
                    ? Fips205.VerifyPreHash(key.PublicKey, function, message, expected, context)
                    : Fips205.Verify(key.PublicKey, message, expected, context);
                Assert.True(valid);
                hedgedChecked++;
            }
        }
        Assert.True(deterministic > 0);
        Assert.True(hedgedChecked > 0);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void SigVer(SlhDsaParameterSet set)
    {
        int count = 0;
        foreach ((JsonElement group, JsonElement test) in Vectors.Cases("sigVer", set))
        {
            if (Vectors.Text(group, "signatureInterface") != "external")
            {
                continue;
            }
            bool expected = test.GetProperty("testPassed").GetBoolean();
            PublicKey publicKey = PublicKey.FromBytes(set, Vectors.Hex(test, "pk"));
            byte[] message = Vectors.Hex(test, "message");
            byte[] context = Vectors.Hex(test, "context");
            byte[] signature = Vectors.Hex(test, "signature");
            bool actual = Vectors.Text(group, "preHash") == "preHash"
                ? Fips205.VerifyPreHash(publicKey, Vectors.PreHash(Vectors.Text(test, "hashAlg")), message, signature, context)
                : Fips205.Verify(publicKey, message, signature, context);
            Assert.True(expected == actual, $"tcId {test.GetProperty("tcId").GetRawText()}: expected {expected}");
            count++;
        }
        Assert.True(count > 0);
    }
}
