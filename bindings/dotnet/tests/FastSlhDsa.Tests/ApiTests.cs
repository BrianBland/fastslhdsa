using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FastSlhDsa;
using Xunit;

namespace FastSlhDsa.Tests;

public class ApiTests
{
    private static readonly byte[] Message = Encoding.UTF8.GetBytes("attack at dawn");
    private static readonly byte[] Context = Encoding.UTF8.GetBytes("app/v1");

    public static TheoryData<SlhDsaParameterSet> Sets() => AcvpTests.Sets();

    [Fact]
    public void LibraryLoadsWithMatchingAbi()
    {
        SlhDsaLibrary.EnsureLoaded();
        Assert.Equal(1, SlhDsaLibrary.ExpectedAbiVersion);
        Assert.Matches(@"^\d+\.\d+\.\d+$", SlhDsaLibrary.Version);
        Assert.False(string.IsNullOrEmpty(SlhDsaLibrary.CpuVariant));
        Assert.StartsWith(OperatingSystem.IsLinux() ? "linux-" : OperatingSystem.IsMacOS() ? "osx-" : "win-", SlhDsaLibrary.RuntimeIdentifier);
    }

    [Fact]
    public void DefaultIsSha2_128s()
    {
        using SecretKey key = Fips205.GenerateKey();
        Assert.Equal(SlhDsaParameterSet.Sha2_128s, key.ParameterSet);
        Assert.Equal(7856, Fips205.Sign(key, Message).Length);
    }

    [Theory]
    [MemberData(nameof(Sets))]
    public void RoundTripEverySet(SlhDsaParameterSet set)
    {
        using SecretKey key = Fips205.GenerateKey(set);
        Assert.Equal(set.SecretKeyBytes(), key.ExportBytes().Length);
        Assert.Equal(set.PublicKeyBytes(), key.PublicKey.AsSpan().Length);
        Assert.Equal(set, SlhDsaParameterSetExtensions.FromName(set.Name()));

        Signature hedged = Fips205.Sign(key, Message, Context);
        Assert.Equal(set.SignatureBytes(), hedged.Length);
        Assert.True(Fips205.Verify(key.PublicKey, Message, hedged, Context));
        Assert.False(Fips205.Verify(key.PublicKey, Message, hedged));

        Signature deterministic = Fips205.SignDeterministic(key, Message, Context);
        Assert.Equal(deterministic, Fips205.SignDeterministic(key, Message, Context));
        Assert.True(Fips205.Verify(key.PublicKey, Message, deterministic, Context));

        Signature preHashed = Fips205.SignPreHash(key, SlhDsaPreHash.Sha2_256, Message, Context);
        Assert.True(Fips205.VerifyPreHash(key.PublicKey, SlhDsaPreHash.Sha2_256, Message, preHashed, Context));
        Assert.False(Fips205.Verify(key.PublicKey, Message, preHashed, Context));
        Assert.False(Fips205.VerifyPreHash(key.PublicKey, SlhDsaPreHash.Sha3_256, Message, preHashed, Context));
        Assert.Equal(Fips205.SignPreHashDeterministic(key, SlhDsaPreHash.Shake_256, Message), Fips205.SignPreHashDeterministic(key, SlhDsaPreHash.Shake_256, Message));

        bool small = set is SlhDsaParameterSet.Sha2_128s or SlhDsaParameterSet.Sha2_128f or SlhDsaParameterSet.Shake_128f;
        using var signer = new Signer(key, threads: small ? 0 : 2, cacheLayers: small ? 2 : 0);
        Assert.Equal(key.PublicKey, signer.PublicKey);
        Assert.Equal(deterministic, signer.SignDeterministic(Message, Context));
        Assert.True(Fips205.Verify(signer.PublicKey, Message, signer.Sign(Message, Context), Context));
        Assert.True(Fips205.VerifyPreHash(signer.PublicKey, SlhDsaPreHash.Sha2_512, Message, signer.SignPreHash(SlhDsaPreHash.Sha2_512, Message)));
        Assert.Equal(
            Fips205.SignPreHashDeterministic(key, SlhDsaPreHash.Sha3_512, Message),
            signer.SignPreHashDeterministic(SlhDsaPreHash.Sha3_512, Message));
    }

    [Fact]
    public void HedgedSignaturesDifferAndVerify()
    {
        using SecretKey key = Fips205.GenerateKey();
        Signature first = Fips205.Sign(key, Message);
        Signature second = Fips205.Sign(key, Message);
        Assert.NotEqual(first, second);
        Assert.True(Fips205.Verify(key.PublicKey, Message, first));
        Assert.True(Fips205.Verify(key.PublicKey, Message, second));
        using var signer = new Signer(key, threads: 1, cacheLayers: 0);
        Assert.NotEqual(signer.Sign(Message), signer.Sign(Message));
    }

    [Fact]
    public void SignIntoWritesWithoutAllocatingASignature()
    {
        using SecretKey key = Fips205.GenerateKey();
        byte[] buffer = new byte[SlhDsaParameterSet.Sha2_128s.SignatureBytes() + 10];
        Array.Fill(buffer, (byte)0xAA);
        int written = Fips205.SignInto(key, Message, buffer);
        Assert.Equal(7856, written);
        Assert.All(buffer.Skip(written), b => Assert.Equal(0, b));
        Assert.True(Fips205.Verify(key.PublicKey, Message, buffer.AsSpan(0, written)));
        Assert.False(Fips205.Verify(key.PublicKey, Message, buffer));
        using var signer = new Signer(key, threads: 1, cacheLayers: 0);
        Assert.Equal(7856, signer.SignInto(Message, buffer));
        var tooSmall = Assert.Throws<SlhDsaArgumentException>(() => Fips205.SignInto(key, Message, new byte[7855]));
        Assert.Equal(SlhDsaStatus.BufferTooSmall, tooSmall.Status);
    }

    [Fact]
    public void WrongLengthsRaiseTypedErrors()
    {
        var set = SlhDsaParameterSet.Sha2_128s;
        Assert.Equal(SlhDsaStatus.BadLength, Assert.Throws<SlhDsaArgumentException>(() => PublicKey.FromBytes(set, new byte[31])).Status);
        Assert.Equal(SlhDsaStatus.BadLength, Assert.Throws<SlhDsaArgumentException>(() => SecretKey.FromBytes(set, new byte[63])).Status);
        Assert.Equal(SlhDsaStatus.BadLength, Assert.Throws<SlhDsaArgumentException>(() => Signature.FromBytes(set, new byte[7855])).Status);
        Assert.Equal(SlhDsaStatus.BadLength, Assert.Throws<SlhDsaArgumentException>(() => Fips205.GenerateKeyFromSeed(set, new byte[47])).Status);
        SlhDsaException error = Assert.Throws<SlhDsaArgumentException>(() => PublicKey.FromBytes(set, new byte[64]));
        Assert.IsAssignableFrom<CryptographicException>(error);
        Assert.Contains("32 bytes", error.Message);
    }

    [Fact]
    public void InconsistentSecretKeyIsRejected()
    {
        using SecretKey key = Fips205.GenerateKey();
        byte[] bytes = key.ExportBytes();
        bytes[^1] ^= 1;
        SlhDsaInvalidKeyException error = Assert.Throws<SlhDsaInvalidKeyException>(() => SecretKey.FromBytes(SlhDsaParameterSet.Sha2_128s, bytes));
        Assert.Equal(SlhDsaStatus.KeyInconsistent, error.Status);
        Assert.Throws<SlhDsaInvalidKeyException>(() => SecretKey.FromBytes(SlhDsaParameterSet.Sha2_128s, new byte[64]));
    }

    [Fact]
    public void UndefinedEnumValuesAreRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Fips205.GenerateKey((SlhDsaParameterSet)0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Fips205.GenerateKey((SlhDsaParameterSet)13));
        using SecretKey key = Fips205.GenerateKey();
        Assert.Throws<ArgumentOutOfRangeException>(() => Fips205.SignPreHash(key, (SlhDsaPreHash)0, Message));
        Assert.Throws<ArgumentOutOfRangeException>(() => Fips205.VerifyPreHash(key.PublicKey, (SlhDsaPreHash)13, Message, new byte[7856]));
        Assert.Throws<ArgumentException>(() => SlhDsaParameterSetExtensions.FromName("SLH-DSA-SHA2-128x"));
    }

    [Fact]
    public void ContextLimitIs255Bytes()
    {
        using SecretKey key = Fips205.GenerateKey();
        byte[] longest = new byte[255];
        Signature signature = Fips205.Sign(key, Message, longest);
        Assert.True(Fips205.Verify(key.PublicKey, Message, signature, longest));
        byte[] tooLong = new byte[256];
        Assert.Equal(SlhDsaStatus.ContextTooLong, Assert.Throws<SlhDsaArgumentException>(() => Fips205.Sign(key, Message, tooLong)).Status);
        Assert.Equal(SlhDsaStatus.ContextTooLong, Assert.Throws<SlhDsaArgumentException>(() => Fips205.Verify(key.PublicKey, Message, signature, tooLong)).Status);
        using var signer = new Signer(key, threads: 1, cacheLayers: 0);
        Assert.Equal(SlhDsaStatus.ContextTooLong, Assert.Throws<SlhDsaArgumentException>(() => signer.Sign(Message, tooLong)).Status);
    }

    [Fact]
    public void TamperingFailsVerification()
    {
        using SecretKey key = Fips205.GenerateKey();
        Signature signature = Fips205.Sign(key, Message, Context);
        byte[] tampered = signature.ToArray();
        tampered[100] ^= 0x01;
        Assert.False(Fips205.Verify(key.PublicKey, Message, tampered, Context));
        Assert.False(Fips205.Verify(key.PublicKey, Encoding.UTF8.GetBytes("attack at dusk"), signature, Context));
        Assert.False(Fips205.Verify(key.PublicKey, Message, signature, Encoding.UTF8.GetBytes("app/v2")));
        Assert.False(Fips205.Verify(key.PublicKey, Message, signature.AsSpan()[..^1], Context));
        Assert.False(Fips205.Verify(key.PublicKey, Message, signature.ToArray().Concat(new byte[1]).ToArray(), Context));
        Assert.False(Fips205.Verify(key.PublicKey, Message, ReadOnlySpan<byte>.Empty, Context));
        using SecretKey other = Fips205.GenerateKey();
        Assert.False(Fips205.Verify(other.PublicKey, Message, signature, Context));
    }

    [Fact]
    public void MixedParameterSetsAreProgrammerErrors()
    {
        using SecretKey small = Fips205.GenerateKey(SlhDsaParameterSet.Sha2_128s);
        using SecretKey shake = Fips205.GenerateKey(SlhDsaParameterSet.Shake_128s);
        Signature signature = Fips205.Sign(shake, Message);
        Assert.Equal(SlhDsaStatus.BadParameter, Assert.Throws<SlhDsaArgumentException>(() => Fips205.Verify(small.PublicKey, Message, signature)).Status);
        // Raw bytes of the same length but another set simply do not verify.
        Assert.False(Fips205.Verify(small.PublicKey, Message, signature.AsSpan()));
    }

    [Fact]
    public void SecretKeyIsRedactedEverywhere()
    {
        using SecretKey key = Fips205.GenerateKey();
        string hex = Convert.ToHexString(key.ExportBytes());
        string secretHalf = hex[..32];
        Assert.Equal("SecretKey(SLH-DSA-SHA2-128s, redacted)", key.ToString());
        Assert.DoesNotContain(secretHalf, $"{key}");
        string json = JsonSerializer.Serialize(key);
        Assert.DoesNotContain(secretHalf, json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(key.ExportBytes()), json);
        using var signer = new Signer(key, threads: 1, cacheLayers: 0);
        Assert.DoesNotContain(secretHalf, signer.ToString());
        Assert.DoesNotContain(secretHalf, JsonSerializer.Serialize(signer), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DisposeZeroizesAndUseAfterDisposeThrows()
    {
        SecretKey key = Fips205.GenerateKey();
        var signer = new Signer(key, threads: 1, cacheLayers: 0);
        key.Dispose();
        key.Dispose();
        Assert.True(key.IsDisposed);
        Assert.Equal("SecretKey(SLH-DSA-SHA2-128s, redacted, disposed)", key.ToString());
        Assert.Throws<ObjectDisposedException>(() => Fips205.Sign(key, Message));
        Assert.Throws<ObjectDisposedException>(() => key.ExportBytes());
        Assert.Throws<ObjectDisposedException>(() => new Signer(key));
        // The signer holds its own copy of the key.
        Assert.True(Fips205.Verify(signer.PublicKey, Message, signer.Sign(Message)));
        signer.Dispose();
        signer.Dispose();
        Assert.True(signer.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => signer.Sign(Message));
        Assert.Throws<ObjectDisposedException>(() => signer.SignDeterministic(Message));
        Assert.Throws<ObjectDisposedException>(() => signer.SignInto(Message, new byte[7856]));
    }

    [Fact]
    public void SignerArgumentsAreChecked()
    {
        using SecretKey key = Fips205.GenerateKey();
        Assert.Throws<ArgumentOutOfRangeException>(() => new Signer(key, threads: -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Signer(key, threads: 17));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Signer(key, cacheLayers: 3));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Signer(key, cacheLayers: -1));
        Assert.Throws<ArgumentNullException>(() => new Signer(null!));
        using var sixteen = new Signer(key, threads: 16, cacheLayers: 0);
        Assert.True(Fips205.Verify(key.PublicKey, Message, sixteen.Sign(Message)));
    }

    [Fact]
    public void OneSignerFromManyThreadsIsSerialised()
    {
        using SecretKey key = Fips205.GenerateKey();
        using var signer = new Signer(key, threads: 2, cacheLayers: 2);
        var signatures = new ConcurrentBag<(int, Signature)>();
        Parallel.For(0, 16, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i =>
        {
            byte[] message = BitConverter.GetBytes(i);
            signatures.Add((i, signer.Sign(message)));
        });
        Assert.Equal(16, signatures.Count);
        Assert.All(signatures, entry => Assert.True(Fips205.Verify(key.PublicKey, BitConverter.GetBytes(entry.Item1), entry.Item2)));
    }

    [Fact]
    public void DisposeWhileSigningOnOtherThreadsIsSafe()
    {
        using SecretKey key = Fips205.GenerateKey();
        var signer = new Signer(key, threads: 2, cacheLayers: 0);
        int signed = 0;
        int disposedErrors = 0;
        using var start = new Barrier(5);
        Task[] workers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            start.SignalAndWait();
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    Assert.True(Fips205.Verify(key.PublicKey, Message, signer.Sign(Message)));
                    Interlocked.Increment(ref signed);
                }
                catch (ObjectDisposedException)
                {
                    Interlocked.Increment(ref disposedErrors);
                }
            }
        })).ToArray();
        start.SignalAndWait();
        Thread.Sleep(20);
        signer.Dispose();
        Task.WaitAll(workers);
        Assert.Equal(16, signed + disposedErrors);
        Assert.True(signer.IsDisposed);
    }

    [Fact]
    public void FreeFunctionsAreThreadSafe()
    {
        using SecretKey key = Fips205.GenerateKey();
        Signature expected = Fips205.SignDeterministic(key, Message);
        Parallel.For(0, 8, _ =>
        {
            Assert.Equal(expected, Fips205.SignDeterministic(key, Message));
            Assert.True(Fips205.Verify(key.PublicKey, Message, Fips205.Sign(key, Message)));
        });
    }

    [Fact]
    public void KeyDisposedDuringSigningDoesNotCorruptTheCall()
    {
        SecretKey key = Fips205.GenerateKey();
        PublicKey publicKey = key.PublicKey;
        Task<Signature> signing = Task.Run(() => Fips205.Sign(key, Message));
        Thread.Sleep(5);
        key.Dispose();
        try
        {
            Assert.True(Fips205.Verify(publicKey, Message, signing.Result));
        }
        catch (AggregateException error) when (error.InnerException is ObjectDisposedException)
        {
            // Disposed before the call started.
        }
    }

    [Fact]
    public void ExportAndImportRoundTrip()
    {
        using SecretKey key = Fips205.GenerateKey(SlhDsaParameterSet.Shake_128f);
        byte[] exported = key.ExportBytes();
        using SecretKey imported = SecretKey.FromBytes(SlhDsaParameterSet.Shake_128f, exported);
        CryptographicOperations.ZeroMemory(exported);
        Assert.Equal(key.PublicKey, imported.PublicKey);
        Assert.Equal(Fips205.SignDeterministic(key, Message), Fips205.SignDeterministic(imported, Message));
        Span<byte> destination = stackalloc byte[64];
        imported.CopyTo(destination);
        Assert.Throws<SlhDsaArgumentException>(() => imported.CopyTo(new byte[63]));
        Assert.Equal(PublicKey.FromBytes(SlhDsaParameterSet.Shake_128f, key.PublicKey.ToArray()), key.PublicKey);
    }

    [Fact]
    public void BindingAndCLibraryAgree()
    {
        const int param = (int)SlhDsaParameterSet.Sha2_128s;
        using SecretKey key = Fips205.GenerateKey();
        byte[] sk = key.ExportBytes();
        byte[] pk = key.PublicKey.ToArray();

        // Binding signs, C verifies.
        Signature fromBinding = Fips205.Sign(key, Message, Context);
        Assert.Equal(0, RawC.VerifyWithC(param, pk, Message, Context, fromBinding.ToArray()));
        using (var signer = new Signer(key))
        {
            Assert.Equal(0, RawC.VerifyWithC(param, pk, Message, Context, signer.Sign(Message, Context).ToArray()));
        }

        // C signs, binding verifies; deterministic bytes are identical.
        byte[] fromC = RawC.SignWithC(param, sk, Message, Context, 7856, deterministic: false);
        Assert.True(Fips205.Verify(key.PublicKey, Message, fromC, Context));
        byte[] deterministicFromC = RawC.SignWithC(param, sk, Message, Context, 7856, deterministic: true);
        Assert.Equal(deterministicFromC, Fips205.SignDeterministic(key, Message, Context).ToArray());
        Assert.Equal(-1, RawC.VerifyWithC(param, pk, Message, Array.Empty<byte>(), fromBinding.ToArray()));
        CryptographicOperations.ZeroMemory(sk);
    }

    [Fact]
    public void EmptyMessageAndContextWork()
    {
        using SecretKey key = Fips205.GenerateKey();
        Signature signature = Fips205.Sign(key, ReadOnlySpan<byte>.Empty);
        Assert.True(Fips205.Verify(key.PublicKey, ReadOnlySpan<byte>.Empty, signature));
        Assert.True(Fips205.Verify(key.PublicKey, Array.Empty<byte>(), signature, Array.Empty<byte>()));
    }
}
