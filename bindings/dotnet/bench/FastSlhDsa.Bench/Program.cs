using System;
using System.Diagnostics;
using FastSlhDsa;

// bench <sign|signer1|signer4|verify> <iterations>: median and minimum latency in microseconds
// of one SLH-DSA-SHA2-128s operation through the binding. bench/c/bench.c is the same through C.
if (args.Length != 2)
{
    Console.Error.WriteLine("usage: FastSlhDsa.Bench <sign|signer1|signer4|verify> <iterations>");
    return 2;
}
string operation = args[0];
int iterations = int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture);
byte[] seed = new byte[48];
for (int i = 0; i < seed.Length; i++)
{
    seed[i] = (byte)i;
}
byte[] message = new byte[32];
using SecretKey key = Fips205.GenerateKeyFromSeed(SlhDsaParameterSet.Sha2_128s, seed);
Signature signature = Fips205.SignDeterministic(key, message);
byte[] output = new byte[SlhDsaParameterSet.Sha2_128s.SignatureBytes()];
using Signer? signer = operation switch
{
    "signer1" => new Signer(key, threads: 1, cacheLayers: 2),
    "signer4" => new Signer(key, threads: 4, cacheLayers: 2),
    _ => null,
};
Action run = operation switch
{
    "sign" => () => Fips205.SignInto(key, message, output),
    "signer1" or "signer4" => () => signer!.SignInto(message, output),
    "verify" => () =>
    {
        if (!Fips205.Verify(key.PublicKey, message, signature))
        {
            throw new InvalidOperationException("verify failed");
        }
    },
    _ => throw new ArgumentException("unknown operation " + operation),
};
int warmup = Math.Max(3, iterations / 5);
for (int i = 0; i < warmup; i++)
{
    run();
}
double[] microseconds = new double[iterations];
for (int i = 0; i < iterations; i++)
{
    long start = Stopwatch.GetTimestamp();
    run();
    microseconds[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
}
Array.Sort(microseconds);
Console.WriteLine(FormattableString.Invariant($"dotnet {operation} median_us={microseconds[iterations / 2]:F1} min_us={microseconds[0]:F1}"));
return 0;
