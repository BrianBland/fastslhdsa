// C# binding benchmark harness: one JSON Lines result per (parameter set, scenario).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Text;
using FastSlhDsa;

internal static class Harness
{
    private const string Language = "C#";
    private const int MessageBytes = 32;
    private const int WarmupCallsMin = 3;
    private const int WarmupVerifyCalls = 200;
    private const int WarmupSignCalls = 20;
    private const double WarmupSeconds = 1.0;
    private const int VerifyRunsFactor = 10;
    private const int CacheLayers = 2;
    private const double MillisecondsPerSecond = 1e3;

    private static readonly byte[] Message = Enumerable.Range(0, MessageBytes).Select(index => (byte)index).ToArray();

    private sealed record Config(
        List<string> Scenarios, List<string> Sets, int Runs, int ThreadsAll,
        string Platform, string Cpu, long Cores, string Commit);

    private static int Main()
    {
        Config config = ReadConfig();
        foreach (string name in config.Sets)
        {
            BenchSet(config, SlhDsaParameterSetExtensions.FromName(name));
        }
        return 0;
    }

    private static string Env(string name, string fallback)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? fallback : value;
    }

    private static List<string> SplitList(string text) =>
        text.Split(',').Select(item => item.Trim()).Where(item => item.Length > 0).ToList();

    private static List<string> ExpandSets(List<string> names) =>
        names.Count == 1 && names[0] == "all"
            ? Enum.GetValues<SlhDsaParameterSet>().Select(set => set.Name()).ToList()
            : names;

    private static Config ReadConfig()
    {
        var config = new Config(
            SplitList(Env("FASTSLHDSA_BENCH_SCENARIOS", "keygen,sign,signer_1,signer_4,verify")),
            ExpandSets(SplitList(Env("FASTSLHDSA_BENCH_SETS", "SLH-DSA-SHA2-128s"))),
            int.Parse(Env("FASTSLHDSA_BENCH_RUNS", "15"), CultureInfo.InvariantCulture),
            int.Parse(Env("FASTSLHDSA_BENCH_THREADS_ALL", "0"), CultureInfo.InvariantCulture),
            Env("FASTSLHDSA_BENCH_PLATFORM", "unknown"),
            Env("FASTSLHDSA_BENCH_CPU", "unknown"),
            long.Parse(Env("FASTSLHDSA_BENCH_CORES", "0"), CultureInfo.InvariantCulture),
            Env("FASTSLHDSA_BENCH_COMMIT", "unknown"));
        if (config.Runs < 1) throw new ArgumentException("FASTSLHDSA_BENCH_RUNS must be at least 1");
        if (config.Scenarios.Count == 0 || config.Sets.Count == 0) throw new ArgumentException("no scenarios or sets");
        return config;
    }

    private static void BenchSet(Config config, SlhDsaParameterSet set)
    {
        using SecretKey key = Fips205.GenerateKey(set);
        foreach (string scenario in config.Scenarios)
        {
            switch (scenario)
            {
                case "keygen":
                    Report(config, set, scenario, Time(config.Runs, WarmupSignCalls, () => Fips205.GenerateKey(set), generated => generated.Dispose()));
                    break;
                case "sign":
                    Signature? last = null;
                    double[] samples = Time(config.Runs, WarmupSignCalls, () => Fips205.Sign(key, Message), signature => last = signature);
                    Check(Fips205.Verify(key.PublicKey, Message, last!), "sign: last signature does not verify");
                    Report(config, set, scenario, samples);
                    break;
                case "verify":
                    Signature valid = Fips205.Sign(key, Message);
                    Report(config, set, scenario, Time(config.Runs * VerifyRunsFactor, WarmupVerifyCalls,
                        () => Fips205.Verify(key.PublicKey, Message, valid), result => Check(result, "verify failed")));
                    break;
                case "signer_all": BenchSigner(config, set, scenario, config.ThreadsAll, key); break;
                default:
                    if (!scenario.StartsWith("signer_", StringComparison.Ordinal)
                        || !int.TryParse(scenario.AsSpan("signer_".Length), NumberStyles.None, CultureInfo.InvariantCulture, out int threads))
                    {
                        throw new ArgumentException($"unknown scenario '{scenario}'");
                    }
                    BenchSigner(config, set, scenario, threads, key);
                    break;
            }
        }
    }

    private static void BenchSigner(Config config, SlhDsaParameterSet set, string scenario, int threads, SecretKey key)
    {
        if (threads < 1 || threads > Signer.MaxThreads)
        {
            throw new ArgumentException($"{scenario} needs 1..{Signer.MaxThreads} threads, got {threads}");
        }
        using var signer = new Signer(key, threads, CacheLayers);
        Signature? last = null;
        double[] samples = Time(config.Runs, WarmupSignCalls, () => signer.Sign(Message), signature => last = signature);
        Check(Fips205.Verify(signer.PublicKey, Message, last!), $"{scenario}: last signature does not verify");
        Report(config, set, scenario, samples);
    }

    /// Warms up (JIT: at least one second and warmupCalls calls), then times one call per run.
    private static double[] Time<T>(int count, int warmupCalls, Func<T> operation, Action<T> after)
    {
        long warmupStart = Stopwatch.GetTimestamp();
        for (int calls = 0; calls < WarmupCallsMin || calls < warmupCalls || Stopwatch.GetElapsedTime(warmupStart).TotalSeconds < WarmupSeconds; calls++)
        {
            after(operation());
        }
        var samples = new double[count];
        for (int index = 0; index < count; index++)
        {
            long start = Stopwatch.GetTimestamp();
            T result = operation();
            long end = Stopwatch.GetTimestamp();
            after(result);
            samples[index] = (end - start) * MillisecondsPerSecond / Stopwatch.Frequency;
        }
        return samples;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Report(Config config, SlhDsaParameterSet set, string scenario, double[] samples)
    {
        Array.Sort(samples);
        double median = samples[samples.Length / 2];
        double min = samples[0];
        Check(double.IsFinite(min) && min >= 0 && median >= min, "bad timing");
        var line = new StringBuilder();
        line.Append("{\"language\":").Append(Json(Language))
            .Append(",\"platform\":").Append(Json(config.Platform))
            .Append(",\"cpu\":").Append(Json(config.Cpu))
            .Append(",\"cores\":").Append(config.Cores.ToString(CultureInfo.InvariantCulture))
            .Append(",\"library_commit\":").Append(Json(config.Commit))
            .Append(",\"parameter_set\":").Append(Json(set.Name()))
            .Append(",\"scenario\":").Append(Json(scenario))
            .Append(",\"runs\":").Append(samples.Length.ToString(CultureInfo.InvariantCulture))
            .Append(",\"median_ms\":").Append(median.ToString("R", CultureInfo.InvariantCulture))
            .Append(",\"min_ms\":").Append(min.ToString("R", CultureInfo.InvariantCulture))
            .Append('}');
        Console.Out.WriteLine(line.ToString());
    }

    private static string Json(string text)
    {
        var output = new StringBuilder("\"");
        foreach (char character in text)
        {
            if (character == '"' || character == '\\') output.Append('\\').Append(character);
            else if (character < 0x20) output.Append("\\u").Append(((int)character).ToString("x4", CultureInfo.InvariantCulture));
            else output.Append(character);
        }
        return output.Append('"').ToString();
    }
}
