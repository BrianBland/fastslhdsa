// Swift binding benchmark harness: one JSON Lines result per (parameter set, scenario).
import Dispatch
import FastSLHDSA
import Foundation

let language = "Swift"
let messageBytes = 32
let warmupCalls = 3
let verifyRunsFactor = 10
let cacheLayers = 2
let threadsMax = 16
let nanosecondsPerMillisecond = 1e6

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("bench/bindings/swift: \(message)\n".utf8))
    exit(1)
}

let environment = ProcessInfo.processInfo.environment

func env(_ name: String, _ fallback: String) -> String {
    guard let value = environment[name], !value.isEmpty else { return fallback }
    return value
}

func envInteger(_ name: String, _ fallback: Int) -> Int {
    let text = env(name, String(fallback))
    guard let value = Int(text), value >= 0 else { fail("\(name) must be a non-negative integer, got '\(text)'") }
    return value
}

func splitList(_ text: String) -> [String] {
    text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
}

let scenarios = splitList(env("FASTSLHDSA_BENCH_SCENARIOS", "keygen,sign,signer_1,signer_4,verify"))
let setNames = splitList(env("FASTSLHDSA_BENCH_SETS", "SLH-DSA-SHA2-128s"))
let runs = envInteger("FASTSLHDSA_BENCH_RUNS", 15)
let threadsAll = envInteger("FASTSLHDSA_BENCH_THREADS_ALL", 0)
let platform = env("FASTSLHDSA_BENCH_PLATFORM", "unknown")
let cpu = env("FASTSLHDSA_BENCH_CPU", "unknown")
let cores = envInteger("FASTSLHDSA_BENCH_CORES", 0)
let commit = env("FASTSLHDSA_BENCH_COMMIT", "unknown")
let message = (0..<messageBytes).map { UInt8($0) }

func json(_ text: String) -> String {
    var output = "\""
    for scalar in text.unicodeScalars {
        switch scalar {
        case "\"": output += "\\\""
        case "\\": output += "\\\\"
        case _ where scalar.value < 0x20: output += String(format: "\\u%04x", scalar.value)
        default: output.unicodeScalars.append(scalar)
        }
    }
    return output + "\""
}

func report(_ set: ParameterSet, _ scenario: String, _ unsorted: [Double]) {
    let samples = unsorted.sorted()
    precondition(!samples.isEmpty)
    let median = samples[samples.count / 2]
    let minimum = samples[0]
    precondition(minimum.isFinite && minimum >= 0 && median >= minimum)
    print("{\"language\":\(json(language)),\"platform\":\(json(platform)),\"cpu\":\(json(cpu)),\"cores\":\(cores),"
        + "\"library_commit\":\(json(commit)),\"parameter_set\":\(json(set.name)),\"scenario\":\(json(scenario)),"
        + "\"runs\":\(samples.count),\"median_ms\":\(median),\"min_ms\":\(minimum)}")
}

/// Warms up, then times exactly one call per run on the monotonic clock; returns milliseconds.
/// Each result is handed to after (and released) outside the timed region.
func time<Result: ~Copyable>(_ count: Int, _ operation: () throws -> Result, after: (consuming Result) -> Void) rethrows -> [Double] {
    for _ in 0..<warmupCalls {
        after(try operation())
    }
    var samples: [Double] = []
    samples.reserveCapacity(count)
    for _ in 0..<count {
        let start = DispatchTime.now().uptimeNanoseconds
        let result = try operation()
        let end = DispatchTime.now().uptimeNanoseconds
        after(result)
        samples.append(Double(end - start) / nanosecondsPerMillisecond)
    }
    return samples
}

func signerThreads(_ scenario: String) -> Int? {
    guard scenario.hasPrefix("signer_") else { return nil }
    let suffix = scenario.dropFirst("signer_".count)
    let threads = suffix == "all" ? threadsAll : (Int(suffix) ?? -1)
    guard threads >= 1, threads <= threadsMax else {
        fail("\(scenario) needs 1...\(threadsMax) threads, got \(threads) (unknown scenario or FASTSLHDSA_BENCH_THREADS_ALL unset)")
    }
    return threads
}

func benchSet(_ set: ParameterSet) throws {
    let pair = try FastSLHDSA.generateKey(set)
    for scenario in scenarios {
        switch scenario {
        case "keygen":
            report(set, scenario, try time(runs, { try FastSLHDSA.generateKey(set) }, after: { pair in _ = consume pair }))
        case "sign":
            var last: Signature?
            let samples = try time(runs, { try FastSLHDSA.sign(message, using: pair.secretKey) }, after: { last = $0 })
            let valid = try FastSLHDSA.isValidSignature(last!, for: message, publicKey: pair.publicKey)
            precondition(valid, "sign: last signature does not verify")
            report(set, scenario, samples)
        case "verify":
            let signature = try FastSLHDSA.sign(message, using: pair.secretKey)
            let samples = try time(runs * verifyRunsFactor, {
                try FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey)
            }, after: { precondition($0, "verify failed") })
            report(set, scenario, samples)
        default:
            guard let threads = signerThreads(scenario) else { fail("unknown scenario '\(scenario)'") }
            let signer = try Signer(pair.secretKey, threads: threads, cacheLayers: cacheLayers)
            defer { signer.close() }
            var last: Signature?
            let samples = try time(runs, { try signer.sign(message) }, after: { last = $0 })
            let valid = try FastSLHDSA.isValidSignature(last!, for: message, publicKey: pair.publicKey)
            precondition(valid, "\(scenario): last signature does not verify")
            report(set, scenario, samples)
        }
    }
}

if runs < 1 { fail("FASTSLHDSA_BENCH_RUNS must be at least 1") }
if scenarios.isEmpty || setNames.isEmpty { fail("FASTSLHDSA_BENCH_SCENARIOS and FASTSLHDSA_BENCH_SETS must name at least one item") }
let sets: [ParameterSet] = setNames == ["all"]
    ? Array(ParameterSet.allCases)
    : setNames.map { name in
        guard let set = ParameterSet(name: name) else { fail("unknown parameter set '\(name)'") }
        return set
    }
for set in sets {
    try benchSet(set)
}
