// swift run -c release FastSLHDSABench [runs]
// Median and minimum latency of SHA2-128s operations through this binding and
// through the C ABI directly, interleaved call by call.
import CFastSLHDSA
import FastSLHDSA
import Foundation

let runs = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1])! : 15
let message = [UInt8](repeating: 0x61, count: 32)
let pair = try FastSLHDSA.generateKey(.sha2_128s)
let secret = pair.secretKey.exportedBytes()
let publicKey = pair.publicKey.rawRepresentation
let signatureBytes = ParameterSet.sha2_128s.signatureBytes
let param: Int32 = 1

func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

struct Samples {
    var swift: [Double] = []
    var c: [Double] = []
}

func time(_ body: () throws -> Void) rethrows -> Double {
    let start = now()
    try body()
    return Double(now() - start) / 1e6
}

func report(_ name: String, _ samples: Samples) {
    func median(_ values: [Double]) -> Double { values.sorted()[values.count / 2] }
    let swiftMedian = median(samples.swift)
    let cMedian = median(samples.c)
    let overhead = (swiftMedian / cMedian - 1) * 100
    print(String(
        format: "%-24@ swift median %8.3f ms min %8.3f | C median %8.3f ms min %8.3f | overhead %+.2f%%",
        name as NSString, swiftMedian, samples.swift.min()!, cMedian, samples.c.min()!, overhead))
}

/// Alternates the Swift call and the C call runs times each.
func compare(_ name: String, swift: () throws -> Void, c: () -> Void) rethrows {
    try swift()
    c()
    var samples = Samples()
    for _ in 0..<runs {
        samples.swift.append(try time(swift))
        samples.c.append(time(c))
    }
    report(name, samples)
}

var output = [UInt8](repeating: 0, count: signatureBytes)
var length = 0
let signature = try FastSLHDSA.sign(message, using: pair.secretKey)

try compare("one-shot sign", swift: {
    _ = try FastSLHDSA.sign(message, using: pair.secretKey)
}, c: {
    precondition(fastslhdsa_sign(param, secret, secret.count, message, message.count, nil, 0, &output, output.count, &length) == 0)
})

for threads in [1, 4] {
    let signer = try Signer(pair.secretKey, threads: threads, cacheLayers: 2)
    let size = fastslhdsa_signer_size(param, 2)
    let memory = UnsafeMutableRawPointer.allocate(byteCount: size, alignment: 128)
    precondition(fastslhdsa_signer_init(memory, size, param, secret, secret.count, UInt32(threads), 2) == 0)
    try compare("Signer sign, \(threads) thread\(threads == 1 ? "" : "s")", swift: {
        _ = try signer.sign(message)
    }, c: {
        precondition(fastslhdsa_signer_sign(memory, message, message.count, nil, 0, &output, output.count, &length) == 0)
    })
    precondition(fastslhdsa_signer_destroy(memory) == 0)
    memory.deallocate()
    signer.close()
}

let rawSignature = signature.rawRepresentation
try compare("verify", swift: {
    let valid = try FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey)
    precondition(valid)
}, c: {
    precondition(fastslhdsa_verify(param, publicKey, publicKey.count, message, message.count, nil, 0, rawSignature, rawSignature.count) == 0)
})
print("cpu variant \(NativeLibrary.cpuVariant), library \(NativeLibrary.version), \(runs) interleaved runs each")
