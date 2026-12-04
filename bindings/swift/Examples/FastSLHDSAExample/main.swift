// swift run FastSLHDSAExample
import FastSLHDSA

let message = Array("hello, post-quantum world".utf8)

// One-shot: generate, sign (hedged), verify.
let pair = try FastSLHDSA.generateKey(.sha2_128s)
let signature = try FastSLHDSA.sign(message, using: pair.secretKey)
let valid = try FastSLHDSA.isValidSignature(signature, for: message, publicKey: pair.publicKey)
print("\(pair.publicKey) signed \(signature): valid = \(valid)")

// A context string binds a signature to one use.
let context = Array("example v1".utf8)
let bound = try FastSLHDSA.sign(message, using: pair.secretKey, context: context)
print("same signature without the context: \(try FastSLHDSA.isValidSignature(bound, for: message, publicKey: pair.publicKey))")

// Signer: the fastest path for many signatures with one key.
let signer = try Signer(pair.secretKey, threads: 4)
defer { signer.close() }
for index in 0..<3 {
    let text = Array("message \(index)".utf8)
    let signed = try signer.sign(text)
    print("message \(index): valid = \(try signer.publicKey.isValidSignature(signed, for: text))")
}

// Keys travel as bytes; the secret key only through an explicit export.
let publicBytes = pair.publicKey.rawRepresentation
let restored = try PublicKey(parameterSet: .sha2_128s, rawRepresentation: publicBytes)
print("restored public key verifies: \(try restored.isValidSignature(signature, for: message))")
