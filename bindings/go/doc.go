//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

// Package fastslhdsa is SLH-DSA (FIPS 205) signing and verification backed by
// the fastslhdsa native library, linked statically through cgo.
//
// The key types carry their parameter set, so a key can only be used with the
// set it was made for, and a [SecretKey] cannot be passed where a [PublicKey]
// is expected. [Sign] is hedged (fresh randomness per signature, the FIPS 205
// default); [SignDeterministic] is the deterministic variant; [SignPreHash]
// is HashSLH-DSA over a message the library hashes itself. [Verify] returns
// false for any invalid signature and an error only for an argument error.
//
// A [Signer] holds a validated key, worker threads and a verified cache of the
// top hypertree layers: the fastest way to sign many messages with one key.
// Close it when done; it zeroizes its memory.
//
// Signing is always fault-hardened inside the library: every signature is
// checked before it is returned, and there is no switch to turn that off.
//
// Everything in this package is safe for concurrent use. A Signer serialises
// its calls with a lock; use one Signer per goroutine for parallel signing.
package fastslhdsa

//go:generate go run native.go build
