//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#include "fastslhdsa.h"
*/
import "C"

import (
	"crypto"
	"unsafe"
)

// ContextBytesMax is the FIPS 205 bound on the context string.
const ContextBytesMax = C.FASTSLHDSA_CONTEXT_BYTES_MAX

// Option is an optional argument of the sign and verify functions.
type Option func(*callOptions)

type callOptions struct {
	context []byte
}

// WithContext sets the FIPS 205 context string ctx (0 to 255 bytes; longer
// is ErrContextTooLong). Signing and verification must use the same one.
func WithContext(context []byte) Option {
	return func(o *callOptions) { o.context = context }
}

func collectOptions(options []Option) callOptions {
	var collected callOptions
	for _, option := range options {
		if option != nil {
			option(&collected)
		}
	}
	return collected
}

type signMode int

const (
	modeHedged signMode = iota + 1
	modeDeterministic
)

// Sign is a hedged SLH-DSA signature (FIPS 205 algorithm 22 with fresh
// randomness, the default). The library also checks the key and the
// signature before returning it.
func Sign(sk *SecretKey, message []byte, options ...Option) (Signature, error) {
	if sk == nil {
		return Signature{}, ErrNilKey
	}
	return sk.sign(modeHedged, PreHash{}, message, collectOptions(options).context)
}

// SignDeterministic is the deterministic variant: the same key, message and
// context always give the same signature. Prefer [Sign].
func SignDeterministic(sk *SecretKey, message []byte, options ...Option) (Signature, error) {
	if sk == nil {
		return Signature{}, ErrNilKey
	}
	return sk.sign(modeDeterministic, PreHash{}, message, collectOptions(options).context)
}

// SignPreHash is a hedged HashSLH-DSA signature (algorithm 23). message is
// the message: the library hashes it with preHash.
func SignPreHash(sk *SecretKey, preHash PreHash, message []byte, options ...Option) (Signature, error) {
	if sk == nil {
		return Signature{}, ErrNilKey
	}
	if !preHash.Valid() {
		return Signature{}, ErrBadParameter
	}
	return sk.sign(modeHedged, preHash, message, collectOptions(options).context)
}

// SignPreHashDeterministic is the deterministic HashSLH-DSA variant.
func SignPreHashDeterministic(sk *SecretKey, preHash PreHash, message []byte, options ...Option) (Signature, error) {
	if sk == nil {
		return Signature{}, ErrNilKey
	}
	if !preHash.Valid() {
		return Signature{}, ErrBadParameter
	}
	return sk.sign(modeDeterministic, preHash, message, collectOptions(options).context)
}

func (sk *SecretKey) sign(mode signMode, preHash PreHash, message, context []byte) (Signature, error) {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.zeroized {
		return Signature{}, ErrZeroized
	}
	signature := make([]byte, sk.set.SignatureSize())
	var length C.size_t
	param, key := sk.set.param(), sk.key
	var status C.int32_t
	switch {
	case !preHash.Valid() && mode == modeHedged:
		status = C.fastslhdsa_sign(param, bytesPointer(key), sizeOf(key), bytesPointer(message), sizeOf(message),
			bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	case !preHash.Valid():
		status = C.fastslhdsa_sign_deterministic(param, bytesPointer(key), sizeOf(key), bytesPointer(message), sizeOf(message),
			bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	case mode == modeHedged:
		status = C.fastslhdsa_sign_prehash(param, preHash.param(), bytesPointer(key), sizeOf(key), bytesPointer(message),
			sizeOf(message), bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	default:
		status = C.fastslhdsa_sign_prehash_deterministic(param, preHash.param(), bytesPointer(key), sizeOf(key),
			bytesPointer(message), sizeOf(message), bytesPointer(context), sizeOf(context),
			bytesPointer(signature), sizeOf(signature), &length)
	}
	return finishSignature(status, signature, length)
}

func finishSignature(status C.int32_t, signature []byte, length C.size_t) (Signature, error) {
	if status != statusOK {
		return Signature{}, statusError(status)
	}
	if int(length) != len(signature) {
		panic("fastslhdsa: signature length differs from the parameter set")
	}
	return Signature{signature: signature}, nil
}

// Verify reports whether signature is a valid SLH-DSA signature of message
// under pk (algorithm 24). An invalid signature, including one of the wrong
// length, is false with a nil error; an error means a bad argument (a
// context over 255 bytes, a nil key).
func Verify(pk *PublicKey, message []byte, signature Signature, options ...Option) (bool, error) {
	if pk == nil {
		return false, ErrNilKey
	}
	context := collectOptions(options).context
	status := C.fastslhdsa_verify(pk.set.param(), bytesPointer(pk.key), sizeOf(pk.key), bytesPointer(message), sizeOf(message),
		bytesPointer(context), sizeOf(context), bytesPointer(signature.signature), sizeOf(signature.signature))
	return verifyResult(status)
}

// VerifyPreHash verifies a HashSLH-DSA signature (algorithm 25) of message,
// hashed by the library with preHash. Results as for [Verify].
func VerifyPreHash(pk *PublicKey, preHash PreHash, message []byte, signature Signature, options ...Option) (bool, error) {
	if pk == nil {
		return false, ErrNilKey
	}
	if !preHash.Valid() {
		return false, ErrBadParameter
	}
	context := collectOptions(options).context
	status := C.fastslhdsa_verify_prehash(pk.set.param(), preHash.param(), bytesPointer(pk.key), sizeOf(pk.key),
		bytesPointer(message), sizeOf(message), bytesPointer(context), sizeOf(context),
		bytesPointer(signature.signature), sizeOf(signature.signature))
	return verifyResult(status)
}

func verifyResult(status C.int32_t) (bool, error) {
	switch status {
	case statusOK:
		return true, nil
	case C.FASTSLHDSA_ERR_INVALID_SIGNATURE:
		return false, nil
	default:
		return false, statusError(status)
	}
}

// SignerOptions are the crypto.SignerOpts of this package's crypto.Signer
// implementations: an optional context string and an optional PreHash
// (HashSLH-DSA over the message passed as "digest").
type SignerOptions struct {
	Context []byte
	PreHash PreHash
}

// HashFunc is 0: SLH-DSA signs the message itself.
func (o *SignerOptions) HashFunc() crypto.Hash { return 0 }

type signRequest struct {
	context []byte
	preHash PreHash
}

func signerRequest(opts crypto.SignerOpts) (signRequest, error) {
	if options, ok := opts.(*SignerOptions); ok {
		if options == nil {
			return signRequest{}, nil
		}
		return signRequest{context: options.Context, preHash: options.PreHash}, nil
	}
	if opts != nil && opts.HashFunc() != 0 {
		return signRequest{}, ErrDigestSigning
	}
	return signRequest{}, nil
}

func unsafePointer(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	return unsafe.Pointer(unsafe.SliceData(b))
}
