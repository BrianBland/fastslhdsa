//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#include "fastslhdsa.h"
*/
import "C"

import "errors"

// Error is a non-OK status of the native library. Compare with errors.Is
// against the Err* sentinels; Status is the library's FASTSLHDSA_ERR_* code.
type Error struct {
	Status  int32
	Message string
}

func (e *Error) Error() string {
	return "fastslhdsa: " + e.Message
}

// Is reports whether target is an *Error with the same status.
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && other.Status == e.Status
}

func newStatusError(status C.int32_t) *Error {
	return &Error{Status: int32(status), Message: statusString(status)}
}

// Errors of the native library, one per status.
var (
	// ErrInvalidSignature is used internally; Verify reports it as false.
	ErrInvalidSignature = newStatusError(C.FASTSLHDSA_ERR_INVALID_SIGNATURE)
	// ErrBadParameter: an unknown or zero ParameterSet or PreHash, or a bad cache layer count.
	ErrBadParameter = newStatusError(C.FASTSLHDSA_ERR_BAD_PARAM)
	// ErrBadLength: a key or seed of the wrong length for its parameter set.
	ErrBadLength = newStatusError(C.FASTSLHDSA_ERR_BAD_LENGTH)
	// ErrNullPointer never surfaces from this package; kept for completeness.
	ErrNullPointer = newStatusError(C.FASTSLHDSA_ERR_NULL_POINTER)
	// ErrContextTooLong: the context string is longer than 255 bytes.
	ErrContextTooLong = newStatusError(C.FASTSLHDSA_ERR_CONTEXT_TOO_LONG)
	// ErrKeyInconsistent: the secret key's PK.root does not match its seeds.
	ErrKeyInconsistent = newStatusError(C.FASTSLHDSA_ERR_KEY_INCONSISTENT)
	// ErrFaultDetected: a signing self-check failed and nothing was released.
	// Retrying is allowed; repeated failures mean broken hardware.
	ErrFaultDetected = newStatusError(C.FASTSLHDSA_ERR_FAULT_DETECTED)
	// ErrCacheMismatch: a Signer's cache failed its check against PK.root.
	ErrCacheMismatch = newStatusError(C.FASTSLHDSA_ERR_CACHE_MISMATCH)
	// ErrRandomUnavailable: the operating system's random source failed.
	ErrRandomUnavailable = newStatusError(C.FASTSLHDSA_ERR_RANDOM_UNAVAILABLE)
	// ErrBufferTooSmall never surfaces from this package; kept for completeness.
	ErrBufferTooSmall = newStatusError(C.FASTSLHDSA_ERR_BUFFER_TOO_SMALL)
	// ErrBusy: another call is using the signer (this package serialises
	// Signer calls, so it does not surface in practice).
	ErrBusy = newStatusError(C.FASTSLHDSA_ERR_BUSY)
	// ErrABIMismatch: the native library's ABI version differs.
	ErrABIMismatch = newStatusError(C.FASTSLHDSA_ERR_ABI_MISMATCH)
	// ErrClosed: the Signer was closed.
	ErrClosed = newStatusError(C.FASTSLHDSA_ERR_BAD_HANDLE)
	// ErrOverlap never surfaces from this package (it copies its outputs).
	ErrOverlap = newStatusError(C.FASTSLHDSA_ERR_OVERLAP)
	// ErrBadThreadCount: a Signer thread count above 16 or below 0.
	ErrBadThreadCount = newStatusError(C.FASTSLHDSA_ERR_BAD_THREAD_COUNT)
	// ErrThreadStartFailed: the OS refused to start the Signer's threads.
	ErrThreadStartFailed = newStatusError(C.FASTSLHDSA_ERR_THREAD_START_FAILED)
)

var statusErrors = [...]*Error{
	ErrInvalidSignature, ErrBadParameter, ErrBadLength, ErrNullPointer,
	ErrContextTooLong, ErrKeyInconsistent, ErrFaultDetected, ErrCacheMismatch,
	ErrRandomUnavailable, ErrBufferTooSmall, ErrBusy, ErrABIMismatch,
	ErrClosed, ErrOverlap, ErrBadThreadCount, ErrThreadStartFailed,
}

// statusError maps a non-OK status to its sentinel (or a new *Error for a
// status this package does not know).
func statusError(status C.int32_t) error {
	if status == statusOK {
		panic("fastslhdsa: statusError called with OK")
	}
	for _, sentinel := range statusErrors {
		if sentinel.Status == int32(status) {
			return sentinel
		}
	}
	return newStatusError(status)
}

// Errors of this package that are not library statuses.
var (
	// ErrNilKey: a nil *PublicKey, *SecretKey or *Signer was passed.
	ErrNilKey = errors.New("fastslhdsa: nil key or signer")
	// ErrZeroized: the SecretKey was zeroized and cannot be used.
	ErrZeroized = errors.New("fastslhdsa: secret key was zeroized")
	// ErrDigestSigning: crypto.Signer.Sign got opts with a nonzero HashFunc.
	// SLH-DSA signs the message itself: pass the message with crypto.Hash(0),
	// or *SignerOptions with a PreHash for HashSLH-DSA.
	ErrDigestSigning = errors.New("fastslhdsa: SLH-DSA signs messages, not digests: pass crypto.Hash(0) or *SignerOptions")
	// ErrSecretKeySerialization: a SecretKey was passed to an encoder.
	// Export it explicitly with SecretKey.Bytes.
	ErrSecretKeySerialization = errors.New("fastslhdsa: secret keys are not serialized implicitly; use SecretKey.Bytes")
	// ErrOutOfMemory: the Signer's native memory could not be allocated.
	ErrOutOfMemory = errors.New("fastslhdsa: out of memory for the signer")
)
