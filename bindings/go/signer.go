//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#include <stdlib.h>
#include "fastslhdsa.h"
*/
import "C"

import (
	"crypto"
	"io"
	"runtime"
	"sync"
	"unsafe"
)

// Signer signs many messages with one key: it validates the key once, runs
// worker threads and keeps a verified cache of the top hypertree layers. Its
// memory is native (outside the Go heap, never moved). Close zeroizes and
// frees it; a finalizer does the same if Close is forgotten. Calls are
// serialised by a lock, so a Signer is safe for concurrent use; use one
// Signer per goroutine to sign in parallel.
type Signer struct {
	mu     sync.Mutex
	memory unsafe.Pointer
	set    ParameterSet
	public *PublicKey
	closed bool
}

// SignerOption configures [NewSigner].
type SignerOption func(*signerConfig)

type signerConfig struct {
	threads     int
	cacheLayers int
}

// Defaults of NewSigner: automatic threads, the largest cache.
const (
	ThreadsAuto        = 0
	ThreadsMax         = C.FASTSLHDSA_THREADS_MAX
	CacheLayersMax     = C.FASTSLHDSA_CACHE_LAYERS_MAX
	defaultCacheLayers = CacheLayersMax
)

// WithThreads sets the threads a Signer runs, the calling one included:
// 0 (the default) is min(logical CPUs, 8), 1 runs no extra thread, at most 16.
func WithThreads(threads int) SignerOption {
	return func(c *signerConfig) { c.threads = threads }
}

// WithCacheLayers sets how many top hypertree layers the Signer caches: 0, 1
// or 2 (the default and fastest; about 0.5 to 1.3 MiB for the s sets).
func WithCacheLayers(layers int) SignerOption {
	return func(c *signerConfig) { c.cacheLayers = layers }
}

// NewSigner starts a Signer for sk. sk stays usable and owned by the caller;
// the Signer keeps its own copy. Building the cache takes longer than one
// signature.
func NewSigner(sk *SecretKey, options ...SignerOption) (*Signer, error) {
	if sk == nil {
		return nil, ErrNilKey
	}
	config := signerConfig{threads: ThreadsAuto, cacheLayers: defaultCacheLayers}
	for _, option := range options {
		if option != nil {
			option(&config)
		}
	}
	if config.threads < 0 || config.threads > ThreadsMax {
		return nil, ErrBadThreadCount
	}
	if config.cacheLayers < 0 || config.cacheLayers > CacheLayersMax {
		return nil, ErrBadParameter
	}
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.zeroized {
		return nil, ErrZeroized
	}
	return startSigner(sk.set, sk.key, config)
}

func startSigner(set ParameterSet, key []byte, config signerConfig) (*Signer, error) {
	size := C.fastslhdsa_signer_size(set.param(), C.int32_t(config.cacheLayers))
	if size == 0 {
		return nil, ErrBadParameter
	}
	memory := C.malloc(size)
	if memory == nil {
		return nil, ErrOutOfMemory
	}
	status := C.fastslhdsa_signer_init(memory, size, set.param(), bytesPointer(key), sizeOf(key),
		C.uint32_t(config.threads), C.int32_t(config.cacheLayers))
	if status != statusOK {
		C.free(memory)
		return nil, statusError(status)
	}
	public := make([]byte, set.PublicKeySize())
	if status := C.fastslhdsa_signer_public_key(memory, bytesPointer(public), sizeOf(public)); status != statusOK {
		panic("fastslhdsa: a fresh signer has no public key: " + statusString(status))
	}
	signer := &Signer{memory: memory, set: set, public: &PublicKey{set: set, key: public}}
	runtime.SetFinalizer(signer, (*Signer).finalize)
	return signer, nil
}

// ParameterSet is the signer key's parameter set.
func (s *Signer) ParameterSet() ParameterSet { return s.set }

// PublicKey is the signer key's public key (still available after Close).
func (s *Signer) PublicKey() *PublicKey { return s.public }

// Public implements crypto.Signer; it returns a *PublicKey.
func (s *Signer) Public() crypto.PublicKey { return s.public }

// SignMessage is a hedged signature of message (as [Sign]).
func (s *Signer) SignMessage(message []byte, options ...Option) (Signature, error) {
	return s.sign(modeHedged, PreHash{}, message, collectOptions(options).context)
}

// SignDeterministic is a deterministic signature of message (as [SignDeterministic]).
func (s *Signer) SignDeterministic(message []byte, options ...Option) (Signature, error) {
	return s.sign(modeDeterministic, PreHash{}, message, collectOptions(options).context)
}

// SignPreHash is a hedged HashSLH-DSA signature (as [SignPreHash]).
func (s *Signer) SignPreHash(preHash PreHash, message []byte, options ...Option) (Signature, error) {
	if !preHash.Valid() {
		return Signature{}, ErrBadParameter
	}
	return s.sign(modeHedged, preHash, message, collectOptions(options).context)
}

// SignPreHashDeterministic is a deterministic HashSLH-DSA signature.
func (s *Signer) SignPreHashDeterministic(preHash PreHash, message []byte, options ...Option) (Signature, error) {
	if !preHash.Valid() {
		return Signature{}, ErrBadParameter
	}
	return s.sign(modeDeterministic, preHash, message, collectOptions(options).context)
}

// Sign implements crypto.Signer exactly as [SecretKey.Sign] does.
func (s *Signer) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	request, err := signerRequest(opts)
	if err != nil {
		return nil, err
	}
	signature, err := s.sign(modeHedged, request.preHash, message, request.context)
	return signature.signature, err
}

func (s *Signer) sign(mode signMode, preHash PreHash, message, context []byte) (Signature, error) {
	if s == nil {
		return Signature{}, ErrNilKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Signature{}, ErrClosed
	}
	signature := make([]byte, s.set.SignatureSize())
	var length C.size_t
	var status C.int32_t
	switch {
	case !preHash.Valid() && mode == modeHedged:
		status = C.fastslhdsa_signer_sign(s.memory, bytesPointer(message), sizeOf(message),
			bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	case !preHash.Valid():
		status = C.fastslhdsa_signer_sign_deterministic(s.memory, bytesPointer(message), sizeOf(message),
			bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	case mode == modeHedged:
		status = C.fastslhdsa_signer_sign_prehash(s.memory, preHash.param(), bytesPointer(message), sizeOf(message),
			bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	default:
		status = C.fastslhdsa_signer_sign_prehash_deterministic(s.memory, preHash.param(), bytesPointer(message),
			sizeOf(message), bytesPointer(context), sizeOf(context), bytesPointer(signature), sizeOf(signature), &length)
	}
	return finishSignature(status, signature, length)
}

// Close stops the threads, zeroizes the signer's memory and frees it.
// Idempotent; later sign calls return ErrClosed.
func (s *Signer) Close() error {
	if s == nil {
		return ErrNilKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if status := C.fastslhdsa_signer_destroy(s.memory); status != statusOK {
		return statusError(status)
	}
	C.free(s.memory)
	s.memory = nil
	s.closed = true
	runtime.SetFinalizer(s, nil)
	return nil
}

// finalize is the safety net for a Signer that was never closed. If destroy
// fails the memory is leaked rather than freed while threads may use it.
func (s *Signer) finalize() {
	_ = s.Close()
}
