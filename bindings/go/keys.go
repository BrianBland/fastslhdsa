//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#include "fastslhdsa.h"
*/
import "C"

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"fmt"
	"io"
	"runtime"
	"sync"
)

// PublicKey is an SLH-DSA public key of one parameter set. It is immutable.
type PublicKey struct {
	set ParameterSet
	key []byte
}

// SecretKey is an SLH-DSA secret key of one parameter set. Its bytes never
// appear in fmt output, logs or encoders; export them explicitly with
// [SecretKey.Bytes]. [SecretKey.Zeroize] wipes it (the garbage collector's
// finalizer does too, as a safety net). Do not copy a SecretKey value; pass
// the pointer.
type SecretKey struct {
	mu       sync.RWMutex
	set      ParameterSet
	key      []byte
	public   *PublicKey
	zeroized bool
}

// Signature is an SLH-DSA signature. Any byte string can be wrapped with
// [NewSignature]; one of the wrong length simply does not verify.
type Signature struct {
	signature []byte
}

// NewPublicKey copies b as a public key of set, checking its length.
func NewPublicKey(set ParameterSet, b []byte) (*PublicKey, error) {
	if !set.Valid() {
		return nil, ErrBadParameter
	}
	if len(b) != set.PublicKeySize() {
		return nil, ErrBadLength
	}
	return &PublicKey{set: set, key: bytes.Clone(b)}, nil
}

// ParameterSet is the key's parameter set.
func (pk *PublicKey) ParameterSet() ParameterSet { return pk.set }

// Bytes returns a copy of the encoded key (PK.seed || PK.root).
func (pk *PublicKey) Bytes() []byte { return bytes.Clone(pk.key) }

// Equal reports whether x is a *PublicKey of the same set and bytes.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	return ok && pk != nil && other != nil && pk.set == other.set && bytes.Equal(pk.key, other.key)
}

// String is the set name and the key in hex.
func (pk *PublicKey) String() string {
	return fmt.Sprintf("fastslhdsa.PublicKey(%s, %s)", pk.set, hex.EncodeToString(pk.key))
}

// NewSecretKey copies b as a secret key of set. The library checks the
// length and that PK.root matches the seeds (ErrBadLength, ErrKeyInconsistent).
func NewSecretKey(set ParameterSet, b []byte) (*SecretKey, error) {
	if !set.Valid() {
		return nil, ErrBadParameter
	}
	pub := make([]byte, set.PublicKeySize())
	status := C.fastslhdsa_public_key_from_secret_key(set.param(), bytesPointer(b), sizeOf(b), bytesPointer(pub), sizeOf(pub))
	if status != statusOK {
		return nil, statusError(status)
	}
	return newSecretKey(set, bytes.Clone(b), pub), nil
}

func newSecretKey(set ParameterSet, key []byte, pub []byte) *SecretKey {
	if len(key) != set.SecretKeySize() || len(pub) != set.PublicKeySize() {
		panic("fastslhdsa: key lengths differ from the parameter set")
	}
	sk := &SecretKey{set: set, key: key, public: &PublicKey{set: set, key: pub}}
	runtime.SetFinalizer(sk, (*SecretKey).Zeroize)
	return sk
}

// GenerateKey makes a fresh key pair from operating system randomness.
func GenerateKey(set ParameterSet) (*PublicKey, *SecretKey, error) {
	if !set.Valid() {
		return nil, nil, ErrBadParameter
	}
	pub := make([]byte, set.PublicKeySize())
	key := make([]byte, set.SecretKeySize())
	status := C.fastslhdsa_keygen(set.param(), bytesPointer(pub), sizeOf(pub), bytesPointer(key), sizeOf(key))
	if status != statusOK {
		return nil, nil, statusError(status)
	}
	sk := newSecretKey(set, key, pub)
	return sk.public, sk, nil
}

// GenerateKeyFromSeed derives the key pair of seed = SK.seed || SK.prf ||
// PK.seed (set.SeedSize() bytes): deterministic, for derivation from a master
// secret and for test vectors. The caller owns seed and should wipe it.
func GenerateKeyFromSeed(set ParameterSet, seed []byte) (*PublicKey, *SecretKey, error) {
	if !set.Valid() {
		return nil, nil, ErrBadParameter
	}
	pub := make([]byte, set.PublicKeySize())
	key := make([]byte, set.SecretKeySize())
	status := C.fastslhdsa_keygen_from_seed(set.param(), bytesPointer(seed), sizeOf(seed),
		bytesPointer(pub), sizeOf(pub), bytesPointer(key), sizeOf(key))
	if status != statusOK {
		return nil, nil, statusError(status)
	}
	sk := newSecretKey(set, key, pub)
	return sk.public, sk, nil
}

// ParameterSet is the key's parameter set.
func (sk *SecretKey) ParameterSet() ParameterSet { return sk.set }

// PublicKey is the matching public key.
func (sk *SecretKey) PublicKey() *PublicKey { return sk.public }

// Public implements crypto.Signer; it returns a *PublicKey.
func (sk *SecretKey) Public() crypto.PublicKey { return sk.public }

// Bytes exports a copy of the secret key (SK.seed || SK.prf || PK.seed ||
// PK.root). The caller owns the copy and should wipe it with [Zeroize].
func (sk *SecretKey) Bytes() ([]byte, error) {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.zeroized {
		return nil, ErrZeroized
	}
	return bytes.Clone(sk.key), nil
}

// Zeroize wipes the key; every later use returns ErrZeroized. Idempotent.
func (sk *SecretKey) Zeroize() {
	sk.mu.Lock()
	defer sk.mu.Unlock()
	Zeroize(sk.key)
	sk.zeroized = true
	runtime.SetFinalizer(sk, nil)
}

// Zeroize overwrites b with zeros in a way the compiler keeps.
func Zeroize(b []byte) {
	C.fastslhdsa_zeroize(unsafePointer(b), sizeOf(b))
}

// Sign implements crypto.Signer: a hedged signature of message (not a
// digest). opts must be crypto.Hash(0), nil or *SignerOptions (context string,
// optional PreHash for HashSLH-DSA). rand is ignored: the library draws
// randomness from the operating system.
func (sk *SecretKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	request, err := signerRequest(opts)
	if err != nil {
		return nil, err
	}
	var signature Signature
	if request.preHash.Valid() {
		signature, err = sk.sign(modeHedged, request.preHash, message, request.context)
	} else {
		signature, err = sk.sign(modeHedged, PreHash{}, message, request.context)
	}
	return signature.signature, err
}

// String never shows the key bytes.
func (sk *SecretKey) String() string {
	return fmt.Sprintf("fastslhdsa.SecretKey(%s, redacted)", sk.set)
}

// GoString never shows the key bytes.
func (sk *SecretKey) GoString() string { return sk.String() }

// Format prints the redacted String for every verb.
func (sk *SecretKey) Format(state fmt.State, verb rune) {
	_, _ = io.WriteString(state, sk.String())
}

// MarshalJSON refuses: export secret keys explicitly with Bytes.
func (sk *SecretKey) MarshalJSON() ([]byte, error) { return nil, ErrSecretKeySerialization }

// MarshalText refuses: export secret keys explicitly with Bytes.
func (sk *SecretKey) MarshalText() ([]byte, error) { return nil, ErrSecretKeySerialization }

// MarshalBinary refuses: export secret keys explicitly with Bytes.
func (sk *SecretKey) MarshalBinary() ([]byte, error) { return nil, ErrSecretKeySerialization }

// GobEncode refuses: export secret keys explicitly with Bytes.
func (sk *SecretKey) GobEncode() ([]byte, error) { return nil, ErrSecretKeySerialization }

// NewSignature wraps a copy of b. It is not checked: a wrong-length signature
// verifies as false.
func NewSignature(b []byte) Signature {
	return Signature{signature: bytes.Clone(b)}
}

// Bytes returns a copy of the signature bytes.
func (s Signature) Bytes() []byte { return bytes.Clone(s.signature) }

// Len is the signature length in bytes.
func (s Signature) Len() int { return len(s.signature) }

// Equal reports whether both signatures have the same bytes.
func (s Signature) Equal(other Signature) bool { return bytes.Equal(s.signature, other.signature) }
