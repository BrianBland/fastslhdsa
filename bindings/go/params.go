//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

/*
#include "fastslhdsa.h"
*/
import "C"

import (
	"crypto"
	"fmt"
)

// ParameterSet is one of the twelve FIPS 205 parameter sets. Its zero value
// is invalid; use the package variables, [ParseParameterSet] or
// [ParameterSets]. A raw integer cannot be converted into one.
type ParameterSet struct {
	id int32
}

// The FIPS 205 parameter sets. SHA2_128s is the documented default.
var (
	SHA2_128s  = ParameterSet{C.FASTSLHDSA_SHA2_128S}
	SHA2_128f  = ParameterSet{C.FASTSLHDSA_SHA2_128F}
	SHA2_192s  = ParameterSet{C.FASTSLHDSA_SHA2_192S}
	SHA2_192f  = ParameterSet{C.FASTSLHDSA_SHA2_192F}
	SHA2_256s  = ParameterSet{C.FASTSLHDSA_SHA2_256S}
	SHA2_256f  = ParameterSet{C.FASTSLHDSA_SHA2_256F}
	SHAKE_128s = ParameterSet{C.FASTSLHDSA_SHAKE_128S}
	SHAKE_128f = ParameterSet{C.FASTSLHDSA_SHAKE_128F}
	SHAKE_192s = ParameterSet{C.FASTSLHDSA_SHAKE_192S}
	SHAKE_192f = ParameterSet{C.FASTSLHDSA_SHAKE_192F}
	SHAKE_256s = ParameterSet{C.FASTSLHDSA_SHAKE_256S}
	SHAKE_256f = ParameterSet{C.FASTSLHDSA_SHAKE_256F}

	// Default is SLH-DSA-SHA2-128s: small signatures, fast verification.
	Default = SHA2_128s
)

const parameterSetCount = 12

type parameterSizes struct {
	name                                  string
	publicKey, secretKey, signature, seed int
}

// sizes is indexed by ParameterSet.id; filled once from the library.
var sizes = loadSizes()

func loadSizes() (table [parameterSetCount + 1]parameterSizes) {
	for id := int32(1); id <= parameterSetCount; id++ {
		param := C.int32_t(id)
		table[id] = parameterSizes{
			name:      C.GoString(C.fastslhdsa_param_name(param)),
			publicKey: int(C.fastslhdsa_public_key_bytes(param)),
			secretKey: int(C.fastslhdsa_secret_key_bytes(param)),
			signature: int(C.fastslhdsa_signature_bytes(param)),
			seed:      int(C.fastslhdsa_seed_bytes(param)),
		}
		if table[id].publicKey == 0 || table[id].name == "" {
			panic(fmt.Sprintf("fastslhdsa: native library does not know parameter set %d", id))
		}
	}
	return table
}

// ParameterSets lists all twelve parameter sets in FIPS 205 table order.
func ParameterSets() []ParameterSet {
	sets := make([]ParameterSet, 0, parameterSetCount)
	for id := int32(1); id <= parameterSetCount; id++ {
		sets = append(sets, ParameterSet{id})
	}
	return sets
}

// ParseParameterSet returns the set named exactly name, such as
// "SLH-DSA-SHA2-128s", or ErrBadParameter.
func ParseParameterSet(name string) (ParameterSet, error) {
	for id := int32(1); id <= parameterSetCount; id++ {
		if sizes[id].name == name {
			return ParameterSet{id}, nil
		}
	}
	return ParameterSet{}, ErrBadParameter
}

// Valid reports whether p is one of the twelve sets (false for the zero value).
func (p ParameterSet) Valid() bool {
	return p.id >= 1 && p.id <= parameterSetCount
}

func (p ParameterSet) info() parameterSizes {
	if !p.Valid() {
		return parameterSizes{}
	}
	return sizes[p.id]
}

// String is the FIPS 205 name, such as "SLH-DSA-SHA2-128s".
func (p ParameterSet) String() string {
	if !p.Valid() {
		return "fastslhdsa.ParameterSet(invalid)"
	}
	return p.info().name
}

// PublicKeySize is the public key length in bytes (0 for an invalid set).
func (p ParameterSet) PublicKeySize() int { return p.info().publicKey }

// SecretKeySize is the secret key length in bytes (0 for an invalid set).
func (p ParameterSet) SecretKeySize() int { return p.info().secretKey }

// SignatureSize is the signature length in bytes (0 for an invalid set).
func (p ParameterSet) SignatureSize() int { return p.info().signature }

// SeedSize is the GenerateKeyFromSeed seed length, 3n bytes (0 for an invalid set).
func (p ParameterSet) SeedSize() int { return p.info().seed }

func (p ParameterSet) param() C.int32_t { return C.int32_t(p.id) }

// PreHash is the hash function of HashSLH-DSA (FIPS 205 section 10.2). Its
// zero value is invalid.
type PreHash struct {
	id int32
}

// The pre-hash functions of FIPS 205 HashSLH-DSA.
var (
	PreHashSHA256     = PreHash{C.FASTSLHDSA_PREHASH_SHA2_256}
	PreHashSHA384     = PreHash{C.FASTSLHDSA_PREHASH_SHA2_384}
	PreHashSHA512     = PreHash{C.FASTSLHDSA_PREHASH_SHA2_512}
	PreHashSHA224     = PreHash{C.FASTSLHDSA_PREHASH_SHA2_224}
	PreHashSHA512_224 = PreHash{C.FASTSLHDSA_PREHASH_SHA2_512_224}
	PreHashSHA512_256 = PreHash{C.FASTSLHDSA_PREHASH_SHA2_512_256}
	PreHashSHA3_224   = PreHash{C.FASTSLHDSA_PREHASH_SHA3_224}
	PreHashSHA3_256   = PreHash{C.FASTSLHDSA_PREHASH_SHA3_256}
	PreHashSHA3_384   = PreHash{C.FASTSLHDSA_PREHASH_SHA3_384}
	PreHashSHA3_512   = PreHash{C.FASTSLHDSA_PREHASH_SHA3_512}
	PreHashSHAKE128   = PreHash{C.FASTSLHDSA_PREHASH_SHAKE_128}
	PreHashSHAKE256   = PreHash{C.FASTSLHDSA_PREHASH_SHAKE_256}
)

const preHashCount = 12

var preHashNames = [preHashCount + 1]string{
	"", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA2-512/224", "SHA2-512/256",
	"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256",
}

var preHashCrypto = [preHashCount + 1]crypto.Hash{
	0, crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA224, crypto.SHA512_224, crypto.SHA512_256,
	crypto.SHA3_224, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512, 0, 0,
}

// PreHashes lists the twelve pre-hash functions.
func PreHashes() []PreHash {
	all := make([]PreHash, 0, preHashCount)
	for id := int32(1); id <= preHashCount; id++ {
		all = append(all, PreHash{id})
	}
	return all
}

// ParsePreHash returns the function named name ("SHA2-256", "SHA3-512",
// "SHAKE-128", ...: the ACVP names), or ErrBadParameter.
func ParsePreHash(name string) (PreHash, error) {
	for id := int32(1); id <= preHashCount; id++ {
		if preHashNames[id] == name {
			return PreHash{id}, nil
		}
	}
	return PreHash{}, ErrBadParameter
}

// PreHashFromCryptoHash maps a crypto.Hash to its PreHash (there is none for
// the SHAKE functions, which have no crypto.Hash), or ErrBadParameter.
func PreHashFromCryptoHash(h crypto.Hash) (PreHash, error) {
	for id := int32(1); id <= preHashCount; id++ {
		if h != 0 && preHashCrypto[id] == h {
			return PreHash{id}, nil
		}
	}
	return PreHash{}, ErrBadParameter
}

// Valid reports whether h is one of the twelve functions.
func (h PreHash) Valid() bool {
	return h.id >= 1 && h.id <= preHashCount
}

// String is the function's name, such as "SHA2-256".
func (h PreHash) String() string {
	if !h.Valid() {
		return "fastslhdsa.PreHash(invalid)"
	}
	return preHashNames[h.id]
}

func (h PreHash) param() C.int32_t { return C.int32_t(h.id) }
