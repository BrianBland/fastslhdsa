//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"bytes"
	"crypto"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var message = []byte("fastslhdsa go binding")

func TestVersions(t *testing.T) {
	if Version != LibraryVersion() {
		t.Fatalf("Version %q, library %q", Version, LibraryVersion())
	}
	if CPUVariant() == "" {
		t.Fatal("no CPU variant")
	}
	header, err := os.ReadFile(filepath.Join("..", "..", "include", "fastslhdsa.h"))
	if err != nil {
		t.Skip("not in a repository checkout")
	}
	local, err := os.ReadFile("fastslhdsa.h")
	if err != nil || !bytes.Equal(header, local) {
		t.Fatal("fastslhdsa.h differs from include/fastslhdsa.h: run go generate")
	}
	for _, license := range []string{"LICENSE-MIT", "LICENSE-APACHE"} {
		root, rootErr := os.ReadFile(filepath.Join("..", "..", license))
		copied, copyErr := os.ReadFile(license)
		if rootErr != nil || copyErr != nil || !bytes.Equal(root, copied) {
			t.Fatalf("%s differs from the repository's (the module ships its own copy)", license)
		}
	}
}

func TestParameterSets(t *testing.T) {
	sets := ParameterSets()
	if len(sets) != 12 || sets[0] != SHA2_128s || Default != SHA2_128s {
		t.Fatalf("sets %v", sets)
	}
	for _, set := range sets {
		parsed, err := ParseParameterSet(set.String())
		if err != nil || parsed != set {
			t.Fatalf("ParseParameterSet(%s) = %v, %v", set, parsed, err)
		}
		if set.PublicKeySize()*2 != set.SecretKeySize() || set.SeedSize()*2 != set.PublicKeySize()*3 {
			t.Fatalf("%s sizes", set)
		}
	}
	if SHA2_128s.SignatureSize() != 7856 || SHA2_128s.String() != "SLH-DSA-SHA2-128s" {
		t.Fatal("SHA2-128s")
	}
	var zero ParameterSet
	if zero.Valid() || zero.SignatureSize() != 0 || !strings.Contains(zero.String(), "invalid") {
		t.Fatal("zero ParameterSet is valid")
	}
	if _, err := ParseParameterSet("SLH-DSA-SHA2-128S"); !errors.Is(err, ErrBadParameter) {
		t.Fatal("ParseParameterSet is not exact")
	}
	for _, h := range PreHashes() {
		parsed, err := ParsePreHash(h.String())
		if err != nil || parsed != h {
			t.Fatalf("ParsePreHash(%s)", h)
		}
	}
	if h, err := PreHashFromCryptoHash(crypto.SHA3_256); err != nil || h != PreHashSHA3_256 {
		t.Fatal("PreHashFromCryptoHash")
	}
	if _, err := PreHashFromCryptoHash(crypto.MD5); !errors.Is(err, ErrBadParameter) {
		t.Fatal("MD5 accepted")
	}
}

func TestRoundTripAllSets(t *testing.T) {
	for _, set := range ParameterSets() {
		t.Run(set.String(), func(t *testing.T) {
			if testing.Short() && set != Default && strings.HasSuffix(set.String(), "s") {
				t.Skip("-short: the small-signature sets other than the default are slow to sign")
			}
			pk, sk := mustKey(t, set)
			context := WithContext([]byte("ctx"))
			signature, err := Sign(sk, message, context)
			if err != nil {
				t.Fatal(err)
			}
			if signature.Len() != set.SignatureSize() {
				t.Fatal("length")
			}
			mustVerify(t, pk, message, signature, true, context)
			mustVerify(t, pk, message, signature, false)
			prehashed, err := SignPreHash(sk, PreHashSHA256, message)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := VerifyPreHash(pk, PreHashSHA256, message, prehashed); !ok || err != nil {
				t.Fatalf("VerifyPreHash = %v, %v", ok, err)
			}
			mustVerify(t, pk, message, prehashed, false)
			// A full cache costs many signatures to build; the default set shows it.
			layers := 0
			if set == Default {
				layers = CacheLayersMax
			}
			signer, err := NewSigner(sk, WithThreads(2), WithCacheLayers(layers))
			if err != nil {
				t.Fatal(err)
			}
			defer signer.Close()
			fromSigner, err := signer.SignMessage(message, context)
			if err != nil {
				t.Fatal(err)
			}
			mustVerify(t, pk, message, fromSigner, true, context)
			if !signer.PublicKey().Equal(pk) {
				t.Fatal("signer public key")
			}
		})
	}
}

func TestHedgedAndDeterministic(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	first, _ := Sign(sk, message)
	second, _ := Sign(sk, message)
	if first.Equal(second) {
		t.Fatal("two hedged signatures are equal")
	}
	mustVerify(t, pk, message, first, true)
	mustVerify(t, pk, message, second, true)
	deterministic, _ := SignDeterministic(sk, message)
	again, _ := SignDeterministic(sk, message)
	if !deterministic.Equal(again) {
		t.Fatal("deterministic signatures differ")
	}
	signer, err := NewSigner(sk)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	fromSigner, _ := signer.SignDeterministic(message)
	if !fromSigner.Equal(deterministic) {
		t.Fatal("Signer deterministic signature differs from one-shot")
	}
	hedged, _ := signer.SignMessage(message)
	if hedged.Equal(deterministic) {
		t.Fatal("Signer hedged equals deterministic")
	}
	a, _ := signer.SignPreHashDeterministic(PreHashSHAKE256, message)
	b, _ := SignPreHashDeterministic(sk, PreHashSHAKE256, message)
	if !a.Equal(b) {
		t.Fatal("prehash deterministic differs between Signer and one-shot")
	}
}

func TestKeyConstructors(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	raw, err := sk.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := NewSecretKey(SHA2_128s, raw)
	if err != nil || !restored.PublicKey().Equal(pk) {
		t.Fatalf("NewSecretKey: %v", err)
	}
	_, err = NewSecretKey(SHA2_128s, raw[:63])
	expectError(t, err, ErrBadLength)
	_, err = NewSecretKey(SHA2_128s, append(bytes.Clone(raw), 0))
	expectError(t, err, ErrBadLength)
	_, err = NewSecretKey(SHA2_128s, flipped(raw, len(raw)-1))
	expectError(t, err, ErrKeyInconsistent)
	_, err = NewSecretKey(SHA2_128s, flipped(raw, 0))
	expectError(t, err, ErrKeyInconsistent)
	_, err = NewSecretKey(SHA2_128s, nil)
	expectError(t, err, ErrBadLength)
	_, err = NewSecretKey(SHA2_128f, raw)
	if err == nil {
		t.Fatal("128s key accepted as 128f")
	}
	_, err = NewSecretKey(ParameterSet{}, raw)
	expectError(t, err, ErrBadParameter)
	_, err = NewPublicKey(SHA2_128s, pk.Bytes()[:31])
	expectError(t, err, ErrBadLength)
	_, err = NewPublicKey(SHA2_192s, pk.Bytes())
	expectError(t, err, ErrBadLength)
	_, _, err = GenerateKey(ParameterSet{})
	expectError(t, err, ErrBadParameter)
	_, _, err = GenerateKeyFromSeed(SHA2_128s, make([]byte, 47))
	expectError(t, err, ErrBadLength)
	original := pk.Bytes()
	original[0] ^= 1
	if !bytes.Equal(pk.Bytes(), pk.key) || bytes.Equal(original, pk.key) {
		t.Fatal("PublicKey.Bytes is not a copy")
	}
	Zeroize(raw)
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("Zeroize")
	}
}

func TestVerifyFailures(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	context := []byte("context")
	signature, _ := Sign(sk, message, WithContext(context))
	raw := signature.Bytes()
	mustVerify(t, pk, message, signature, true, WithContext(context))
	mustVerify(t, pk, flipped(message, 3), signature, false, WithContext(context))
	mustVerify(t, pk, message, signature, false, WithContext(flipped(context, 0)))
	mustVerify(t, pk, message, signature, false)
	for _, index := range []int{0, 16, len(raw) / 2, len(raw) - 1} {
		mustVerify(t, pk, message, NewSignature(flipped(raw, index)), false, WithContext(context))
	}
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), raw[:16]} {
		mustVerify(t, pk, message, NewSignature(bad), false, WithContext(context))
	}
	mustVerify(t, pk, message, Signature{}, false)
	otherPK, _ := mustKey(t, SHA2_128s)
	mustVerify(t, otherPK, message, signature, false, WithContext(context))
	fastPK, _ := mustKey(t, SHA2_128f)
	mustVerify(t, fastPK, message, signature, false, WithContext(context))
	if ok, err := VerifyPreHash(pk, PreHashSHA256, message, signature, WithContext(context)); ok || err != nil {
		t.Fatal("pure signature verified as pre-hash")
	}
}

func TestContextTooLong(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	longest := bytes.Repeat([]byte{7}, ContextBytesMax)
	signature, err := Sign(sk, message, WithContext(longest))
	if err != nil {
		t.Fatal(err)
	}
	mustVerify(t, pk, message, signature, true, WithContext(longest))
	tooLong := WithContext(make([]byte, ContextBytesMax+1))
	_, err = Sign(sk, message, tooLong)
	expectError(t, err, ErrContextTooLong)
	_, err = SignDeterministic(sk, message, tooLong)
	expectError(t, err, ErrContextTooLong)
	_, err = SignPreHash(sk, PreHashSHA512, message, tooLong)
	expectError(t, err, ErrContextTooLong)
	ok, err := Verify(pk, message, signature, tooLong)
	if ok {
		t.Fatal("verified")
	}
	expectError(t, err, ErrContextTooLong)
	_, err = VerifyPreHash(pk, PreHashSHA512, message, signature, tooLong)
	expectError(t, err, ErrContextTooLong)
	signer, _ := NewSigner(sk, WithCacheLayers(0))
	defer signer.Close()
	_, err = signer.SignMessage(message, tooLong)
	expectError(t, err, ErrContextTooLong)
}

func TestBadArguments(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	signature, _ := Sign(sk, message)
	_, err := SignPreHash(sk, PreHash{}, message)
	expectError(t, err, ErrBadParameter)
	_, err = SignPreHashDeterministic(sk, PreHash{}, message)
	expectError(t, err, ErrBadParameter)
	_, err = VerifyPreHash(pk, PreHash{}, message, signature)
	expectError(t, err, ErrBadParameter)
	_, err = Sign(nil, message)
	expectError(t, err, ErrNilKey)
	_, err = Verify(nil, message, signature)
	expectError(t, err, ErrNilKey)
	_, err = NewSigner(nil)
	expectError(t, err, ErrNilKey)
	for _, threads := range []int{-1, ThreadsMax + 1, 1 << 40} {
		_, err = NewSigner(sk, WithThreads(threads))
		expectError(t, err, ErrBadThreadCount)
	}
	for _, layers := range []int{-1, 3} {
		_, err = NewSigner(sk, WithCacheLayers(layers))
		expectError(t, err, ErrBadParameter)
	}
	var nilSigner *Signer
	_, err = nilSigner.SignMessage(message)
	expectError(t, err, ErrNilKey)
	if !strings.Contains(ErrContextTooLong.Error(), "fastslhdsa: ") || ErrContextTooLong.Status != -5 {
		t.Fatal("error text")
	}
	if errors.Is(ErrBadLength, ErrBadParameter) {
		t.Fatal("distinct statuses match")
	}
}

func TestCryptoSigner(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	signer, err := NewSigner(sk, WithCacheLayers(1))
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	for _, cryptoSigner := range []crypto.Signer{sk, signer} {
		if !cryptoSigner.Public().(*PublicKey).Equal(pk) {
			t.Fatal("Public")
		}
		raw, err := cryptoSigner.Sign(nil, message, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		mustVerify(t, pk, message, NewSignature(raw), true)
		raw, err = cryptoSigner.Sign(nil, message, nil)
		if err != nil {
			t.Fatal(err)
		}
		mustVerify(t, pk, message, NewSignature(raw), true)
		raw, err = cryptoSigner.Sign(nil, message, &SignerOptions{Context: []byte("c"), PreHash: PreHashSHA3_512})
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := VerifyPreHash(pk, PreHashSHA3_512, message, NewSignature(raw), WithContext([]byte("c"))); !ok {
			t.Fatal("crypto.Signer pre-hash signature")
		}
		_, err = cryptoSigner.Sign(nil, message, crypto.SHA256)
		expectError(t, err, ErrDigestSigning)
	}
}

type holder struct {
	Name string
	Key  *SecretKey
}

func TestSecretKeyRedaction(t *testing.T) {
	_, sk := mustKey(t, SHA2_128s)
	raw, _ := sk.Bytes()
	secretHex := fmt.Sprintf("%x", raw)
	secretFragments := []string{secretHex[:16], strings.ToUpper(secretHex[:16]), fmt.Sprint(raw[:4])}
	outputs := []string{}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d"} {
		outputs = append(outputs, fmt.Sprintf(format, sk), fmt.Sprintf(format, holder{"k", sk}), fmt.Sprintf(format, &holder{"k", sk}))
	}
	outputs = append(outputs, sk.String(), sk.GoString(), fmt.Sprint(sk), fmt.Sprintln([]*SecretKey{sk}))
	for _, output := range outputs {
		for _, fragment := range secretFragments {
			if strings.Contains(output, fragment) {
				t.Fatalf("secret key leaked in %q", output)
			}
		}
		if !strings.Contains(output, "redacted") {
			t.Fatalf("no redaction marker in %q", output)
		}
	}
	if _, err := json.Marshal(sk); !errors.Is(err, ErrSecretKeySerialization) {
		t.Fatalf("json.Marshal: %v", err)
	}
	if _, err := json.Marshal(holder{"k", sk}); !errors.Is(err, ErrSecretKeySerialization) {
		t.Fatalf("json.Marshal(struct): %v", err)
	}
	var buffer bytes.Buffer
	if err := gob.NewEncoder(&buffer).Encode(holder{"k", sk}); err == nil || bytes.Contains(buffer.Bytes(), raw[:16]) {
		t.Fatal("gob encoded the secret key")
	}
}

func TestZeroize(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	signer, err := NewSigner(sk, WithCacheLayers(0))
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	sk.Zeroize()
	sk.Zeroize()
	if !bytes.Equal(sk.key, make([]byte, len(sk.key))) {
		t.Fatal("key bytes not wiped")
	}
	_, err = Sign(sk, message)
	expectError(t, err, ErrZeroized)
	_, err = SignPreHashDeterministic(sk, PreHashSHA256, message)
	expectError(t, err, ErrZeroized)
	_, err = sk.Bytes()
	expectError(t, err, ErrZeroized)
	_, err = NewSigner(sk)
	expectError(t, err, ErrZeroized)
	_, err = sk.Sign(nil, message, nil)
	expectError(t, err, ErrZeroized)
	signature, err := signer.SignMessage(message)
	if err != nil {
		t.Fatal("the Signer's own key copy must survive the caller's Zeroize")
	}
	mustVerify(t, pk, message, signature, true)
}

func TestSignerClose(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	signer, err := NewSigner(sk, WithThreads(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := signer.Close(); err != nil {
		t.Fatal("second Close:", err)
	}
	for _, call := range []func() (Signature, error){
		func() (Signature, error) { return signer.SignMessage(message) },
		func() (Signature, error) { return signer.SignDeterministic(message) },
		func() (Signature, error) { return signer.SignPreHash(PreHashSHA256, message) },
		func() (Signature, error) { return signer.SignPreHashDeterministic(PreHashSHA256, message) },
	} {
		_, err := call()
		expectError(t, err, ErrClosed)
	}
	_, err = signer.Sign(nil, message, nil)
	expectError(t, err, ErrClosed)
	if !signer.PublicKey().Equal(pk) {
		t.Fatal("public key after Close")
	}
}

func TestSignerConcurrent(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128s)
	signer, err := NewSigner(sk, WithThreads(2))
	if err != nil {
		t.Fatal(err)
	}
	const goroutines, perGoroutine = 6, 3
	var wait sync.WaitGroup
	failures := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := 0; i < perGoroutine; i++ {
				signature, err := signer.SignMessage(message)
				if err != nil {
					failures <- err
					continue
				}
				if ok, _ := Verify(pk, message, signature); !ok {
					failures <- errors.New("concurrent signature does not verify")
				}
			}
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	// Close racing with signers: every call either succeeds or sees ErrClosed.
	results := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			signature, err := signer.SignMessage(message)
			if err == nil {
				if ok, _ := Verify(pk, message, signature); !ok {
					err = errors.New("signature does not verify")
				}
			} else if errors.Is(err, ErrClosed) {
				err = nil
			}
			results <- err
		}()
	}
	if err := signer.Close(); err != nil {
		t.Fatal(err)
	}
	for g := 0; g < goroutines; g++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
}

func TestOneShotConcurrentWithZeroize(t *testing.T) {
	pk, sk := mustKey(t, SHA2_128f)
	const goroutines = 4
	results := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			signature, err := Sign(sk, message)
			if err == nil {
				if ok, _ := Verify(pk, message, signature); !ok {
					err = errors.New("signature does not verify")
				}
			} else if errors.Is(err, ErrZeroized) {
				err = nil
			}
			results <- err
		}()
	}
	sk.Zeroize()
	for g := 0; g < goroutines; g++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
}

func TestSignerFinalizer(t *testing.T) {
	_, sk := mustKey(t, SHA2_128f)
	for i := 0; i < 4; i++ {
		if _, err := NewSigner(sk, WithThreads(2)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		runtimeGC()
	}
}
