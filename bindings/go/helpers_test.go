//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// vectorDir is FASTSLHDSA_ACVP_DIR or the repository's vectors/acvp. With
// FASTSLHDSA_REQUIRE_VECTORS=1 a missing directory fails instead of skipping.
func vectorDir(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("FASTSLHDSA_" + name + "_DIR")
	if dir == "" {
		dir = filepath.Join("..", "..", "vectors", map[string]string{"ACVP": "acvp", "FORMAL": "formal"}[name])
	}
	if _, err := os.Stat(dir); err != nil {
		if os.Getenv("FASTSLHDSA_REQUIRE_VECTORS") == "1" {
			t.Fatalf("vectors not found at %s (set FASTSLHDSA_%s_DIR)", dir, name)
		}
		t.Skipf("vectors not found at %s (set FASTSLHDSA_%s_DIR)", dir, name)
	}
	return dir
}

func mustKey(t testing.TB, set ParameterSet) (*PublicKey, *SecretKey) {
	t.Helper()
	pk, sk, err := GenerateKey(set)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", set, err)
	}
	return pk, sk
}

func mustVerify(t testing.TB, pk *PublicKey, message []byte, signature Signature, want bool, options ...Option) {
	t.Helper()
	ok, err := Verify(pk, message, signature, options...)
	if err != nil {
		t.Fatalf("Verify: unexpected error %v", err)
	}
	if ok != want {
		t.Fatalf("Verify = %v, want %v", ok, want)
	}
}

func expectError(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func flipped(b []byte, index int) []byte {
	out := bytes.Clone(b)
	out[index] ^= 1
	return out
}
