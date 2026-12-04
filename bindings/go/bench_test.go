//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa

import (
	"strconv"
	"testing"
)

// Benchmarks of SHA2-128s through the binding; testdata/bench.c measures the
// same calls through the C API (bench/ab.sh runs both interleaved).

var benchMessage = make([]byte, 32)

func BenchmarkSign(b *testing.B) {
	_, sk := mustKey(b, SHA2_128s)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(sk, benchMessage); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignerSign(b *testing.B) {
	for _, threads := range []int{1, 4} {
		b.Run("threads="+strconv.Itoa(threads), func(b *testing.B) {
			_, sk := mustKey(b, SHA2_128s)
			signer, err := NewSigner(sk, WithThreads(threads))
			if err != nil {
				b.Fatal(err)
			}
			defer signer.Close()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := signer.SignMessage(benchMessage); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	pk, sk := mustKey(b, SHA2_128s)
	signature, err := Sign(sk, benchMessage)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, _ := Verify(pk, benchMessage, signature); !ok {
			b.Fatal("does not verify")
		}
	}
}
