//go:build cgo && (linux || darwin || windows) && (amd64 || arm64)

package fastslhdsa_test

import (
	"fmt"

	fastslhdsa "github.com/gakonst/fastslhdsa/bindings/go"
)

func Example() {
	publicKey, secretKey, err := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128s)
	if err != nil {
		panic(err)
	}
	signature, err := fastslhdsa.Sign(secretKey, []byte("message"))
	if err != nil {
		panic(err)
	}
	valid, err := fastslhdsa.Verify(publicKey, []byte("message"), signature)
	fmt.Println(valid, err)
	// Output: true <nil>
}

func ExampleSigner() {
	publicKey, secretKey, _ := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128s)
	signer, err := fastslhdsa.NewSigner(secretKey, fastslhdsa.WithThreads(4))
	if err != nil {
		panic(err)
	}
	defer signer.Close()
	context := fastslhdsa.WithContext([]byte("app/v1"))
	signature, _ := signer.SignMessage([]byte("message"), context)
	valid, _ := fastslhdsa.Verify(publicKey, []byte("message"), signature, context)
	fmt.Println(valid)
	// Output: true
}

func ExampleSignPreHash() {
	publicKey, secretKey, _ := fastslhdsa.GenerateKey(fastslhdsa.SHA2_128f)
	signature, _ := fastslhdsa.SignPreHash(secretKey, fastslhdsa.PreHashSHA512, []byte("large document"))
	valid, _ := fastslhdsa.VerifyPreHash(publicKey, fastslhdsa.PreHashSHA512, []byte("large document"), signature)
	fmt.Println(valid)
	// Output: true
}
